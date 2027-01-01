//! SAML 2.0 storage (`SamlStorage`) on DynamoDB.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::saml::keys::{
    activation_step, retirement_step, KeyStep, NewSamlSigningKey, RealmSamlKey, SamlSigningKey,
};
use hekatekey_identity::saml::models::{
    MetadataUpdate, NewSamlIdentityProvider, NewSamlServiceProvider, SamlAuthRequestRecord,
    SamlClientSettings, SamlIdentityProvider, SamlProviderSettings, SamlServiceProvider,
    UpdateSamlIdentityProvider, UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::store::{
    KeyStepOutcome, NewSamlParticipant, SamlNameIdStore, SamlParticipant, SamlProviderStore,
    SamlRequestStore, SamlServiceProviderStore, SamlSessionStore, SamlSigningKeyStore,
};
use hekatekey_identity::signing_key::{SealedPrivateKey, SigningKeyState};
use uuid::Uuid;

use super::broker::{
    drop_provider_links, drop_provider_links_before_epoch, provider_alias_sentinel,
};
use super::session::{session_key, session_pk};
use super::signing_key::{sealed_from, with_sealed};
use super::{from_json, now, org_key, org_pk, put_once, query_org, time_key, to_json};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::schema::Index;
use crate::table::PageStart;
use crate::tx::{Expr, Tx};
use crate::unique::Unique;

store! {
    /// SAML 2.0 Service Provider, Identity Provider, signing keys, and SLO sessions.
    DynamoSamlStore
}

const SAML_KEYS_PK: &str = "SAML_KEYS";
const SAML_PARTICIPANT_WORK_PK: &str = "SAML_SLO";

/// Place every unfinished SAML SLO participant of `session_id` into the `Work`
/// index so [`DynamoSamlStore::claim_ended_participants`] discovers it in
/// O(revoked) without ever scanning live sessions.
pub(crate) async fn enqueue_ended_participants(
    table: &crate::table::Table,
    session_id: Uuid,
) -> Result<(), Error> {
    let ptrs = table.query(&session_pk(session_id), "SAMLPART#").await?;
    if ptrs.is_empty() {
        return Ok(());
    }
    let keys: Vec<Key> = ptrs
        .iter()
        .map(|p| Ok(participant_key(p.uuid("participant_id")?)))
        .collect::<Result<_, Error>>()?;
    let items = table.get_many(&keys).await?;
    for item in items.into_iter().flatten() {
        if item.opt_time("finished_at")?.is_some() {
            continue;
        }
        let next_at = item.opt_time("next_attempt_at")?.unwrap_or_else(now);
        let update = Expr::new("SET wpk = :wpk, wsk = :wsk")
            .value(":wpk", SAML_PARTICIPANT_WORK_PK)
            .value(":wsk", time_key(next_at));
        let cond = Expr::exists().and("attribute_not_exists(finished_at)");
        let _ = table.update(item.key()?, update, Some(cond)).await?;
    }
    Ok(())
}

fn saml_idp_key(id: Uuid) -> Key {
    Key::meta(format!("SAMLIDP#{id}"))
}

fn org_saml_idp_key(org_id: Uuid, id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SAMLIDP#{id}"))
}

pub(crate) fn saml_sp_key(org_id: Uuid, id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SAMLSP#{id}"))
}

pub(super) fn sp_entity_sentinel<'a>(parts: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "SAML_SP_ENTITY",
        value: parts,
    }
}

fn sp_url_name_sentinel<'a>(parts: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "SAML_SP_URL",
        value: parts,
    }
}

fn auth_req_key(org_id: Uuid, provider_id: Uuid, request_id: &str) -> Key {
    Key::meta(format!(
        "SAMLREQ#{}",
        hashed(&[&org_id.to_string(), &provider_id.to_string(), request_id])
    ))
}

fn assertion_seen_key(org_id: Uuid, provider_id: Uuid, assertion_id: &str) -> Key {
    Key::meta(format!(
        "SAMLASSN#{}",
        hashed(&[&org_id.to_string(), &provider_id.to_string(), assertion_id])
    ))
}

fn saml_key_item(kid: &str) -> Key {
    Key::new(SAML_KEYS_PK, format!("KEY#{kid}"))
}

fn realm_saml_key_item(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "SAML_REALM_KEY")
}

fn participant_key(id: Uuid) -> Key {
    Key::meta(format!("SAMLPART#{id}"))
}

fn session_participant_key(session_id: Uuid, id: Uuid) -> Key {
    Key::new(session_pk(session_id), format!("SAMLPART#{id}"))
}

fn sp_participant_key(org_id: Uuid, sp_id: Uuid, id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SAMLPART#{sp_id}#{id}"))
}

fn name_id_key(org_id: Uuid, user_id: Uuid, entity_id: &str) -> Key {
    Key::new(
        org_pk(org_id),
        format!("SAMLNID#{user_id}#{}", hashed(&[entity_id])),
    )
}

fn state_str(state: SigningKeyState) -> &'static str {
    match state {
        SigningKeyState::Next => "next",
        SigningKeyState::Active => "active",
        SigningKeyState::Retiring => "retiring",
        SigningKeyState::Retired => "retired",
    }
}

fn parse_state(raw: &str) -> Result<SigningKeyState, Error> {
    match raw {
        "next" => Ok(SigningKeyState::Next),
        "active" => Ok(SigningKeyState::Active),
        "retiring" => Ok(SigningKeyState::Retiring),
        "retired" => Ok(SigningKeyState::Retired),
        _ => Err(Error::Database(
            "unknown SAML signing key state".to_string(),
        )),
    }
}

fn idp_from(item: &Item) -> Result<SamlIdentityProvider, Error> {
    let settings: SamlProviderSettings = from_json(item, "settings")?;
    Ok(SamlIdentityProvider {
        id: item.uuid("provider_id")?,
        org_id: item.uuid("org_id")?,
        alias: item.str("alias")?.to_string(),
        display_name: item.str("display_name")?.to_string(),
        entity_id: item.str("entity_id")?.to_string(),
        sso_url: item.str("sso_url")?.to_string(),
        x509_certs_pem: item.strings("x509_certs_pem")?,
        name_id_format: item.str("name_id_format")?.to_string(),
        want_assertions_signed: item.flag("want_assertions_signed")?,
        enabled: item.flag("enabled")?,
        jit_provisioning: item.flag("jit_provisioning")?,
        settings,
        metadata_valid_until: item.opt_time("metadata_valid_until")?,
        metadata_signed: item.flag("metadata_signed")?,
        created_at: item.time("created_at")?,
        updated_at: item.time("updated_at")?,
    })
}

fn sp_from(item: &Item) -> Result<SamlServiceProvider, Error> {
    let settings: SamlClientSettings = from_json(item, "settings")?;
    Ok(SamlServiceProvider {
        id: item.uuid("client_id")?,
        org_id: item.uuid("org_id")?,
        entity_id: item.str("entity_id")?.to_string(),
        acs_url: item.str("acs_url")?.to_string(),
        slo_url: item.opt_str("slo_url")?.map(str::to_string),
        sp_x509_cert_pem: item.opt_str("sp_x509_cert_pem")?.map(str::to_string),
        sign_response: item.flag("sign_response")?,
        sign_assertion: item.flag("sign_assertion")?,
        name_id_format: item.str("name_id_format")?.to_string(),
        enabled: item.flag("enabled")?,
        settings,
        created_at: item.time("created_at")?,
        updated_at: item.time("updated_at")?,
    })
}

fn saml_key_from(item: &Item) -> Result<SamlSigningKey, Error> {
    Ok(SamlSigningKey {
        kid: item.str("kid")?.to_string(),
        state: parse_state(item.str("state")?)?,
        certificate_pem: item.str("certificate_pem")?.to_string(),
        created_at: item.time("created_at")?,
        activated_at: item.opt_time("activated_at")?,
        retired_at: item.opt_time("retired_at")?,
    })
}

fn participant_from(item: &Item) -> Result<SamlParticipant, Error> {
    Ok(SamlParticipant {
        id: item.uuid("participant_id")?,
        participant: NewSamlParticipant {
            session_id: item.uuid("session_id")?,
            org_id: item.uuid("org_id")?,
            user_id: item.uuid("user_id")?,
            sp_id: item.uuid("sp_id")?,
            idp_entity_id: item.str("idp_entity_id")?.to_string(),
            session_index: item.str("session_index")?.to_string(),
            name_id: item.str("name_id")?.to_string(),
            name_id_format: item.str("name_id_format")?.to_string(),
        },
        attempts: item.int("attempts")? as i32,
    })
}

#[async_trait]
impl SamlProviderStore for DynamoSamlStore {
    async fn create_provider(
        &self,
        input: &NewSamlIdentityProvider,
    ) -> Result<SamlIdentityProvider, Error> {
        let id = Uuid::now_v7();
        let ts = now();
        let org_str = input.org_id.to_string();
        let alias_lower = input.alias.to_ascii_lowercase();
        let item = Item::new(saml_idp_key(id), "saml_idp")
            .with("provider_id", id)
            .with("org_id", input.org_id)
            .with("alias", input.alias.as_str())
            .with("display_name", input.display_name.as_str())
            .with("entity_id", input.entity_id.as_str())
            .with("sso_url", input.sso_url.as_str())
            .with("x509_certs_pem", input.x509_certs_pem.as_slice())
            .with("name_id_format", input.name_id_format.as_str())
            .with("want_assertions_signed", input.want_assertions_signed)
            .with("enabled", input.enabled)
            .with("jit_provisioning", input.jit_provisioning)
            .with("settings", &to_json(&input.settings)?)
            .with_opt("metadata_valid_until", input.metadata_valid_until)
            .with_opt("metadata_refresh_at", input.metadata_refresh_at)
            .with("metadata_signed", input.metadata_signed)
            .with("link_epoch", 0_i64)
            .with("created_at", ts)
            .with("updated_at", ts);
        let built = idp_from(&item)?;
        let ptr =
            Item::new(org_saml_idp_key(input.org_id, id), "org_saml_idp").with("provider_id", id);
        let mut tx = Tx::new();
        let org_check = tx.check(&self.table, org_key(input.org_id), Expr::live());
        let alias_claim = provider_alias_sentinel(&[&org_str, &alias_lower]).claim(
            &self.table,
            &mut tx,
            &id.to_string(),
        );
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, ptr, None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(built),
            Err(e) if e.failed_at(alias_claim) => Err(Error::invalid(
                "alias",
                "a provider with this alias already exists in this organization",
            )),
            Err(e) if e.failed_at(org_check) => {
                Err(Error::not_found("Organization", input.org_id.to_string()))
            }
            Err(e) => Err(e.unexpected("create SAML identity provider")),
        }
    }

    async fn get_provider(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let Some(item) = self.table.get(saml_idp_key(provider_id)).await? else {
            return Ok(None);
        };
        if item.uuid("org_id")? != org_id {
            return Ok(None);
        }
        idp_from(&item).map(Some)
    }

    async fn get_provider_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let org_str = org_id.to_string();
        let alias_lower = alias.to_ascii_lowercase();
        let Some(owner) = provider_alias_sentinel(&[&org_str, &alias_lower])
            .owner(&self.table)
            .await?
        else {
            return Ok(None);
        };
        let Ok(id) = Uuid::parse_str(&owner) else {
            return Ok(None);
        };
        self.get_provider(org_id, id).await
    }

    async fn list_providers(&self, org_id: Uuid) -> Result<Vec<SamlIdentityProvider>, Error> {
        let ptrs = query_org(&self.table, org_id, "SAMLIDP#").await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(saml_idp_key(p.uuid("provider_id")?)))
            .collect::<Result<_, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut providers = items
            .into_iter()
            .flatten()
            .map(|item| idp_from(&item))
            .collect::<Result<Vec<_>, _>>()?;
        providers.sort_by(|a, b| a.alias.cmp(&b.alias));
        Ok(providers)
    }

    async fn update_provider(
        &self,
        provider: &SamlIdentityProvider,
        input: &UpdateSamlIdentityProvider,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let Some(existing_item) = self.table.get(saml_idp_key(provider.id)).await? else {
            return Ok(None);
        };
        if existing_item.time("updated_at")? != provider.updated_at {
            return Ok(None);
        }
        let current_epoch = existing_item.opt_int("link_epoch")?.unwrap_or(0);
        let keeps_subjects = input.keeps_subjects(provider);
        // Advancing `link_epoch` in the same conditional write atomically
        // invalidates all prior-epoch subject links even before cleanup runs.
        let next_epoch = if keeps_subjects {
            current_epoch
        } else {
            current_epoch.saturating_add(1)
        };
        let ts = now();
        let item = Item::new(saml_idp_key(provider.id), "saml_idp")
            .with("provider_id", provider.id)
            .with("org_id", provider.org_id)
            .with("alias", provider.alias.as_str())
            .with("display_name", input.display_name.as_str())
            .with("entity_id", input.entity_id.as_str())
            .with("sso_url", input.sso_url.as_str())
            .with("x509_certs_pem", input.x509_certs_pem.as_slice())
            .with("name_id_format", input.name_id_format.as_str())
            .with("want_assertions_signed", input.want_assertions_signed)
            .with("enabled", input.enabled)
            .with("jit_provisioning", input.jit_provisioning)
            .with("settings", &to_json(&input.settings)?)
            .with_opt("metadata_valid_until", input.metadata_valid_until)
            .with_opt("metadata_refresh_at", input.metadata_refresh_at)
            .with("metadata_signed", input.metadata_signed)
            .with("link_epoch", next_epoch)
            .with("created_at", provider.created_at)
            .with("updated_at", ts);
        let built = idp_from(&item)?;
        let cond = Expr::exists()
            .and("updated_at = :upd")
            .value(":upd", provider.updated_at);
        if !self.table.put(item, Some(cond)).await? {
            return Ok(None);
        }
        if !keeps_subjects {
            let _ = drop_provider_links_before_epoch(&self.table, "saml", provider.id, next_epoch)
                .await?;
        }
        Ok(Some(built))
    }

    async fn delete_provider(&self, org_id: Uuid, provider_id: Uuid) -> Result<bool, Error> {
        let Some(existing) = self.get_provider(org_id, provider_id).await? else {
            return Ok(false);
        };
        let org_str = org_id.to_string();
        let alias_lower = existing.alias.to_ascii_lowercase();
        let mut tx = Tx::new();
        tx.delete(&self.table, saml_idp_key(provider_id), Some(Expr::exists()));
        tx.delete(&self.table, org_saml_idp_key(org_id, provider_id), None);
        provider_alias_sentinel(&[&org_str, &alias_lower]).release(
            &self.table,
            &mut tx,
            &provider_id.to_string(),
        );
        match self.table.commit(tx).await {
            Ok(()) => {
                let _ = drop_provider_links(&self.table, "saml", provider_id).await?;
                Ok(true)
            }
            Err(crate::TxError::Condition(_)) => Ok(false),
            Err(e) => Err(e.unexpected("delete SAML provider")),
        }
    }

    async fn claim_metadata_refresh(
        &self,
        provider_id: Uuid,
        now_ts: DateTime<Utc>,
        next: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let update = Expr::new("SET metadata_refresh_at = :next").value(":next", next);
        let cond = Expr::exists()
            .and("(attribute_not_exists(metadata_refresh_at) OR metadata_refresh_at <= :now)")
            .value(":now", now_ts);
        Ok(self
            .table
            .update(saml_idp_key(provider_id), update, Some(cond))
            .await?
            .is_some())
    }

    async fn update_metadata(
        &self,
        provider: &SamlIdentityProvider,
        update: &MetadataUpdate,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let ts = now();
        let expr = match update.valid_until {
            Some(valid) => Expr::new(
                "SET sso_url = :sso, x509_certs_pem = :certs, metadata_valid_until = :valid, \
                 metadata_refresh_at = :ref, metadata_signed = :signed, updated_at = :now",
            )
            .value(":sso", update.sso_url.as_str())
            .value(":certs", update.x509_certs_pem.as_slice())
            .value(":valid", valid)
            .value(":ref", update.refresh_at)
            .value(":signed", update.signed)
            .value(":now", ts),
            None => Expr::new(
                "SET sso_url = :sso, x509_certs_pem = :certs, metadata_refresh_at = :ref, \
                 metadata_signed = :signed, updated_at = :now REMOVE metadata_valid_until",
            )
            .value(":sso", update.sso_url.as_str())
            .value(":certs", update.x509_certs_pem.as_slice())
            .value(":ref", update.refresh_at)
            .value(":signed", update.signed)
            .value(":now", ts),
        };
        let cond = Expr::exists()
            .and("updated_at = :upd")
            .value(":upd", provider.updated_at);
        let updated = self
            .table
            .update(saml_idp_key(provider.id), expr, Some(cond))
            .await?;
        updated.as_ref().map(idp_from).transpose()
    }
}

#[async_trait]
impl SamlServiceProviderStore for DynamoSamlStore {
    async fn create_service_provider(
        &self,
        input: &NewSamlServiceProvider,
    ) -> Result<SamlServiceProvider, Error> {
        let id = Uuid::now_v7();
        let ts = now();
        let org_str = input.org_id.to_string();
        let item = Item::new(saml_sp_key(input.org_id, id), "saml_sp")
            .with("client_id", id)
            .with("org_id", input.org_id)
            .with("entity_id", input.entity_id.as_str())
            .with("acs_url", input.acs_url.as_str())
            .with_opt("slo_url", input.slo_url.as_deref())
            .with_opt("sp_x509_cert_pem", input.sp_x509_cert_pem.as_deref())
            .with("sign_response", input.sign_response)
            .with("sign_assertion", input.sign_assertion)
            .with("name_id_format", input.name_id_format.as_str())
            .with("enabled", input.enabled)
            .with("settings", &to_json(&input.settings)?)
            .with("created_at", ts)
            .with("updated_at", ts);
        let built = sp_from(&item)?;
        let mut tx = Tx::new();
        let org_check = tx.check(&self.table, org_key(input.org_id), Expr::live());
        let entity_claim = sp_entity_sentinel(&[&org_str, &input.entity_id]).claim(
            &self.table,
            &mut tx,
            &id.to_string(),
        );
        let url_claim = input.settings.idp_initiated_url_name.as_deref().map(|u| {
            sp_url_name_sentinel(&[&org_str, u]).claim(&self.table, &mut tx, &id.to_string())
        });
        tx.put(&self.table, item, Some(Expr::absent()));
        match self.table.commit(tx).await {
            Ok(()) => Ok(built),
            Err(e) if e.failed_at(entity_claim) => Err(Error::invalid(
                "entity_id",
                "a SAML service provider with this entity_id already exists",
            )),
            Err(e) if url_claim.is_some_and(|idx| e.failed_at(idx)) => Err(Error::invalid(
                "idpInitiatedUrlName",
                "this IdP-initiated URL name is already taken",
            )),
            Err(e) if e.failed_at(org_check) => {
                Err(Error::not_found("Organization", input.org_id.to_string()))
            }
            Err(e) => Err(e.unexpected("create SAML service provider")),
        }
    }

    async fn get_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let Some(item) = self.table.get(saml_sp_key(org_id, client_id)).await? else {
            return Ok(None);
        };
        sp_from(&item).map(Some)
    }

    async fn get_service_provider_by_entity_id(
        &self,
        org_id: Uuid,
        entity_id: &str,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let org_str = org_id.to_string();
        let Some(owner) = sp_entity_sentinel(&[&org_str, entity_id])
            .owner(&self.table)
            .await?
        else {
            return Ok(None);
        };
        let Ok(id) = Uuid::parse_str(&owner) else {
            return Ok(None);
        };
        self.get_service_provider(org_id, id).await
    }

    async fn get_service_provider_by_url_name(
        &self,
        org_id: Uuid,
        url_name: &str,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let org_str = org_id.to_string();
        let Some(owner) = sp_url_name_sentinel(&[&org_str, url_name])
            .owner(&self.table)
            .await?
        else {
            return Ok(None);
        };
        let Ok(id) = Uuid::parse_str(&owner) else {
            return Ok(None);
        };
        self.get_service_provider(org_id, id).await
    }

    async fn list_service_providers(
        &self,
        org_id: Uuid,
    ) -> Result<Vec<SamlServiceProvider>, Error> {
        let items = query_org(&self.table, org_id, "SAMLSP#").await?;
        let mut sps = items.iter().map(sp_from).collect::<Result<Vec<_>, _>>()?;
        sps.sort_by_key(|a| (a.created_at, a.id));
        Ok(sps)
    }

    async fn update_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        input: &UpdateSamlServiceProvider,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let Some(existing) = self.get_service_provider(org_id, client_id).await? else {
            return Ok(None);
        };
        let org_str = org_id.to_string();
        let ts = now();
        let item = Item::new(saml_sp_key(org_id, client_id), "saml_sp")
            .with("client_id", client_id)
            .with("org_id", org_id)
            .with("entity_id", input.entity_id.as_str())
            .with("acs_url", input.acs_url.as_str())
            .with_opt("slo_url", input.slo_url.as_deref())
            .with_opt("sp_x509_cert_pem", input.sp_x509_cert_pem.as_deref())
            .with("sign_response", input.sign_response)
            .with("sign_assertion", input.sign_assertion)
            .with("name_id_format", input.name_id_format.as_str())
            .with("enabled", input.enabled)
            .with("settings", &to_json(&input.settings)?)
            .with("created_at", existing.created_at)
            .with("updated_at", ts);
        let built = sp_from(&item)?;
        let mut tx = Tx::new();
        let mut entity_claim = None;
        if existing.entity_id != input.entity_id {
            sp_entity_sentinel(&[&org_str, &existing.entity_id]).release(
                &self.table,
                &mut tx,
                &client_id.to_string(),
            );
            entity_claim = Some(sp_entity_sentinel(&[&org_str, &input.entity_id]).claim(
                &self.table,
                &mut tx,
                &client_id.to_string(),
            ));
        }
        let mut url_claim = None;
        if existing.settings.idp_initiated_url_name != input.settings.idp_initiated_url_name {
            if let Some(old_url) = &existing.settings.idp_initiated_url_name {
                sp_url_name_sentinel(&[&org_str, old_url]).release(
                    &self.table,
                    &mut tx,
                    &client_id.to_string(),
                );
            }
            if let Some(new_url) = &input.settings.idp_initiated_url_name {
                url_claim = Some(sp_url_name_sentinel(&[&org_str, new_url]).claim(
                    &self.table,
                    &mut tx,
                    &client_id.to_string(),
                ));
            }
        }
        tx.put(&self.table, item, Some(Expr::exists()));
        match self.table.commit(tx).await {
            Ok(()) => Ok(Some(built)),
            Err(e) if entity_claim.is_some_and(|idx| e.failed_at(idx)) => Err(Error::invalid(
                "entity_id",
                "a SAML service provider with this entity_id already exists",
            )),
            Err(e) if url_claim.is_some_and(|idx| e.failed_at(idx)) => Err(Error::invalid(
                "idpInitiatedUrlName",
                "this IdP-initiated URL name is already taken",
            )),
            Err(e) => Err(e.unexpected("update SAML service provider")),
        }
    }

    async fn delete_service_provider(&self, org_id: Uuid, client_id: Uuid) -> Result<bool, Error> {
        let Some(existing) = self.get_service_provider(org_id, client_id).await? else {
            return Ok(false);
        };
        let org_str = org_id.to_string();
        let mut tx = Tx::new();
        tx.delete(
            &self.table,
            saml_sp_key(org_id, client_id),
            Some(Expr::exists()),
        );
        sp_entity_sentinel(&[&org_str, &existing.entity_id]).release(
            &self.table,
            &mut tx,
            &client_id.to_string(),
        );
        if let Some(url_name) = &existing.settings.idp_initiated_url_name {
            sp_url_name_sentinel(&[&org_str, url_name]).release(
                &self.table,
                &mut tx,
                &client_id.to_string(),
            );
        }
        match self.table.commit(tx).await {
            Ok(()) => {
                let kc = super::keycloak::DynamoKeycloakStore::new(self.table.clone());
                let saml_client_id = format!("saml:{client_id}");
                for role in kc.roles(org_id, Some(&saml_client_id)).await? {
                    kc.delete_role(org_id, role.role_id).await?;
                }
                Ok(true)
            }
            Err(crate::TxError::Condition(_)) => Ok(false),
            Err(e) => Err(e.unexpected("delete SAML service provider")),
        }
    }
}

impl DynamoSamlStore {
    /// Snapshot every item deleted by [`SamlServiceProviderStore::delete_service_provider`]
    /// (the SP record, entity/URL uniqueness sentinels, and SAML client roles)
    /// so a rolled-back partial import can restore them verbatim.
    pub(crate) async fn snapshot_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
    ) -> Result<Vec<Item>, Error> {
        let Some(sp_item) = self.table.get(saml_sp_key(org_id, client_id)).await? else {
            return Ok(Vec::new());
        };
        let existing = sp_from(&sp_item)?;
        let org_str = org_id.to_string();
        let mut keys = vec![sp_entity_sentinel(&[&org_str, &existing.entity_id]).key()];
        if let Some(url_name) = &existing.settings.idp_initiated_url_name {
            keys.push(sp_url_name_sentinel(&[&org_str, url_name]).key());
        }
        let mut items = vec![sp_item];
        items.extend(self.table.get_many(&keys).await?.into_iter().flatten());
        let kc = super::keycloak::DynamoKeycloakStore::new(self.table.clone());
        let saml_client_id = format!("saml:{client_id}");
        for role in kc.roles(org_id, Some(&saml_client_id)).await? {
            items.extend(kc.snapshot_role(org_id, role.role_id).await?);
        }
        Ok(items)
    }
}

#[async_trait]
impl SamlRequestStore for DynamoSamlStore {
    async fn store_auth_request(&self, record: &SamlAuthRequestRecord) -> Result<(), Error> {
        let item = Item::new(
            auth_req_key(record.org_id, record.provider_id, &record.request_id),
            "saml_auth_request",
        )
        .with("request_id", record.request_id.as_str())
        .with("org_id", record.org_id)
        .with("provider_id", record.provider_id)
        .with_opt("relay_state", record.relay_state.as_deref())
        .with_opt("interaction_id", record.interaction_id)
        .with_opt("authenticated_since", record.authenticated_since)
        .with("created_at", record.created_at)
        .with("expires_at", record.expires_at)
        .with_ttl(record.expires_at + Duration::days(1));
        put_once(&self.table, item, Expr::absent()).await?;
        Ok(())
    }

    async fn consume_auth_request(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        request_id: &str,
        now_ts: DateTime<Utc>,
    ) -> Result<Option<SamlAuthRequestRecord>, Error> {
        let update = Expr::new("SET consumed_at = :now").value(":now", now_ts);
        let cond = Expr::exists()
            .and("attribute_not_exists(consumed_at)")
            .and("expires_at > :now")
            .value(":now", now_ts);
        let Some(item) = self
            .table
            .update(
                auth_req_key(org_id, provider_id, request_id),
                update,
                Some(cond),
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(SamlAuthRequestRecord {
            request_id: item.str("request_id")?.to_string(),
            org_id: item.uuid("org_id")?,
            provider_id: item.uuid("provider_id")?,
            relay_state: item.opt_str("relay_state")?.map(str::to_string),
            interaction_id: item.opt_uuid("interaction_id")?,
            authenticated_since: item.opt_time("authenticated_since")?,
            created_at: item.time("created_at")?,
            expires_at: item.time("expires_at")?,
            consumed_at: item.opt_time("consumed_at")?,
        }))
    }

    async fn record_assertion_id(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        assertion_id: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let ts = now();
        let item = Item::new(
            assertion_seen_key(org_id, provider_id, assertion_id),
            "saml_assertion_seen",
        )
        .with("expires_at", expires_at)
        .with_ttl(expires_at + Duration::hours(1));
        let cond = Expr::new("attribute_not_exists(pk) OR expires_at <= :now").value(":now", ts);
        put_once(&self.table, item, cond).await
    }

    async fn purge_expired_requests(&self, _now: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}

#[async_trait]
impl SamlSigningKeyStore for DynamoSamlStore {
    async fn list_saml_keys(&self) -> Result<Vec<SamlSigningKey>, Error> {
        let items = self.table.query(SAML_KEYS_PK, "KEY#").await?;
        let mut keys = items
            .iter()
            .map(saml_key_from)
            .collect::<Result<Vec<_>, _>>()?;
        keys.sort_by(|a, b| (b.created_at, &b.kid).cmp(&(a.created_at, &a.kid)));
        Ok(keys)
    }

    async fn active_saml_key(&self) -> Result<Option<(SamlSigningKey, SealedPrivateKey)>, Error> {
        let items = self.table.query(SAML_KEYS_PK, "KEY#").await?;
        for item in items {
            if item.str("state")? == "active" {
                return Ok(Some((saml_key_from(&item)?, sealed_from(&item)?)));
            }
        }
        Ok(None)
    }

    async fn ensure_active_saml_key(&self, candidate: &NewSamlSigningKey) -> Result<(), Error> {
        if self.active_saml_key().await?.is_some() {
            return Ok(());
        }
        let item = with_sealed(
            Item::new(saml_key_item(&candidate.kid), "saml_signing_key")
                .with("kid", candidate.kid.as_str())
                .with("state", state_str(SigningKeyState::Active))
                .with("certificate_pem", candidate.certificate_pem.as_str())
                .with("created_at", candidate.created_at)
                .with("activated_at", candidate.created_at),
            &candidate.sealed_private,
        );
        self.table.put(item, Some(Expr::absent())).await?;
        Ok(())
    }

    async fn prepare_saml_key(
        &self,
        candidate: &NewSamlSigningKey,
    ) -> Result<(SamlSigningKey, bool), Error> {
        let existing = self.list_saml_keys().await?;
        if let Some(next) = existing
            .into_iter()
            .find(|k| k.state == SigningKeyState::Next)
        {
            return Ok((next, false));
        }
        let item = with_sealed(
            Item::new(saml_key_item(&candidate.kid), "saml_signing_key")
                .with("kid", candidate.kid.as_str())
                .with("state", state_str(SigningKeyState::Next))
                .with("certificate_pem", candidate.certificate_pem.as_str())
                .with("created_at", candidate.created_at),
            &candidate.sealed_private,
        );
        let built = saml_key_from(&item)?;
        self.table.put(item, Some(Expr::absent())).await?;
        Ok((built, true))
    }

    async fn activate_saml_key(
        &self,
        kid: &str,
        now_ts: DateTime<Utc>,
    ) -> Result<KeyStepOutcome, Error> {
        let Some(target_item) = self.table.get(saml_key_item(kid)).await? else {
            return Ok(KeyStepOutcome::Unknown);
        };
        let target = saml_key_from(&target_item)?;
        match activation_step(target.state) {
            KeyStep::Done => return Ok(KeyStepOutcome::Unchanged(target)),
            KeyStep::Refuse => return Ok(KeyStepOutcome::Refused(target)),
            KeyStep::Take => {}
        }
        let mut tx = Tx::new();
        let all = self.table.query(SAML_KEYS_PK, "KEY#").await?;
        for item in &all {
            if item.str("state")? == "active" {
                let demote = Expr::new(
                    "SET #state = :retiring REMOVE sealed_nonce, sealed_ciphertext, sealed_kek_id",
                )
                .name("#state", "state")
                .value(":retiring", state_str(SigningKeyState::Retiring));
                tx.update(
                    &self.table,
                    item.key()?,
                    demote,
                    Some(Expr::at_revision(item.revision()?)),
                );
            }
        }
        let promote = Expr::new("SET #state = :active, activated_at = :now")
            .name("#state", "state")
            .value(":active", state_str(SigningKeyState::Active))
            .value(":now", now_ts);
        tx.update(
            &self.table,
            saml_key_item(kid),
            promote,
            Some(Expr::at_revision(target_item.revision()?)),
        );
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("activate SAML signing key"))?;
        let mut updated = target;
        updated.state = SigningKeyState::Active;
        updated.activated_at = Some(now_ts);
        Ok(KeyStepOutcome::Changed(updated))
    }

    async fn retire_saml_key(
        &self,
        kid: &str,
        now_ts: DateTime<Utc>,
    ) -> Result<KeyStepOutcome, Error> {
        let Some(target_item) = self.table.get(saml_key_item(kid)).await? else {
            return Ok(KeyStepOutcome::Unknown);
        };
        let target = saml_key_from(&target_item)?;
        match retirement_step(target.state) {
            KeyStep::Done => return Ok(KeyStepOutcome::Unchanged(target)),
            KeyStep::Refuse => return Ok(KeyStepOutcome::Refused(target)),
            KeyStep::Take => {}
        }
        let retire = Expr::new(
            "SET #state = :retired, retired_at = :now REMOVE sealed_nonce, sealed_ciphertext, sealed_kek_id",
        )
        .name("#state", "state")
        .value(":retired", state_str(SigningKeyState::Retired))
        .value(":now", now_ts);
        self.table
            .update(
                saml_key_item(kid),
                retire,
                Some(Expr::at_revision(target_item.revision()?)),
            )
            .await?;
        let mut updated = target;
        updated.state = SigningKeyState::Retired;
        updated.retired_at = Some(now_ts);
        Ok(KeyStepOutcome::Changed(updated))
    }

    async fn realm_saml_key(
        &self,
        org_id: Uuid,
    ) -> Result<Option<(RealmSamlKey, SealedPrivateKey)>, Error> {
        let Some(item) = self.table.get(realm_saml_key_item(org_id)).await? else {
            return Ok(None);
        };
        let key = RealmSamlKey {
            kid: item.str("kid")?.to_string(),
            certificate_pem: item.str("certificate_pem")?.to_string(),
            created_at: item.time("created_at")?,
        };
        Ok(Some((key, sealed_from(&item)?)))
    }

    async fn set_realm_saml_key(&self, org_id: Uuid, key: &NewSamlSigningKey) -> Result<(), Error> {
        let item = with_sealed(
            Item::new(realm_saml_key_item(org_id), "realm_saml_key")
                .with("kid", key.kid.as_str())
                .with("certificate_pem", key.certificate_pem.as_str())
                .with("created_at", key.created_at),
            &key.sealed_private,
        );
        self.table.put(item, None).await?;
        Ok(())
    }

    async fn delete_realm_saml_key(&self, org_id: Uuid) -> Result<bool, Error> {
        let key = realm_saml_key_item(org_id);
        if self.table.get(key.clone()).await?.is_none() {
            return Ok(false);
        }
        self.table.delete_many(&[key]).await?;
        Ok(true)
    }
}

#[async_trait]
impl SamlSessionStore for DynamoSamlStore {
    async fn record_participant(&self, participant: &NewSamlParticipant) -> Result<(), Error> {
        let id = Uuid::now_v7();
        let ts = now();
        let item = Item::new(participant_key(id), "saml_participant")
            .with("participant_id", id)
            .with("session_id", participant.session_id)
            .with("org_id", participant.org_id)
            .with("user_id", participant.user_id)
            .with("sp_id", participant.sp_id)
            .with("idp_entity_id", participant.idp_entity_id.as_str())
            .with("session_index", participant.session_index.as_str())
            .with("name_id", participant.name_id.as_str())
            .with("name_id_format", participant.name_id_format.as_str())
            .with("attempts", 0_i64)
            .with("created_at", ts)
            .with("next_attempt_at", ts)
            .with_ttl(ts + Duration::days(30));
        let sess_ptr = Item::new(
            session_participant_key(participant.session_id, id),
            "saml_session_part",
        )
        .with("participant_id", id)
        .with_ttl(ts + Duration::days(30));
        let sp_ptr = Item::new(
            sp_participant_key(participant.org_id, participant.sp_id, id),
            "saml_sp_part",
        )
        .with("participant_id", id)
        .with_ttl(ts + Duration::days(30));
        let mut tx = Tx::new();
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, sess_ptr, None);
        tx.put(&self.table, sp_ptr, None);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("record SAML participant"))?;
        // Store-load check after persisting: only index in `Work` if the
        // session is already gone or revoked. Concurrent revocation observes
        // the `SAMLPART#` pointer and calls `enqueue_ended_participants`.
        let ended = match self.table.get(session_key(participant.session_id)).await? {
            None => true,
            Some(s) => s.opt_time("revoked_at")?.is_some(),
        };
        if ended {
            let update = Expr::new("SET wpk = :wpk, wsk = :wsk")
                .value(":wpk", SAML_PARTICIPANT_WORK_PK)
                .value(":wsk", time_key(ts));
            let cond = Expr::exists().and("attribute_not_exists(finished_at)");
            let _ = self
                .table
                .update(participant_key(id), update, Some(cond))
                .await?;
        }
        Ok(())
    }

    async fn participants_of_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<SamlParticipant>, Error> {
        let ptrs = self
            .table
            .query(&session_pk(session_id), "SAMLPART#")
            .await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(participant_key(p.uuid("participant_id")?)))
            .collect::<Result<_, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut out = Vec::new();
        for item in items.into_iter().flatten() {
            if item.opt_time("finished_at")?.is_none() {
                out.push(participant_from(&item)?);
            }
        }
        Ok(out)
    }

    async fn participant_by_index(
        &self,
        org_id: Uuid,
        sp_id: Uuid,
        session_index: &str,
    ) -> Result<Option<SamlParticipant>, Error> {
        let ptrs = query_org(&self.table, org_id, &format!("SAMLPART#{sp_id}#")).await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(participant_key(p.uuid("participant_id")?)))
            .collect::<Result<_, Error>>()?;
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            if item.opt_time("finished_at")?.is_none()
                && item.str("session_index")? == session_index
            {
                return participant_from(&item).map(Some);
            }
        }
        Ok(None)
    }

    async fn participants_by_name_id(
        &self,
        org_id: Uuid,
        sp_id: Uuid,
        name_id: &str,
    ) -> Result<Vec<SamlParticipant>, Error> {
        let ptrs = query_org(&self.table, org_id, &format!("SAMLPART#{sp_id}#")).await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(participant_key(p.uuid("participant_id")?)))
            .collect::<Result<_, Error>>()?;
        let mut out = Vec::new();
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            if item.opt_time("finished_at")?.is_none() && item.str("name_id")? == name_id {
                out.push(participant_from(&item)?);
            }
        }
        Ok(out)
    }

    async fn move_participants(&self, from: Uuid, to: Uuid) -> Result<(), Error> {
        let ptrs = self.table.query(&session_pk(from), "SAMLPART#").await?;
        for ptr in ptrs {
            let id = ptr.uuid("participant_id")?;
            let update = Expr::new("SET session_id = :to").value(":to", to);
            self.table
                .update(participant_key(id), update, Some(Expr::exists()))
                .await?;
            let new_ptr = Item::new(session_participant_key(to, id), "saml_session_part")
                .with("participant_id", id)
                .with_ttl(now() + Duration::days(30));
            self.table.put(new_ptr, None).await?;
            self.table
                .delete_many(&[session_participant_key(from, id)])
                .await?;
        }
        Ok(())
    }

    async fn forget_participants(&self, session_id: Uuid) -> Result<(), Error> {
        let ptrs = self
            .table
            .query(&session_pk(session_id), "SAMLPART#")
            .await?;
        for ptr in ptrs {
            let id = ptr.uuid("participant_id")?;
            let _ = self.finish_participant(id).await?;
        }
        Ok(())
    }

    async fn defer_participants(&self, ids: &[Uuid], by: Duration) -> Result<Vec<Uuid>, Error> {
        let until = now() + by;
        let mut deferred = Vec::new();
        for &id in ids {
            let update = Expr::new("SET next_attempt_at = :until, wsk = :wsk")
                .value(":until", until)
                .value(":wsk", time_key(until));
            let cond = Expr::exists().and("attribute_not_exists(finished_at)");
            if self
                .table
                .update(participant_key(id), update, Some(cond))
                .await?
                .is_some()
            {
                deferred.push(id);
            }
        }
        Ok(deferred)
    }

    async fn finish_participant(&self, id: Uuid) -> Result<bool, Error> {
        let update = Expr::new("SET finished_at = :now REMOVE wpk, wsk").value(":now", now());
        let cond = Expr::exists().and("attribute_not_exists(finished_at)");
        Ok(self
            .table
            .update(participant_key(id), update, Some(cond))
            .await?
            .is_some())
    }

    async fn claim_ended_participants(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<SamlParticipant>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let ts = now();
        let until = time_key(ts);
        let lease_until = ts + lease;
        let page_size = (limit as i32).saturating_mul(4).clamp(64, 256);
        let mut cursor: Option<PageStart> = None;
        let mut out = Vec::new();

        loop {
            let (keys, next_cursor) = self
                .table
                .query_index_page(
                    Index::Work,
                    SAML_PARTICIPANT_WORK_PK,
                    &until,
                    page_size,
                    cursor,
                )
                .await?;
            if keys.is_empty() {
                break;
            }
            let items = self.table.get_many(&keys).await?;
            let mut candidates: Vec<(Key, Item, Uuid)> = Vec::new();
            let mut session_keys: Vec<Key> = Vec::new();
            for (key, item) in keys.into_iter().zip(items) {
                let Some(item) = item else { continue };
                if item.opt_time("finished_at")?.is_some() {
                    continue;
                }
                if item.time("next_attempt_at")? > ts {
                    continue;
                }
                let session_id = item.uuid("session_id")?;
                session_keys.push(session_key(session_id));
                candidates.push((key, item, session_id));
            }
            let sessions = if session_keys.is_empty() {
                Vec::new()
            } else {
                self.table.get_many(&session_keys).await?
            };
            for ((key, item, _), session) in candidates.into_iter().zip(sessions) {
                if out.len() >= limit as usize {
                    break;
                }
                let ended = match session {
                    None => true,
                    Some(s) => s.opt_time("revoked_at")?.is_some(),
                };
                if !ended {
                    continue;
                }
                let update = Expr::new("SET next_attempt_at = :lease, wsk = :wsk, v = v + :one")
                    .value(":lease", lease_until)
                    .value(":wsk", time_key(lease_until))
                    .value(":one", 1);
                let cond =
                    Expr::at_revision(item.revision()?).and("attribute_not_exists(finished_at)");
                if let Some(updated) = self.table.update(key, update, Some(cond)).await? {
                    out.push(participant_from(&updated)?);
                }
            }
            if out.len() >= limit as usize {
                break;
            }
            cursor = next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        Ok(out)
    }

    async fn participant_failed(
        &self,
        id: Uuid,
        retry_in: Option<Duration>,
        reason: &str,
    ) -> Result<(), Error> {
        let ts = now();
        let update = match retry_in {
            Some(delay) => {
                let next = ts + delay;
                Expr::new(
                    "SET attempts = attempts + :one, last_error = :err, \
                     next_attempt_at = :next, wsk = :wsk",
                )
                .value(":one", 1)
                .value(":err", reason)
                .value(":next", next)
                .value(":wsk", time_key(next))
            }
            None => Expr::new(
                "SET attempts = attempts + :one, last_error = :err, finished_at = :now \
                 REMOVE wpk, wsk",
            )
            .value(":one", 1)
            .value(":err", reason)
            .value(":now", ts),
        };
        self.table
            .update(participant_key(id), update, Some(Expr::exists()))
            .await?;
        Ok(())
    }

    async fn prune_participants(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}

#[async_trait]
impl SamlNameIdStore for DynamoSamlStore {
    async fn persistent_name_id(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        entity_id: &str,
        candidate: &str,
    ) -> Result<String, Error> {
        let kc = super::keycloak::DynamoKeycloakStore::new(self.table.clone());
        if let Some(attrs) = kc
            .user_attributes(org_id, &[user_id])
            .await?
            .get(&user_id)
            .and_then(serde_json::Value::as_object)
        {
            let first_non_empty = |key: &str| {
                attrs
                    .get(key)
                    .and_then(serde_json::Value::as_array)
                    .and_then(|values| values.first())
                    .and_then(serde_json::Value::as_str)
                    .filter(|value| !value.is_empty())
            };
            let own = hekatekey_identity::saml::name_id::persistent_attribute(entity_id);
            let wildcard = hekatekey_identity::saml::name_id::persistent_attribute("*");
            if let Some(existing) = first_non_empty(&own).or_else(|| first_non_empty(&wildcard)) {
                return Ok(existing.to_string());
            }
        }
        let key = name_id_key(org_id, user_id, entity_id);
        let item = Item::new(key.clone(), "saml_name_id").with("name_id", candidate);
        if self.table.put(item, Some(Expr::absent())).await? {
            return Ok(candidate.to_string());
        }
        match self.table.get(key).await? {
            Some(existing) => Ok(existing.str("name_id")?.to_string()),
            None => Ok(candidate.to_string()),
        }
    }
}
