//! A small LDAP server for the federation tests: real TCP and TLS, the
//! operations the client uses, and the ways a directory misbehaves. It
//! answers as a directory does where that matters to the client: a bind
//! without a password succeeds, and pages go with their connection.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rasn::prelude::*;
use rasn_ldap as wire;
use rasn_ldap::{LdapMessage, ProtocolOp, ResultCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ldap::connection::{PagedResults, PasswordModify};

const PAGED_RESULTS: &[u8] = b"1.2.840.113556.1.4.319";

/// How the server is spoken to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Tls,
    StartTls,
    Plain,
}

/// What a directory may do wrong.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Every connection is closed at once.
    Down,
    /// Requests are read and never answered.
    Silent,
    /// Searches answer with a referral to another server.
    Refers,
    /// StartTLS is refused.
    NoStartTls,
    /// Someone in between adds an answer after StartTLS, in the clear.
    Injects,
    /// Searches answer with a message of unlimited size.
    Endless,
    /// Searches fail (52, unavailable).
    Unavailable,
    /// Searches answer something that is not LDAP.
    Garbage,
    /// Paged searches never come to an end.
    EndlessPages,
    /// Paged searches answer the same page with the same cookie again.
    SamePage,
    /// Its password policy accepts none.
    RefusesPasswords,
    /// Changes of the account's control attributes are refused, those of its
    /// password not.
    KeepsControl,
    /// Changes are made, and the connection closed instead of an answer.
    LosesAnswers,
}

pub struct TestEntry {
    pub dn: String,
    /// By name, as written.
    pub attributes: BTreeMap<String, Vec<Vec<u8>>>,
}

#[derive(Default)]
struct State {
    entries: Vec<TestEntry>,
    fault: Option<Fault>,
    active_directory: bool,
    connections: usize,
    /// Of every bind, the name and the password.
    binds: Vec<(String, String)>,
    /// The filters and page sizes of every search.
    searches: Vec<(String, Option<u32>)>,
    /// Searches for everyone wait, and how many did.
    held: bool,
    waiting: usize,
}

/// The directory's own account.
pub const BIND_DN: &str = "cn=reader,dc=example,dc=org";
pub const BIND_PASSWORD: &str = "reader-password";
pub const PEOPLE: &str = "ou=people,dc=example,dc=org";
pub const GROUPS: &str = "ou=groups,dc=example,dc=org";

pub struct TestLdap {
    pub port: u16,
    pub ca_der: Vec<u8>,
    security: Security,
    state: Arc<Mutex<State>>,
}

impl TestLdap {
    /// A server for `localhost`, with the bind account and no one else.
    pub async fn start(security: Security) -> Self {
        Self::start_for(security, "localhost").await
    }

    /// A server whose certificate is for `name`.
    pub async fn start_for(security: Security, name: &str) -> Self {
        let (ca_der, acceptor) = super::tls::acceptor(&[name], false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = TestLdap {
            port: listener.local_addr().unwrap().port(),
            ca_der,
            security,
            state: Arc::default(),
        };
        server.add("dc=example,dc=org", &[("objectClass", "domain")]);
        for base in [PEOPLE, GROUPS] {
            server.add(base, &[("objectClass", "organizationalUnit")]);
        }
        server.add(
            BIND_DN,
            &[("objectClass", "person"), ("userPassword", BIND_PASSWORD)],
        );
        let state = server.state.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (state, acceptor) = (state.clone(), acceptor.clone());
                state.lock().unwrap().connections += 1;
                tokio::spawn(async move {
                    match security {
                        Security::Tls => {
                            if let Ok(tls) = acceptor.accept(tcp).await {
                                serve(tls, &state).await;
                            }
                        }
                        Security::Plain => {
                            serve(tcp, &state).await;
                        }
                        Security::StartTls => {
                            if let Some(tcp) = serve(tcp, &state).await {
                                if let Ok(tls) = acceptor.accept(tcp).await {
                                    serve(tls, &state).await;
                                }
                            }
                        }
                    }
                });
            }
        });
        server
    }

    pub fn url(&self) -> String {
        let scheme = match self.security {
            Security::Tls => "ldaps",
            _ => "ldap",
        };
        format!("{scheme}://localhost:{}", self.port)
    }

    /// Bind failures and password changes as Active Directory has them.
    pub fn as_active_directory(self) -> Self {
        self.state.lock().unwrap().active_directory = true;
        self
    }

    pub fn fault(&self, fault: Option<Fault>) {
        self.state.lock().unwrap().fault = fault;
    }

    pub fn add(&self, dn: &str, attributes: &[(&str, &str)]) {
        let mut entry = TestEntry {
            dn: dn.into(),
            attributes: BTreeMap::new(),
        };
        for (name, value) in attributes {
            entry
                .attributes
                .entry(name.to_string())
                .or_default()
                .push(value.as_bytes().to_vec());
        }
        self.state.lock().unwrap().entries.push(entry);
    }

    /// A person `uid=<uid>` below [`PEOPLE`]; its identifier.
    pub fn add_person(&self, uid: &str, password: &str) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        self.add(
            &format!("uid={uid},{PEOPLE}"),
            &[
                ("objectClass", "inetOrgPerson"),
                ("objectClass", "organizationalPerson"),
                ("entryUUID", &id),
                ("uid", uid),
                ("cn", uid),
                ("sn", "Silva"),
                ("mail", &format!("{uid}@directory.example")),
                ("userPassword", password),
                ("modifyTimestamp", "20260101000000Z"),
            ],
        );
        id
    }

    /// A `groupOfNames` below [`GROUPS`] with the people and groups named.
    pub fn add_group(&self, name: &str, members: &[&str]) {
        let mut attributes = vec![("objectClass", "groupOfNames"), ("cn", name)];
        attributes.extend(members.iter().map(|member| ("member", *member)));
        self.add(&format!("cn={name},{GROUPS}"), &attributes);
    }

    /// Replace the values of an attribute; none removes it.
    pub fn set(&self, dn: &str, attribute: &str, values: &[&str]) {
        let values = values.iter().map(|value| value.as_bytes().to_vec());
        self.set_bytes(dn, attribute, values.collect());
    }

    pub fn set_bytes(&self, dn: &str, attribute: &str, values: Vec<Vec<u8>>) {
        self.edit(dn, |entry| {
            entry
                .attributes
                .retain(|name, _| !name.eq_ignore_ascii_case(attribute));
            if !values.is_empty() {
                entry.attributes.insert(attribute.into(), values);
            }
        });
    }

    fn edit(&self, dn: &str, edit: impl FnOnce(&mut TestEntry)) {
        let mut state = self.state.lock().unwrap();
        let entry = state
            .entries
            .iter_mut()
            .find(|entry| entry.dn.eq_ignore_ascii_case(dn));
        edit(entry.unwrap_or_else(|| panic!("no entry {dn}")));
    }

    pub fn rename(&self, dn: &str, new: &str) {
        self.edit(dn, |entry| entry.dn = new.into());
    }

    pub fn remove(&self, dn: &str) {
        let mut state = self.state.lock().unwrap();
        state
            .entries
            .retain(|entry| !entry.dn.eq_ignore_ascii_case(dn));
    }

    pub fn values(&self, dn: &str, attribute: &str) -> Vec<String> {
        let state = self.state.lock().unwrap();
        let entry = state
            .entries
            .iter()
            .find(|entry| entry.dn.eq_ignore_ascii_case(dn));
        entry
            .map(|entry| {
                values(entry, attribute)
                    .map(|value| String::from_utf8_lossy(value).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn connections(&self) -> usize {
        self.state.lock().unwrap().connections
    }

    /// Whether searches for every user wait from now on.
    pub fn hold_everyone(&self, held: bool) {
        self.state.lock().unwrap().held = held;
    }

    /// Until a search for every user waits.
    pub async fn everyone_is_held(&self) {
        while self.state.lock().unwrap().waiting == 0 {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// The binds asked for since the last call: name and password.
    pub fn take_binds(&self) -> Vec<(String, String)> {
        std::mem::take(&mut self.state.lock().unwrap().binds)
    }

    /// The searches since the last call: filter and page size.
    pub fn take_searches(&self) -> Vec<(String, Option<u32>)> {
        std::mem::take(&mut self.state.lock().unwrap().searches)
    }
}

fn values<'a>(entry: &'a TestEntry, attribute: &'a str) -> impl Iterator<Item = &'a Vec<u8>> {
    entry
        .attributes
        .iter()
        .filter(move |(name, _)| name.eq_ignore_ascii_case(attribute))
        .flat_map(|(_, values)| values)
}

async fn read_message(stream: &mut (impl AsyncRead + Unpin)) -> Option<LdapMessage> {
    let mut bytes = vec![stream.read_u8().await.ok()?, stream.read_u8().await.ok()?];
    let mut length = usize::from(bytes[1]);
    if length > 0x80 {
        let octets = length - 0x80;
        length = 0;
        for _ in 0..octets {
            let byte = stream.read_u8().await.ok()?;
            bytes.push(byte);
            length = length << 8 | usize::from(byte);
        }
    }
    let start = bytes.len();
    bytes.resize(start + length, 0);
    stream.read_exact(&mut bytes[start..]).await.ok()?;
    rasn::ber::decode(&bytes).ok()
}

fn result(code: ResultCode, message: &str) -> wire::LdapResult {
    wire::LdapResult::new(code, "".into(), message.into())
}

fn bytes(message: &LdapMessage) -> Vec<u8> {
    rasn::ber::encode(message).unwrap()
}

/// Serves until the connection ends (`None`) or turns to TLS (the stream).
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: &Mutex<State>,
) -> Option<S> {
    // Of the paged search under way: its cookie, and what is left of it.
    let mut paged: Option<(Vec<u8>, Vec<ProtocolOp>)> = None;
    loop {
        let fault = state.lock().unwrap().fault;
        if fault == Some(Fault::Down) {
            return None;
        }
        let message = read_message(&mut stream).await?;
        let fault = state.lock().unwrap().fault;
        match fault {
            Some(Fault::Down) => return None,
            Some(Fault::Silent) => continue,
            _ => {}
        }
        let id = message.message_id;
        let searching = matches!(message.protocol_op, ProtocolOp::SearchRequest(_));
        let mut start_tls = false;
        let answers: Vec<LdapMessage> = match message.protocol_op {
            ProtocolOp::UnbindRequest(_) => return None,
            _ if searching && fault == Some(Fault::Garbage) => {
                stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    .await
                    .ok()?;
                continue;
            }
            _ if searching && fault == Some(Fault::Endless) => {
                stream
                    .write_all(&[0x30, 0x84, 0x7f, 0xff, 0xff, 0xff])
                    .await
                    .ok()?;
                continue;
            }
            ProtocolOp::BindRequest(request) => {
                let (code, text) = bind(&request, &mut state.lock().unwrap());
                let response =
                    wire::BindResponse::new(code, "".into(), text.as_str().into(), None, None);
                vec![LdapMessage::new(id, ProtocolOp::BindResponse(response))]
            }
            ProtocolOp::ExtendedReq(request) => {
                start_tls = request.request_name.as_ref() == b"1.3.6.1.4.1.1466.20037"
                    && fault != Some(Fault::NoStartTls);
                let modified = !start_tls
                    && request.request_name.as_ref() == b"1.3.6.1.4.1.4203.1.11.1"
                    && set_password(request.request_value, &mut state.lock().unwrap());
                let code = if start_tls || modified {
                    ResultCode::Success
                } else {
                    ResultCode::UnwillingToPerform
                };
                let response = wire::ExtendedResponse {
                    result_code: code,
                    matched_dn: "".into(),
                    diagnostic_message: "".into(),
                    referral: None,
                    response_name: None,
                    response_value: None,
                };
                vec![LdapMessage::new(id, ProtocolOp::ExtendedResp(response))]
            }
            ProtocolOp::ModifyRequest(request) => {
                let code = modify(request, &mut state.lock().unwrap());
                let response = wire::ModifyResponse(result(code, ""));
                vec![LdapMessage::new(id, ProtocolOp::ModifyResponse(response))]
            }
            ProtocolOp::SearchRequest(request) => {
                let page = message.controls.into_iter().flatten().find_map(|control| {
                    (control.control_type.as_ref() == PAGED_RESULTS)
                        .then(|| rasn::ber::decode::<PagedResults>(&control.control_value?).ok())?
                });
                if is_everyone(&request) && state.lock().unwrap().held {
                    state.lock().unwrap().waiting += 1;
                    while state.lock().unwrap().held {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    state.lock().unwrap().waiting -= 1;
                }
                search(id, &request, page, &mut state.lock().unwrap(), &mut paged)
            }
            _ => return None,
        };
        let changes = matches!(
            answers[..],
            [LdapMessage {
                protocol_op: ProtocolOp::ModifyResponse(_) | ProtocolOp::ExtendedResp(_),
                ..
            }]
        );
        if changes && fault == Some(Fault::LosesAnswers) {
            return None;
        }
        let mut out: Vec<u8> = answers.iter().flat_map(bytes).collect();
        if start_tls && fault == Some(Fault::Injects) {
            let response =
                wire::BindResponse::new(ResultCode::Success, "".into(), "".into(), None, None);
            out.extend(bytes(&LdapMessage::new(
                2,
                ProtocolOp::BindResponse(response),
            )));
        }
        stream.write_all(&out).await.ok()?;
        stream.flush().await.ok()?;
        if start_tls {
            return Some(stream);
        }
    }
}

fn bind(request: &wire::BindRequest, state: &mut State) -> (ResultCode, String) {
    let wire::AuthenticationChoice::Simple(password) = &request.authentication else {
        return (ResultCode::AuthMethodNotSupported, String::new());
    };
    let text = String::from_utf8_lossy(password).into_owned();
    state.binds.push((request.name.0.clone(), text));
    if password.is_empty() {
        // RFC 4513 §5.1.2: anonymous, whatever the name.
        return (ResultCode::Success, String::new());
    }
    let active_directory = state.active_directory;
    let refuse = |data: &str| {
        let message = if active_directory {
            format!("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data {data}, v3839")
        } else {
            String::new()
        };
        (ResultCode::InvalidCredentials, message)
    };
    let entry = state
        .entries
        .iter()
        .find(|entry| entry.dn.eq_ignore_ascii_case(&request.name));
    let Some(entry) = entry else {
        return refuse("525");
    };
    if !values(entry, "userPassword").any(|known| known.as_slice() == password.as_ref()) {
        return refuse("52e");
    }
    if active_directory {
        let is = |attribute: &str, value: &str| {
            values(entry, attribute).any(|found| found == value.as_bytes())
        };
        if is("userAccountControl", "514") {
            return refuse("533");
        }
        if is("pwdLastSet", "0") {
            return refuse("773");
        }
    }
    (ResultCode::Success, String::new())
}

fn set_password(value: Option<OctetString>, state: &mut State) -> bool {
    let request: Option<PasswordModify> =
        value.and_then(|value| rasn::ber::decode(value.as_ref()).ok());
    let Some((Some(user), Some(new))) = request.map(|request| (request.user, request.new)) else {
        return false;
    };
    let entry = state
        .entries
        .iter_mut()
        .find(|entry| entry.dn.as_bytes().eq_ignore_ascii_case(&user));
    entry.is_some_and(|entry| {
        entry
            .attributes
            .insert("userPassword".into(), vec![new.to_vec()]);
        true
    })
}

fn modify(request: wire::ModifyRequest, state: &mut State) -> ResultCode {
    let active_directory = state.active_directory;
    let keeps_control = state.fault == Some(Fault::KeepsControl);
    let is_control = |change: &wire::ModifyRequestChanges| {
        let name = &change.modification.r#type;
        name.eq_ignore_ascii_case("pwdLastSet") || name.eq_ignore_ascii_case("userAccountControl")
    };
    if keeps_control && request.changes.iter().any(is_control) {
        return ResultCode::UnwillingToPerform;
    }
    let is_password = |change: &wire::ModifyRequestChanges| {
        let name = &change.modification.r#type;
        name.eq_ignore_ascii_case("unicodePwd")
    };
    if state.fault == Some(Fault::RefusesPasswords) && request.changes.iter().any(is_password) {
        return ResultCode::UnwillingToPerform;
    }
    let Some(entry) = state
        .entries
        .iter_mut()
        .find(|entry| entry.dn.eq_ignore_ascii_case(&request.object))
    else {
        return ResultCode::NoSuchObject;
    };
    for change in request.changes {
        let mut name = change.modification.r#type.0;
        let mut new: Vec<Vec<u8>> = change
            .modification
            .vals
            .to_vec()
            .into_iter()
            .map(|value| value.to_vec())
            .collect();
        if active_directory && name.eq_ignore_ascii_case("unicodePwd") {
            // In quotes, in UTF-16.
            let units: Vec<u16> = new[0]
                .chunks(2)
                .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                .collect();
            let quoted = String::from_utf16(&units).unwrap();
            let password = quoted.strip_prefix('"').and_then(|q| q.strip_suffix('"'));
            let Some(password) = password.filter(|password| password.len() >= 7) else {
                return ResultCode::UnwillingToPerform;
            };
            new = vec![password.as_bytes().to_vec()];
            name = "userPassword".into();
        }
        let known = entry
            .attributes
            .keys()
            .find(|known| known.eq_ignore_ascii_case(&name))
            .cloned()
            .unwrap_or(name);
        match change.operation {
            wire::ChangeOperation::Replace if !new.is_empty() => {
                entry.attributes.insert(known, new);
            }
            wire::ChangeOperation::Add => entry.attributes.entry(known).or_default().extend(new),
            _ if new.is_empty() => {
                entry.attributes.remove(&known);
            }
            _ => {
                if let Some(values) = entry.attributes.get_mut(&known) {
                    values.retain(|value| !new.contains(value));
                }
            }
        }
    }
    ResultCode::Success
}

/// A search for every user, and not for some by name or identifier.
fn is_everyone(request: &wire::SearchRequest) -> bool {
    let filter = written(&request.filter);
    let of_some = ["(entryUUID=", "(uid=", "(mail="];
    request.scope != wire::SearchRequestScope::BaseObject
        && request.base_object.eq_ignore_ascii_case(PEOPLE)
        && !of_some.iter().any(|name| filter.contains(name))
}

/// A page of people nobody has seen before, or (`same`) always the first one,
/// and that there are more.
fn endless(id: u32, size: u32, same: bool) -> Vec<LdapMessage> {
    let mut answers = Vec::new();
    for at in 0..size {
        let person = if same {
            uuid::Uuid::from_u128(u128::from(at))
        } else {
            uuid::Uuid::new_v4()
        };
        let person = person.to_string();
        let attributes = ["entryUUID", "uid"].map(|name| {
            let values: Vec<OctetString> = vec![person.clone().into_bytes().into()];
            wire::PartialAttribute::new(name.into(), values.into())
        });
        let dn = format!("uid={person},{PEOPLE}");
        let found = wire::SearchResultEntry::new(dn.as_str().into(), attributes.to_vec());
        answers.push(LdapMessage::new(id, ProtocolOp::SearchResEntry(found)));
    }
    let done = wire::SearchResultDone(result(ResultCode::Success, ""));
    let mut done = LdapMessage::new(id, ProtocolOp::SearchResDone(done));
    done.controls = Some(vec![paged_control(b"more".to_vec())]);
    answers.push(done);
    answers
}

fn paged_control(cookie: Vec<u8>) -> wire::Control {
    let value = PagedResults {
        size: 0,
        cookie: cookie.into(),
    };
    let value = rasn::ber::encode(&value).unwrap();
    wire::Control::new(PAGED_RESULTS.to_vec().into(), false, Some(value.into()))
}

fn search(
    id: u32,
    request: &wire::SearchRequest,
    page: Option<PagedResults>,
    state: &mut State,
    paged: &mut Option<(Vec<u8>, Vec<ProtocolOp>)>,
) -> Vec<LdapMessage> {
    state.searches.push((
        written(&request.filter),
        page.as_ref().map(|page| page.size),
    ));
    let done = |code| {
        LdapMessage::new(
            id,
            ProtocolOp::SearchResDone(wire::SearchResultDone(result(code, ""))),
        )
    };
    match state.fault {
        Some(Fault::Refers) => {
            let mut referral = result(ResultCode::Referral, "");
            referral.referral = Some(vec!["ldap://elsewhere.example/".into()]);
            return vec![LdapMessage::new(
                id,
                ProtocolOp::SearchResDone(wire::SearchResultDone(referral)),
            )];
        }
        Some(Fault::Unavailable) => return vec![done(ResultCode::Unavailable)],
        Some(fault @ (Fault::EndlessPages | Fault::SamePage)) if is_everyone(request) => {
            // More than was asked for when no pages were.
            let size = page.map_or(100, |page| page.size);
            return endless(id, size, fault == Fault::SamePage);
        }
        _ => {}
    }
    let base = request.base_object.to_ascii_lowercase();
    if !state
        .entries
        .iter()
        .any(|entry| entry.dn.eq_ignore_ascii_case(&base))
    {
        return vec![done(ResultCode::NoSuchObject)];
    }
    let continued = page.as_ref().filter(|page| !page.cookie.is_empty());
    let mut left = match continued {
        Some(page) => match paged.take() {
            // Only known on the connection it was given on.
            Some((cookie, left)) if cookie == page.cookie.as_ref() => left,
            _ => return vec![done(ResultCode::UnwillingToPerform)],
        },
        None => {
            let within = |dn: &str| {
                let dn = dn.to_ascii_lowercase();
                let below = dn.strip_suffix(&format!(",{base}"));
                match request.scope {
                    wire::SearchRequestScope::BaseObject => dn == base,
                    wire::SearchRequestScope::SingleLevel => {
                        below.is_some_and(|rdn| !rdn.contains(','))
                    }
                    _ => dn == base || below.is_some(),
                }
            };
            state
                .entries
                .iter()
                .filter(|entry| within(&entry.dn) && matches(entry, &request.filter, state))
                .map(|entry| found(entry, &request.attributes))
                .collect()
        }
    };
    let limit = match request.size_limit {
        0 => usize::MAX,
        limit => limit as usize,
    };
    let size = page.as_ref().map_or(usize::MAX, |page| page.size as usize);
    let rest = left.split_off(left.len().min(size).min(limit));
    let mut last = done(if left.len() == limit && !rest.is_empty() {
        ResultCode::SizeLimitExceeded
    } else {
        ResultCode::Success
    });
    if page.is_some() {
        let cookie = if rest.is_empty() {
            Vec::new()
        } else {
            uuid::Uuid::new_v4().as_bytes().to_vec()
        };
        last.controls = Some(vec![paged_control(cookie.clone())]);
        *paged = Some((cookie, rest));
    }
    let mut answers: Vec<LdapMessage> = left
        .into_iter()
        .map(|entry| LdapMessage::new(id, entry))
        .collect();
    answers.push(last);
    answers
}

fn found(entry: &TestEntry, wanted: &[wire::LdapString]) -> ProtocolOp {
    let attributes = entry
        .attributes
        .iter()
        .filter(|(name, _)| {
            wanted
                .iter()
                .any(|wanted| wanted.eq_ignore_ascii_case(name))
        })
        .map(|(name, values)| {
            let values: Vec<OctetString> = values.iter().cloned().map(Into::into).collect();
            wire::PartialAttribute::new(name.as_str().into(), values.into())
        })
        .collect();
    ProtocolOp::SearchResEntry(wire::SearchResultEntry::new(
        entry.dn.as_str().into(),
        attributes,
    ))
}

fn matches(entry: &TestEntry, filter: &wire::Filter, state: &State) -> bool {
    let compare = |assertion: &wire::AttributeValueAssertion, test: fn(&[u8], &[u8]) -> bool| {
        let wanted = assertion.assertion_value.to_ascii_lowercase();
        values(entry, &assertion.attribute_desc)
            .any(|value| test(&value.to_ascii_lowercase(), &wanted))
    };
    match filter {
        wire::Filter::And(parts) => parts
            .to_vec()
            .iter()
            .all(|part| matches(entry, part, state)),
        wire::Filter::Or(parts) => parts
            .to_vec()
            .iter()
            .any(|part| matches(entry, part, state)),
        wire::Filter::Not(part) => !matches(entry, part, state),
        wire::Filter::Present(name) => values(entry, name).next().is_some(),
        wire::Filter::EqualityMatch(assertion) => compare(assertion, |a, b| a == b),
        wire::Filter::GreaterOrEqual(assertion) => compare(assertion, |a, b| a >= b),
        wire::Filter::LessOrEqual(assertion) => compare(assertion, |a, b| a <= b),
        // Active Directory's rule in chain, and nothing else.
        wire::Filter::ExtensibleMatch(rule) => {
            let member = String::from_utf8_lossy(&rule.match_value).into_owned();
            in_chain(entry, &member, state, 0)
        }
        _ => false,
    }
}

fn in_chain(group: &TestEntry, member: &str, state: &State, depth: usize) -> bool {
    depth < 20
        && values(group, "member").any(|value| {
            let value = String::from_utf8_lossy(value);
            value.eq_ignore_ascii_case(member)
                || state.entries.iter().any(|entry| {
                    entry.dn.eq_ignore_ascii_case(&value)
                        && in_chain(entry, member, state, depth + 1)
                })
        })
}

/// A filter's equalities, to look at in tests.
fn written(filter: &wire::Filter) -> String {
    match filter {
        wire::Filter::And(parts) | wire::Filter::Or(parts) => {
            parts.to_vec().iter().map(|part| written(part)).collect()
        }
        wire::Filter::EqualityMatch(assertion) => format!(
            "({}={})",
            assertion.attribute_desc.0,
            String::from_utf8_lossy(&assertion.assertion_value)
        ),
        wire::Filter::GreaterOrEqual(assertion) => format!("({}>=)", assertion.attribute_desc.0),
        _ => String::new(),
    }
}
