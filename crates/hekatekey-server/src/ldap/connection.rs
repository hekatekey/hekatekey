//! One LDAP connection (RFC 4511): opened through [`Outbound`], one
//! operation at a time, every message bounded and waited for no longer than
//! the directory's timeout.

use std::collections::BTreeMap;
use std::time::Duration;

use hekatekey_identity::ldap::client::{Change, DirectoryError, Entry, Scope, Search};
use hekatekey_identity::ldap::config::{Connection as Settings, Server, Tls, MAX_PAGE};
use hekatekey_identity::ldap::filter::Filter;
use rasn::prelude::*;
use rasn_ldap as wire;
use rasn_ldap::{LdapMessage, ProtocolOp, ResultCode};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use zeroize::Zeroize;

use crate::outbound::{Outbound, OutboundError};

/// The largest message read: a group with some 100,000 members.
const MAX_MESSAGE: usize = 8 * 1024 * 1024;
/// The most read before the entries are used.
const MAX_BYTES: usize = 64 * 1024 * 1024;
/// The most read for each entry asked for.
const BYTES_PER_ENTRY: usize = 1024 * 1024;
/// The longest one page may take, however steadily it comes.
const MAX_PAGE_TIME: Duration = Duration::from_secs(120);
/// Pages without an entry before a server is not believed.
const MAX_EMPTY_PAGES: usize = 100;

const START_TLS: &str = "1.3.6.1.4.1.1466.20037";
const PASSWORD_MODIFY: &str = "1.3.6.1.4.1.4203.1.11.1";
const PAGED_RESULTS: &str = "1.2.840.113556.1.4.319";

/// `realSearchControlValue` (RFC 2696).
#[derive(AsnType, Encode, Decode, Debug, Clone)]
pub(crate) struct PagedResults {
    pub size: u32,
    pub cookie: OctetString,
}

/// `PasswdModifyRequestValue` (RFC 3062).
#[derive(AsnType, Encode, Decode, Debug, Clone)]
pub(crate) struct PasswordModify {
    #[rasn(tag(0))]
    pub user: Option<OctetString>,
    #[rasn(tag(1))]
    pub old: Option<OctetString>,
    #[rasn(tag(2))]
    pub new: Option<OctetString>,
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub(super) struct Connection {
    stream: Box<dyn Stream>,
    /// Read, not consumed yet.
    buffer: Vec<u8>,
    last_id: u32,
    read_timeout: Duration,
}

fn not_connected(e: OutboundError) -> DirectoryError {
    match e {
        OutboundError::ForbiddenAddress => DirectoryError::ForbiddenAddress,
        OutboundError::Resolve => DirectoryError::UnknownHost,
        OutboundError::Timeout => DirectoryError::Timeout,
        _ => DirectoryError::Connect,
    }
}

/// `result` of an operation, as an error unless it succeeded.
fn check(code: ResultCode, message: &str) -> Result<(), DirectoryError> {
    if code == ResultCode::Success {
        return Ok(());
    }
    Err(DirectoryError::Result {
        code: code as u32,
        message: message
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect(),
    })
}

impl Connection {
    /// Connects to the first of the servers that answers. An encrypted
    /// connection that fails is never tried without encryption.
    pub(super) async fn open(
        outbound: &Outbound,
        settings: &Settings,
    ) -> Result<Self, DirectoryError> {
        let mut error = DirectoryError::Connect;
        for server in &settings.servers {
            match Self::open_one(outbound, settings, server).await {
                Ok(connection) => return Ok(connection),
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    async fn open_one(
        outbound: &Outbound,
        settings: &Settings,
        server: &Server,
    ) -> Result<Self, DirectoryError> {
        if server.tls == Tls::None && !outbound.allows_plaintext_ldap() {
            return Err(DirectoryError::Plaintext);
        }
        let connect_timeout = settings.connect_timeout;
        let tcp = outbound
            .connect(&server.host, server.port, connect_timeout)
            .await
            .map_err(not_connected)?;
        let over = |stream: Box<dyn Stream>| Connection {
            stream,
            buffer: Vec::new(),
            last_id: 0,
            read_timeout: settings.read_timeout,
        };
        let tcp = match server.tls {
            Tls::None => return Ok(over(Box::new(tcp))),
            Tls::Implicit => tcp,
            Tls::StartTls => {
                let mut plain = over(Box::new(tcp));
                plain.start_tls().await?;
                // What came after the answer came before the encryption:
                // whoever is in between may have written it.
                if !plain.buffer.is_empty() {
                    return Err(DirectoryError::Protocol);
                }
                return Self::encrypt(outbound, server, plain.stream, connect_timeout)
                    .await
                    .map(over);
            }
        };
        Self::encrypt(outbound, server, Box::new(tcp), connect_timeout)
            .await
            .map(over)
    }

    async fn encrypt(
        outbound: &Outbound,
        server: &Server,
        stream: Box<dyn Stream>,
        timeout: Duration,
    ) -> Result<Box<dyn Stream>, DirectoryError> {
        let host = server.host.trim_end_matches('.').to_string();
        let name = ServerName::try_from(host)
            .map_err(|_| DirectoryError::Tls("the host name cannot be verified".into()))?;
        let connector = outbound.connector().clone();
        struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
        impl<T> Drop for AbortOnDrop<T> {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        // Run the TLS handshake on a fresh task so deep caller stacks do not
        // overflow a worker stack during ML-KEM-768 decapsulation in debug builds.
        // Abort the spawned task if the timeout fires or this future is dropped.
        let mut handshake = AbortOnDrop(tokio::spawn(async move {
            connector.connect(name, stream).await
        }));
        match tokio::time::timeout(timeout, &mut handshake.0).await {
            Err(_) => Err(DirectoryError::Timeout),
            Ok(Ok(Ok(tls))) => Ok(Box::new(tls)),
            Ok(Ok(Err(e))) => Err(DirectoryError::Tls(e.to_string())),
            Ok(Err(_)) => Err(DirectoryError::Tls("tls handshake task aborted".into())),
        }
    }

    async fn start_tls(&mut self) -> Result<(), DirectoryError> {
        self.extended(START_TLS, None).await
    }

    async fn extended(&mut self, oid: &str, value: Option<Vec<u8>>) -> Result<(), DirectoryError> {
        let request = ProtocolOp::ExtendedReq(wire::ExtendedRequest {
            request_name: OctetString::from(oid.as_bytes().to_vec()),
            request_value: value.map(OctetString::from),
        });
        match self.call(request).await? {
            ProtocolOp::ExtendedResp(response) => {
                check(response.result_code, &response.diagnostic_message)
            }
            _ => Err(DirectoryError::Protocol),
        }
    }

    /// The result code and diagnostic message of a simple bind. The caller
    /// has refused an empty password.
    pub(super) async fn bind(
        &mut self,
        dn: &str,
        password: &str,
    ) -> Result<(ResultCode, String), DirectoryError> {
        debug_assert!(!password.is_empty());
        let request = ProtocolOp::BindRequest(wire::BindRequest::new(
            3,
            dn.into(),
            wire::AuthenticationChoice::Simple(password.as_bytes().to_vec().into()),
        ));
        match self.call(request).await? {
            ProtocolOp::BindResponse(response) => {
                Ok((response.result_code, response.diagnostic_message.0))
            }
            _ => Err(DirectoryError::Protocol),
        }
    }

    pub(super) async fn modify(
        &mut self,
        dn: &str,
        changes: &[Change],
    ) -> Result<(), DirectoryError> {
        let changes = changes
            .iter()
            .map(|change| {
                let (operation, attribute, values) = match change {
                    Change::Add(attribute, values) => {
                        (wire::ChangeOperation::Add, attribute, values)
                    }
                    Change::Delete(attribute, values) => {
                        (wire::ChangeOperation::Delete, attribute, values)
                    }
                    Change::Replace(attribute, values) => {
                        (wire::ChangeOperation::Replace, attribute, values)
                    }
                };
                let values: Vec<_> = values.iter().cloned().map(OctetString::from).collect();
                wire::ModifyRequestChanges {
                    operation,
                    modification: wire::PartialAttribute::new(
                        attribute.as_str().into(),
                        values.into(),
                    ),
                }
            })
            .collect();
        let request = ProtocolOp::ModifyRequest(wire::ModifyRequest {
            object: dn.into(),
            changes,
        });
        match self.call(request).await? {
            ProtocolOp::ModifyResponse(wire::ModifyResponse(result)) => {
                check(result.result_code, &result.diagnostic_message)
            }
            _ => Err(DirectoryError::Protocol),
        }
    }

    pub(super) async fn set_password(
        &mut self,
        dn: &str,
        password: &str,
    ) -> Result<(), DirectoryError> {
        let value = rasn::ber::encode(&PasswordModify {
            user: Some(dn.as_bytes().to_vec().into()),
            old: None,
            new: Some(password.as_bytes().to_vec().into()),
        })
        .map_err(|_| DirectoryError::Protocol)?;
        self.extended(PASSWORD_MODIFY, Some(value)).await
    }

    /// Tell the server nothing follows.
    pub(super) async fn close(mut self) {
        let _ = self
            .send(ProtocolOp::UnbindRequest(wire::UnbindRequest), None)
            .await;
    }

    /// The next page of `search`, and the cookie for the one after.
    pub(super) async fn page(
        &mut self,
        search: &Search,
        paging: &mut Paging,
    ) -> Result<Vec<Entry>, DirectoryError> {
        let max_bytes = search.limit.saturating_add(1);
        let max_bytes = max_bytes.saturating_mul(BYTES_PER_ENTRY).min(MAX_BYTES);
        let deadline = Instant::now() + MAX_PAGE_TIME;
        let controls = match (paging.size, &paging.cookie) {
            (Some(size), cookie) => {
                let value = rasn::ber::encode(&PagedResults {
                    size: u32::try_from(size).unwrap_or(u32::MAX),
                    cookie: cookie.clone().into(),
                })
                .map_err(|_| DirectoryError::Protocol)?;
                let oid = PAGED_RESULTS.as_bytes().to_vec().into();
                Some(vec![wire::Control::new(oid, true, Some(value.into()))])
            }
            (None, _) => None,
        };
        let id = match paging.running {
            // Without the control, one answer read in parts.
            Some(id) => id,
            None => {
                let request = ProtocolOp::SearchRequest(request(search, paging.size.is_some()));
                let id = self.send(request, controls).await?;
                paging.running = paging.size.is_none().then_some(id);
                id
            }
        };
        let mut entries = Vec::new();
        loop {
            if paging.size.is_none() && entries.len() >= MAX_PAGE {
                return Ok(entries);
            }
            let room = max_bytes.saturating_sub(paging.bytes);
            let (message, size) = self.receive(id, room).await?;
            paging.bytes += size;
            if Instant::now() > deadline {
                return Err(DirectoryError::Timeout);
            }
            match message.protocol_op {
                // The rest is not read.
                ProtocolOp::SearchResEntry(_) if paging.entries >= search.limit => {
                    paging.is_over = true;
                    return Ok(entries);
                }
                ProtocolOp::SearchResEntry(found) => {
                    paging.entries += 1;
                    entries.push(entry(found));
                }
                // Never followed.
                ProtocolOp::SearchResRef(_) => {}
                ProtocolOp::SearchResDone(wire::SearchResultDone(result)) => {
                    if result.result_code == ResultCode::SizeLimitExceeded {
                        return Err(DirectoryError::TooMany);
                    }
                    check(result.result_code, &result.diagnostic_message)?;
                    paging.running = None;
                    let cookie = match paging.size {
                        Some(_) => cookie(message.controls)?,
                        None => Vec::new(),
                    };
                    // The same page again. Not told by the cookie alone:
                    // 389 Directory Server gives one for the whole search.
                    let first = entries.first().map(|entry| entry.dn.clone());
                    if cookie == paging.cookie && first.is_some() && first == paging.first {
                        return Err(DirectoryError::Protocol);
                    }
                    paging.first = first;
                    paging.cookie = cookie;
                    paging.done = paging.cookie.is_empty();
                    paging.empty = if entries.is_empty() {
                        paging.empty + 1
                    } else {
                        0
                    };
                    if paging.empty > MAX_EMPTY_PAGES {
                        return Err(DirectoryError::Protocol);
                    }
                    return Ok(entries);
                }
                _ => return Err(DirectoryError::Protocol),
            }
        }
    }

    async fn call(&mut self, operation: ProtocolOp) -> Result<ProtocolOp, DirectoryError> {
        let id = self.send(operation, None).await?;
        Ok(self.receive(id, MAX_MESSAGE).await?.0.protocol_op)
    }

    async fn send(
        &mut self,
        operation: ProtocolOp,
        controls: Option<Vec<wire::Control>>,
    ) -> Result<u32, DirectoryError> {
        self.last_id += 1;
        let mut message = LdapMessage::new(self.last_id, operation);
        message.controls = controls;
        let mut bytes = rasn::ber::encode(&message).map_err(|_| DirectoryError::Protocol)?;
        let write = async {
            self.stream.write_all(&bytes).await?;
            self.stream.flush().await
        };
        let written = tokio::time::timeout(self.read_timeout, write).await;
        // It may hold a password.
        bytes.zeroize();
        match written {
            Ok(Ok(())) => Ok(self.last_id),
            Ok(Err(_)) => Err(DirectoryError::Connect),
            Err(_) => Err(DirectoryError::Timeout),
        }
    }

    /// The next message of up to `max` bytes, which must answer request
    /// `id`, and its size.
    async fn receive(
        &mut self,
        id: u32,
        max: usize,
    ) -> Result<(LdapMessage, usize), DirectoryError> {
        let bytes = tokio::time::timeout(self.read_timeout, self.read_message(max))
            .await
            .map_err(|_| DirectoryError::Timeout)??;
        let message = decode(&bytes)?;
        if message.message_id == 0 {
            // The only unsolicited message is the notice of disconnection.
            return Err(DirectoryError::Connect);
        }
        if message.message_id != id {
            return Err(DirectoryError::Protocol);
        }
        Ok((message, bytes.len()))
    }

    async fn read_message(&mut self, max: usize) -> Result<Vec<u8>, DirectoryError> {
        loop {
            if let Some(size) = message_size(&self.buffer)? {
                if size > max {
                    return Err(DirectoryError::TooLarge);
                }
                if self.buffer.len() >= size {
                    let rest = self.buffer.split_off(size);
                    return Ok(std::mem::replace(&mut self.buffer, rest));
                }
            }
            let mut chunk = [0; 16 * 1024];
            match self.stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return Err(DirectoryError::Connect),
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
            }
        }
    }
}

/// Where a search is.
pub(super) struct Paging {
    /// Entries per page; `None`: the server is not asked for pages.
    size: Option<usize>,
    cookie: Vec<u8>,
    /// The first entry of the last page.
    first: Option<String>,
    /// Read so far.
    entries: usize,
    /// There were more entries than the search's limit.
    pub(super) is_over: bool,
    /// The request whose answer is being read.
    running: Option<u32>,
    pub(super) done: bool,
    empty: usize,
    /// Read since the caller last used what was read.
    pub(super) bytes: usize,
}

impl Paging {
    pub(super) fn new(size: Option<usize>) -> Self {
        Paging {
            size,
            cookie: Vec::new(),
            first: None,
            entries: 0,
            is_over: false,
            running: None,
            done: false,
            empty: 0,
            bytes: 0,
        }
    }
}

/// The size of the message `bytes` starts with, once its length is there.
fn message_size(bytes: &[u8]) -> Result<Option<usize>, DirectoryError> {
    let (Some(&tag), Some(&first)) = (bytes.first(), bytes.get(1)) else {
        return Ok(None);
    };
    // LDAP uses the definite form only (RFC 4511 §5.1).
    let octets = usize::from(first & 0x7f);
    if tag != 0x30 || first == 0x80 || (first > 0x80 && octets > 8) {
        return Err(DirectoryError::Protocol);
    }
    let (header, length) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let Some(length) = bytes.get(2..2 + octets) else {
            return Ok(None);
        };
        let length = length
            .iter()
            .fold(0_u64, |length, byte| length << 8 | u64::from(*byte));
        (2 + octets, usize::try_from(length).unwrap_or(usize::MAX))
    };
    if length > MAX_MESSAGE {
        return Err(DirectoryError::TooLarge);
    }
    Ok(Some(header + length))
}

fn decode(bytes: &[u8]) -> Result<LdapMessage, DirectoryError> {
    // Only answers: requests hold filters, which nest.
    let operation = operation_tag(bytes).ok_or(DirectoryError::Protocol)?;
    if !matches!(
        operation,
        0x61 | 0x64 | 0x65 | 0x67 | 0x69 | 0x6b | 0x6d | 0x6f | 0x73 | 0x78 | 0x79
    ) {
        return Err(DirectoryError::Protocol);
    }
    rasn::ber::decode(bytes).map_err(|_| DirectoryError::Protocol)
}

/// The tag after a message's header and its id.
fn operation_tag(bytes: &[u8]) -> Option<u8> {
    let first = *bytes.get(1)?;
    let header = 2 + if first < 0x80 {
        0
    } else {
        usize::from(first & 0x7f)
    };
    let id = usize::from(*bytes.get(header + 1)?);
    (bytes.get(header) == Some(&0x02) && id < 0x80).then(|| bytes.get(header + 2 + id).copied())?
}

fn cookie(controls: Option<Vec<wire::Control>>) -> Result<Vec<u8>, DirectoryError> {
    let control = controls
        .into_iter()
        .flatten()
        .find(|control| control.control_type.as_ref() == PAGED_RESULTS.as_bytes());
    let Some(value) = control.and_then(|control| control.control_value) else {
        return Ok(Vec::new());
    };
    let paged: PagedResults = rasn::ber::decode(&value).map_err(|_| DirectoryError::Protocol)?;
    Ok(paged.cookie.to_vec())
}

fn entry(found: wire::SearchResultEntry) -> Entry {
    let mut attributes: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for attribute in found.attributes {
        let name = attribute.r#type.split(';').next().unwrap_or_default();
        attributes
            .entry(name.to_ascii_lowercase())
            .or_default()
            .extend(
                attribute
                    .vals
                    .to_vec()
                    .into_iter()
                    .map(|value| value.to_vec()),
            );
    }
    Entry {
        dn: found.object_name.0,
        attributes,
    }
}

fn request(search: &Search, is_paged: bool) -> wire::SearchRequest {
    // One more than the limit, to tell it was passed. A large one is only
    // counted here: OpenLDAP refuses a request for more than it would give.
    let limit = match u32::try_from(search.limit) {
        Ok(limit) if !is_paged && search.limit < MAX_PAGE => limit + 1,
        _ => 0,
    };
    wire::SearchRequest::new(
        search.base.as_str().into(),
        match search.scope {
            Scope::Base => wire::SearchRequestScope::BaseObject,
            Scope::OneLevel => wire::SearchRequestScope::SingleLevel,
            Scope::Subtree => wire::SearchRequestScope::WholeSubtree,
        },
        wire::SearchRequestDerefAliases::NeverDerefAliases,
        limit,
        0,
        false,
        filter(&search.filter),
        search
            .attributes
            .iter()
            .map(|name| name.as_str().into())
            .collect(),
    )
}

fn filter(from: &Filter) -> wire::Filter {
    let all = |parts: &[Filter]| parts.iter().map(filter).collect::<Vec<_>>().into();
    let assertion = |attribute: &str, value: &[u8]| {
        wire::AttributeValueAssertion::new(attribute.into(), value.to_vec().into())
    };
    match from {
        Filter::And(parts) => wire::Filter::And(all(parts)),
        Filter::Or(parts) => wire::Filter::Or(all(parts)),
        Filter::Not(part) => wire::Filter::Not(Box::new(filter(part))),
        Filter::Present(attribute) => wire::Filter::Present(attribute.as_str().into()),
        Filter::Equal(attribute, value) => wire::Filter::EqualityMatch(assertion(attribute, value)),
        Filter::AtLeast(attribute, value) => {
            wire::Filter::GreaterOrEqual(assertion(attribute, value))
        }
        Filter::AtMost(attribute, value) => wire::Filter::LessOrEqual(assertion(attribute, value)),
        Filter::Approximately(attribute, value) => {
            wire::Filter::ApproxMatch(assertion(attribute, value))
        }
        Filter::Substrings {
            attribute,
            initial,
            any,
            end,
        } => {
            let value = |value: &Vec<u8>| OctetString::from(value.clone());
            let parts = initial
                .iter()
                .map(|part| wire::SubstringChoice::Initial(value(part)))
                .chain(
                    any.iter()
                        .map(|part| wire::SubstringChoice::Any(value(part))),
                )
                .chain(
                    end.iter()
                        .map(|part| wire::SubstringChoice::Final(value(part))),
                )
                .collect();
            wire::Filter::Substrings(wire::SubstringFilter::new(attribute.as_str().into(), parts))
        }
        Filter::Extensible {
            attribute,
            rule,
            dn_attributes,
            value,
        } => wire::Filter::ExtensibleMatch(wire::MatchingRuleAssertion::new(
            rule.as_deref().map(Into::into),
            attribute.as_deref().map(Into::into),
            value.clone().into(),
            *dn_attributes,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_has_a_bounded_size() {
        assert_eq!(message_size(&[0x30]), Ok(None));
        assert_eq!(message_size(&[0x30, 0x05]), Ok(Some(7)));
        // As Active Directory writes lengths.
        assert_eq!(message_size(&[0x30, 0x84, 0, 0, 0, 5]), Ok(Some(11)));
        assert_eq!(message_size(&[0x30, 0x84, 0, 0]), Ok(None));
        for (bytes, error) in [
            (&[0x30, 0x84, 0x7f, 0, 0, 0][..], DirectoryError::TooLarge),
            (
                &[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                DirectoryError::TooLarge,
            ),
            (&[0x30, 0x80, 0, 0], DirectoryError::Protocol),
            (&[0x30, 0xff, 0, 0], DirectoryError::Protocol),
            (b"HTTP/1.1 400", DirectoryError::Protocol),
        ] {
            assert_eq!(message_size(bytes), Err(error));
        }
    }

    #[test]
    fn answers_with_long_lengths_are_read() {
        // A bind answer with every length in Active Directory's long form.
        let mut bytes = vec![
            0x30, 0x84, 0, 0, 0, 16, 0x02, 0x01, 0x01, 0x61, 0x84, 0, 0, 0, 7,
        ];
        bytes.extend([0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]);
        let ProtocolOp::BindResponse(response) = decode(&bytes).unwrap().protocol_op else {
            panic!()
        };
        assert_eq!(response.result_code, ResultCode::Success);
    }

    #[test]
    fn only_answers_are_decoded() {
        let request = LdapMessage::new(1, ProtocolOp::UnbindRequest(wire::UnbindRequest));
        let bytes = rasn::ber::encode(&request).unwrap();
        assert_eq!(bytes, [0x30, 0x05, 0x02, 0x01, 0x01, 0x42, 0x00]);
        assert!(decode(&bytes).is_err());
        for bytes in [&b""[..], b"\x30", b"\x30\x00", b"\x30\x02\x02\x01"] {
            assert!(decode(bytes).is_err());
        }
    }
}
