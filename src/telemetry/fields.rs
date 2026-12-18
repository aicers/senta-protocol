//! Giganto field values and the public evaluator input contract.
use std::{collections::BTreeMap, net::IpAddr};

use uuid::Uuid;

use super::{Record, sysmon::HashEntry};
use crate::{connection::DecodeError, host::OsFamily};

/// Minimum permitted prefix length for a truncated value.
pub const MIN_PREFIX_BYTES: usize = 4096;
/// A field's native value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// Arbitrary bytes.
    Bytes(Vec<u8>),
    /// Signed integer.
    Integer(i64),
    /// IP address.
    Ip(IpAddr),
}
impl Data {
    /// Returns bytes, formatting integers and addresses in their usual notation.
    #[must_use]
    pub fn bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        match self {
            Self::Bytes(b) => b.as_slice().into(),
            Self::Integer(n) => n.to_string().into_bytes().into(),
            Self::Ip(ip) => ip.to_string().into_bytes().into(),
        }
    }
}
/// A prefix or complete value together with its original byte length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldValue {
    /// Stored prefix or complete native value.
    pub data: Data,
    /// Length before truncation, in bytes of [`Data::bytes`].
    pub original_len: usize,
}
impl FieldValue {
    /// Returns whether bytes were removed.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.original_len > self.data.bytes().len()
    }
}
/// An externally implementable record input; empty fields return an empty slice.
pub trait Event {
    /// Returns the telemetry kind number.
    fn kind(&self) -> u16;
    /// Returns the header OS family.
    fn os(&self) -> &OsFamily;
    /// Returns all values of a named field in record order.
    fn values(&self, field: &str) -> &[FieldValue];
    /// Returns every available field name, allowing validation of all input values.
    fn field_names(&self) -> Vec<&str>;
}
/// A decoded and normalized Giganto record view.
#[derive(Debug, Clone)]
pub struct FieldView {
    kind: u16,
    os: OsFamily,
    fields: BTreeMap<String, Vec<FieldValue>>,
}
impl Event for FieldView {
    fn kind(&self) -> u16 {
        self.kind
    }
    fn os(&self) -> &OsFamily {
        &self.os
    }
    fn values(&self, name: &str) -> &[FieldValue] {
        self.fields.get(name).map_or(&[], Vec::as_slice)
    }
    fn field_names(&self) -> Vec<&str> {
        self.fields.keys().map(String::as_str).collect()
    }
}
/// Returns the Sysmon spelling of an optional GUID.
#[must_use]
pub fn guid(value: Option<Uuid>) -> String {
    value.map_or_else(String::new, |id| {
        format!("{{{}}}", id.hyphenated().to_string().to_ascii_uppercase())
    })
}
/// Returns uppercase hexadecimal hash strings in input order.
#[must_use]
pub fn hashes(entries: Option<&[HashEntry]>) -> Vec<String> {
    entries
        .unwrap_or_default()
        .iter()
        .map(|e| format!("{}={}", e.algo, hex(&e.value, true)))
        .collect()
}
/// Returns the saturated legacy logon ID and the optional complete ID.
#[must_use]
pub fn logon_ids(value: Option<u64>) -> (u32, Option<u64>) {
    (
        value.map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX)),
        value,
    )
}
/// Returns the Giganto agent name and lowercase UUID identifier.
#[must_use]
pub fn agent(header: &super::RecordHeader) -> (String, String) {
    (header.hostname.clone(), header.endpoint_id.to_string())
}
fn hex(bytes: &[u8], upper: bool) -> String {
    bytes
        .iter()
        .map(|b| {
            if upper {
                format!("{b:02X}")
            } else {
                format!("{b:02x}")
            }
        })
        .collect()
}
/// Returns whether a kind is eligible for endpoint evaluation.
#[must_use]
pub fn supported_kind(kind: u16) -> bool {
    matches!(
        kind,
        1..=17 | 22 | 23 | 25 | 26 | 255 | 1000 | 1001 | 1100 | 1101
    )
}
impl FieldView {
    /// Decodes a record and normalizes fields as stored by Giganto.
    /// # Errors
    /// Rejects prefixes shorter than 4096 and malformed supported bodies.
    pub fn new(record: &Record, prefix: usize) -> Result<Self, DecodeError> {
        if prefix < MIN_PREFIX_BYTES {
            return Err(DecodeError::invalid(
                "field prefix must be at least 4096 bytes",
            ));
        }
        // Typed timestamp decoding is i64-only. Storage omits an overflowing
        // timestamp instead of rejecting the otherwise readable record.
        let time_fields: &[&str] = match record.kind {
            2 => &["creation_utc_time", "previous_creation_utc_time"],
            11 | 15 => &["creation_utc_time"],
            1001 => &["process_start_time"],
            _ => &[],
        };
        let (body, omitted) = record.body.omit_overflowing_times(time_fields);
        let mut sanitized = std::borrow::Cow::Borrowed(record);
        if let Some(body) = body {
            sanitized.to_mut().body = body;
        }
        let record = &sanitized;
        let mut view = Self {
            kind: record.kind,
            os: record.header.os.family.clone(),
            fields: BTreeMap::new(),
        };
        if !supported_kind(record.kind) {
            return Ok(view);
        }
        if record.kind < 1000 {
            view.sysmon(record)?;
        } else {
            view.other(record)?;
        }
        for name in omitted {
            view.fields.remove(&name);
        }
        for values in view.fields.values_mut() {
            for value in values {
                if value.original_len > prefix {
                    value.data = Data::Bytes(
                        value
                            .data
                            .bytes()
                            .get(..prefix)
                            .unwrap_or_default()
                            .to_vec(),
                    );
                }
            }
        }
        Ok(view)
    }
    fn push(&mut self, name: &str, data: Data) {
        let original_len = data.bytes().len();
        self.fields
            .entry(name.to_owned())
            .or_default()
            .push(FieldValue { data, original_len });
    }
    fn text(&mut self, name: &str, text: impl AsRef<[u8]>) {
        self.push(name, Data::Bytes(text.as_ref().to_vec()));
    }
}
impl FieldView {
    fn sysmon(&mut self, record: &Record) -> Result<(), DecodeError> {
        let (name, id) = agent(&record.header);
        self.text("agent_name", name);
        self.text("agent_id", id);
        self.push("event_id", Data::Integer(i64::from(record.kind)));
        match super::sysmon::Body::from_record_body(record.kind, &record.body)
            .map_err(|e| DecodeError::invalid(e.to_string()))?
        {
            super::sysmon::Body::ProcessCreate(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("file_version", b.file_version.unwrap_or_default());
                self.text("description", b.description.unwrap_or_default());
                self.text("product", b.product.unwrap_or_default());
                self.text("company", b.company.unwrap_or_default());
                self.text(
                    "original_file_name",
                    b.original_file_name.unwrap_or_default(),
                );
                self.text("command_line", b.command_line.unwrap_or_default());
                self.text("current_directory", b.current_directory.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
                self.text("logon_guid", guid(b.logon_guid));
                let (legacy, full) = logon_ids(b.logon_id);
                self.push("logon_id", Data::Integer(i64::from(legacy)));
                if let Some(n) = full {
                    self.push("logon_id_full", unsigned(n));
                }
                self.push(
                    "terminal_session_id",
                    unsigned(u64::from(b.terminal_session_id.unwrap_or(0))),
                );
                self.text("integrity_level", b.integrity_level.unwrap_or_default());
                for h in hashes(b.hashes.as_deref()) {
                    self.text("hashes", h);
                }
                self.text("parent_process_guid", guid(b.parent_process_guid));
                self.push(
                    "parent_process_id",
                    unsigned(u64::from(b.parent_process_id.unwrap_or(0))),
                );
                self.text("parent_image", b.parent_image.unwrap_or_default());
                self.text(
                    "parent_command_line",
                    b.parent_command_line.unwrap_or_default(),
                );
                self.text("parent_user", b.parent_user.unwrap_or_default());
            }
            super::sysmon::Body::FileCreateTime(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("target_filename", b.target_filename.unwrap_or_default());
                if let Some(n) = b
                    .creation_utc_time
                    .map_or(Some(0), |t| i64::try_from(t.as_nanosecond()).ok())
                {
                    self.push("creation_utc_time", Data::Integer(n));
                }
                if let Some(n) = b
                    .previous_creation_utc_time
                    .map_or(Some(0), |t| i64::try_from(t.as_nanosecond()).ok())
                {
                    self.push("previous_creation_utc_time", Data::Integer(n));
                }
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::NetworkConnect(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
                self.text("protocol", b.protocol.unwrap_or_default());
                self.text(
                    "initiated",
                    if b.initiated.unwrap_or(false) {
                        "true"
                    } else {
                        "false"
                    },
                );
                self.text(
                    "source_is_ipv6",
                    if b.source_ip.is_some() && b.source_is_ipv6.unwrap_or(false) {
                        "true"
                    } else {
                        "false"
                    },
                );
                self.push(
                    "source_ip",
                    Data::Ip(
                        b.source_ip
                            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    ),
                );
                self.text("source_hostname", b.source_hostname.unwrap_or_default());
                self.push(
                    "source_port",
                    unsigned(u64::from(b.source_port.unwrap_or(0))),
                );
                self.text("source_port_name", b.source_port_name.unwrap_or_default());
                self.text(
                    "destination_is_ipv6",
                    if b.destination_ip.is_some() && b.destination_is_ipv6.unwrap_or(false) {
                        "true"
                    } else {
                        "false"
                    },
                );
                self.push(
                    "destination_ip",
                    Data::Ip(
                        b.destination_ip
                            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    ),
                );
                self.text(
                    "destination_hostname",
                    b.destination_hostname.unwrap_or_default(),
                );
                self.push(
                    "destination_port",
                    unsigned(u64::from(b.destination_port.unwrap_or(0))),
                );
                self.text(
                    "destination_port_name",
                    b.destination_port_name.unwrap_or_default(),
                );
            }
            super::sysmon::Body::ServiceStateChange(b) => {
                self.text("event_title", "Sysmon service state changed");
                self.text("state", b.state.unwrap_or_default());
                self.text("version", b.version.unwrap_or_default());
                self.text("schema_version", b.schema_version.unwrap_or_default());
            }
            super::sysmon::Body::ProcessTerminate(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::DriverLoad(b) => {
                self.text("image_loaded", b.image_loaded.unwrap_or_default());
                for h in hashes(b.hashes.as_deref()) {
                    self.text("hashes", h);
                }
                self.text(
                    "signed",
                    if b.signed
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
                    {
                        "true"
                    } else {
                        "false"
                    },
                );
                self.text("signature", b.signature.unwrap_or_default());
                self.text("signature_status", b.signature_status.unwrap_or_default());
            }
            super::sysmon::Body::ImageLoad(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("image_loaded", b.image_loaded.unwrap_or_default());
                self.text("file_version", b.file_version.unwrap_or_default());
                self.text("description", b.description.unwrap_or_default());
                self.text("product", b.product.unwrap_or_default());
                self.text("company", b.company.unwrap_or_default());
                self.text(
                    "original_file_name",
                    b.original_file_name.unwrap_or_default(),
                );
                for h in hashes(b.hashes.as_deref()) {
                    self.text("hashes", h);
                }
                self.text(
                    "signed",
                    if b.signed
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
                    {
                        "true"
                    } else {
                        "false"
                    },
                );
                self.text("signature", b.signature.unwrap_or_default());
                self.text("signature_status", b.signature_status.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::CreateRemoteThread(b) => {
                self.text("source_process_guid", guid(b.source_process_guid));
                self.push(
                    "source_process_id",
                    unsigned(u64::from(b.source_process_id.unwrap_or(0))),
                );
                self.text("source_image", b.source_image.unwrap_or_default());
                self.text("target_process_guid", guid(b.target_process_guid));
                self.push(
                    "target_process_id",
                    unsigned(u64::from(b.target_process_id.unwrap_or(0))),
                );
                self.text("target_image", b.target_image.unwrap_or_default());
                self.push(
                    "new_thread_id",
                    unsigned(u64::from(b.new_thread_id.unwrap_or(0))),
                );
                self.text("start_address", b.start_address.unwrap_or_default());
                self.text("start_module", b.start_module.unwrap_or_default());
                self.text("start_function", b.start_function.unwrap_or_default());
                self.text("source_user", b.source_user.unwrap_or_default());
                self.text("target_user", b.target_user.unwrap_or_default());
            }
            super::sysmon::Body::RawAccessRead(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("device", b.device.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::ProcessAccess(b) => {
                self.text("source_process_guid", guid(b.source_process_guid));
                self.push(
                    "source_process_id",
                    unsigned(u64::from(b.source_process_id.unwrap_or(0))),
                );
                self.push(
                    "source_thread_id",
                    unsigned(u64::from(b.source_thread_id.unwrap_or(0))),
                );
                self.text("source_image", b.source_image.unwrap_or_default());
                self.text("target_process_guid", guid(b.target_process_guid));
                self.push(
                    "target_process_id",
                    unsigned(u64::from(b.target_process_id.unwrap_or(0))),
                );
                self.text("target_image", b.target_image.unwrap_or_default());
                self.push("granted_access", unsigned(b.granted_access.unwrap_or(0)));
                self.text("call_trace", b.call_trace.unwrap_or_default());
                self.text("source_user", b.source_user.unwrap_or_default());
                self.text("target_user", b.target_user.unwrap_or_default());
            }
            super::sysmon::Body::FileCreate(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("target_filename", b.target_filename.unwrap_or_default());
                if let Some(n) = b
                    .creation_utc_time
                    .map_or(Some(0), |t| i64::try_from(t.as_nanosecond()).ok())
                {
                    self.push("creation_utc_time", Data::Integer(n));
                }
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::RegistryAddDelete(b) => {
                self.text("event_type", b.event_type.unwrap_or_default());
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("target_object", b.target_object.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::RegistryValueSet(b) => {
                self.text("event_type", b.event_type.unwrap_or_default());
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("target_object", b.target_object.unwrap_or_default());
                self.text("details", b.details.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::RegistryRename(b) => {
                self.text("event_type", b.event_type.unwrap_or_default());
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("target_object", b.target_object.unwrap_or_default());
                self.text("new_name", b.new_name.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::FileCreateStreamHash(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("target_filename", b.target_filename.unwrap_or_default());
                if let Some(n) = b
                    .creation_utc_time
                    .map_or(Some(0), |t| i64::try_from(t.as_nanosecond()).ok())
                {
                    self.push("creation_utc_time", Data::Integer(n));
                }
                if let Some(s) = b.hash.filter(|s| !s.is_empty()) {
                    self.text("hash", s);
                }
                self.text("contents", b.contents.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::ConfigChange(b) => {
                self.text("event_title", "Sysmon config state changed");
                self.text("configuration", b.configuration.unwrap_or_default());
                self.text(
                    "configuration_file_hash",
                    b.configuration_file_hash.unwrap_or_default(),
                );
            }
            super::sysmon::Body::PipeCreated(b) => {
                self.text("event_type", b.event_type.unwrap_or_default());
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("pipe_name", b.pipe_name.unwrap_or_default());
                self.text("image", b.image.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::DnsQuery(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("query_name", b.query_name.unwrap_or_default());
                self.push(
                    "query_status",
                    Data::Integer(i64::from(
                        b.query_status
                            .as_deref()
                            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(0),
                    )),
                );
                if let Some(s) = b.query_results {
                    for v in s.split(';') {
                        self.text("query_results", v);
                    }
                }
                self.text("image", b.image.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::FileDelete(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("user", b.user.unwrap_or_default());
                self.text("image", b.image.unwrap_or_default());
                self.text("target_filename", b.target_filename.unwrap_or_default());
                for h in hashes(b.hashes.as_deref()) {
                    self.text("hashes", h);
                }
                self.text(
                    "is_executable",
                    if b.is_executable.unwrap_or(false) {
                        "true"
                    } else {
                        "false"
                    },
                );
                self.text(
                    "archived",
                    if b.archived
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
                    {
                        "true"
                    } else {
                        "false"
                    },
                );
            }
            super::sysmon::Body::ProcessTampering(b) => {
                self.text("tamper_type", b.r#type.unwrap_or_default());
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("image", b.image.unwrap_or_default());
                self.text("user", b.user.unwrap_or_default());
            }
            super::sysmon::Body::FileDeleteDetected(b) => {
                self.text("process_guid", guid(b.process_guid));
                self.push("process_id", unsigned(u64::from(b.process_id.unwrap_or(0))));
                self.text("user", b.user.unwrap_or_default());
                self.text("image", b.image.unwrap_or_default());
                self.text("target_filename", b.target_filename.unwrap_or_default());
                for h in hashes(b.hashes.as_deref()) {
                    self.text("hashes", h);
                }
                self.text(
                    "is_executable",
                    if b.is_executable.unwrap_or(false) {
                        "true"
                    } else {
                        "false"
                    },
                );
            }
            super::sysmon::Body::ErrorReport(b) => {
                self.text("event_title", "Error report");
                self.text("id", b.id.unwrap_or_default());
                self.text("description", b.description.unwrap_or_default());
            }
        }
        Ok(())
    }
}
fn unsigned(n: u64) -> Data {
    i64::try_from(n).map_or_else(|_| Data::Bytes(n.to_string().into_bytes()), Data::Integer)
}
impl FieldView {
    fn log_fields(&mut self, fields: Vec<super::logs::LogField>) {
        for field in fields {
            let data = match field.value {
                super::logs::LogValue::Text(s) => s.into_bytes(),
                super::logs::LogValue::Bytes(b) => b,
            };
            self.text(&format!("fields.{}", field.name), data);
        }
    }
    fn other(&mut self, record: &Record) -> Result<(), DecodeError> {
        if record.kind == 1001 {
            let b = super::amsi::AmsiScanBody::decode(&record.body)?;
            self.text("app_name", b.app_name);
            self.text("app_family", b.app_family);
            self.text("content_state", b.content_state);
            self.push("original_size", unsigned(b.original_size));
            self.text("truncated", if b.truncated { "true" } else { "false" });
            self.text("content_sha256", hex(&b.content_sha256, false));
            self.push("provider_dropped", unsigned(b.provider_dropped));
            if let Some(v) = b.content_name {
                self.text("content_name", v);
            }
            if let Some(v) = b.session {
                self.push("session", unsigned(v));
            }
            if let Some(v) = b.process_id {
                self.push("process_id", unsigned(u64::from(v)));
            }
            if let Some(v) = b
                .process_start_time
                .and_then(|v| i64::try_from(v.as_nanosecond()).ok())
            {
                self.push("process_start_time", Data::Integer(v));
            }
            if let Some(v) = b.process_image {
                self.text("process_image", v);
            }
            if let Some(v) = b.user_sid {
                self.text("user_sid", v);
            }
            if let Some(v) = b.content_text {
                self.text("content_text", v);
            }
            if let Some(v) = b.content_bytes {
                self.text("content_bytes", v);
            }
            if let Some(v) = b.stored_sha256 {
                self.text("stored_sha256", hex(&v, false));
            }
            if let Some(v) = b.suppressed_count {
                self.push("suppressed_count", unsigned(v));
            }
            return Ok(());
        }
        match super::logs::LogBody::decode(record.kind, &record.body)? {
            super::logs::LogBody::WindowsEventLog(b) => {
                if let Some(v) = b.channel {
                    self.text("channel", v);
                }
                if let Some(v) = b.provider {
                    self.text("provider", v);
                }
                if let Some(v) = b.event_id {
                    self.push("event_id", unsigned(u64::from(v)));
                }
                if let Some(v) = b.version {
                    self.push("version", unsigned(u64::from(v)));
                }
                if let Some(v) = b.level {
                    self.push("level", unsigned(u64::from(v)));
                }
                if let Some(v) = b.task {
                    self.push("task", unsigned(u64::from(v)));
                }
                if let Some(v) = b.opcode {
                    self.push("opcode", unsigned(u64::from(v)));
                }
                if let Some(v) = b.keywords {
                    self.push("keywords", unsigned(v));
                }
                if let Some(v) = b.record_id {
                    self.push("record_id", unsigned(v));
                }
                if let Some(v) = b.computer {
                    self.text("computer", v);
                }
                if let Some(v) = b.user_sid {
                    self.text("user_sid", v);
                }
                for e in b.event_data.unwrap_or_default() {
                    if let Some(name) = e.name {
                        self.text(&format!("event_data.{name}"), e.value);
                    }
                }
            }
            super::logs::LogBody::Journald(b) => self.log_fields(b.fields.unwrap_or_default()),
            super::logs::LogBody::Auditd(b) => {
                if let Some(v) = b.serial {
                    self.push("serial", unsigned(v));
                }
                for r in b.records.unwrap_or_default() {
                    self.text("record_type", r.record_type);
                    self.log_fields(r.fields);
                }
            }
        }
        Ok(())
    }
}
