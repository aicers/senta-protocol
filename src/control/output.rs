//! Response-command result maps and their typed payloads.
//!
//! Unlike status-report times and UUIDs, output times, hashes, and quarantine
//! and evidence identifiers are text. Times have exactly three fractional
//! digits and Z.
//!
//! The evidence outputs are checked for their shape only. Whether their
//! fields agree with one another and with the evidence statement they carry
//! — the format with `skipped_count` and `memory`, the number of part
//! hashes, the sizes and hashes the statement signs — is for the receiver
//! to check against the verified statement.
//!
//! `run_script` carries [`RunScriptOutput`] when the process exits (`Done`,
//! with an exit code), or times out (`Failed`, reason `timeout`, without
//! an exit code). Other failures carry no output. Each stream is bounded
//! by [`MAX_SCRIPT_STREAM_BYTES`]. Result/exit-code pairing, OS-specific
//! exit-code ranges and timing relationships are the endpoint's to check.

use std::{fmt, net::IpAddr};

use ciborium::Value;
use jiff::Timestamp;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, DeserializeOwned, Visitor},
};
use uuid::Uuid;

use crate::connection::{
    DecodeError, EncodeError, cbor,
    cbor::{Head, Reader},
};
use crate::evidence::{EvidenceFormat, closed_string_enum};
use crate::script::MAX_SCRIPT_STREAM_BYTES;

/// The largest encoded command output map: 1 MiB.
pub const OUTPUT_LIMIT: usize = 1_048_576;

/// A command output map of at most [`OUTPUT_LIMIT`] encoded bytes.
///
/// The command result does not carry its kind. The caller uses [`Self::decode`]
/// with the output type belonging to the original command. The map has text
/// keys, and a duplicate key at any depth fails before typed decoding. The
/// value under each key is left to that typed decoding, which ignores a key
/// its type does not name whatever the value, as [`cbor::from_slice`] does.
/// Encoding a message that carries the output writes the map again through
/// `ciborium::Value`, so a received output holding a value that type cannot
/// hold, such as `simple(16)` or a bignum wider than 128 bits, fails to
/// encode; [`Self::as_bytes`] still returns it as received.
///
/// ```
/// use senta_protocol::control::{CommandOutput, RestoreFileOutput};
///
/// let output = CommandOutput::encode(&RestoreFileOutput {
///     path: "/tmp/restored".into(),
///     dropped_attributes: None,
/// })?;
/// // Choose this type from the original command's kind.
/// let restored: RestoreFileOutput = output.decode()?;
/// assert_eq!(restored.path, "/tmp/restored");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput(Vec<u8>);
impl CommandOutput {
    /// Encodes a kind's output as a bounded map.
    ///
    /// # Errors
    ///
    /// Returns an error for an encoding failure, a non-map, a non-text key
    /// in the map, a duplicate map key at any depth, or an encoded size
    /// greater than [`OUTPUT_LIMIT`].
    pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Self, EncodeError> {
        let bytes = cbor::to_vec(value)?;
        Self::from_bytes(bytes).map_err(|error| EncodeError::new(error.to_string()))
    }
    /// Decodes the map using the output type for the original command kind.
    ///
    /// # Errors
    ///
    /// Returns an error if required fields are absent or have the wrong shape.
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, DecodeError> {
        cbor::from_slice(&self.0)
    }
    /// Returns the encoded map bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn from_bytes(bytes: Vec<u8>) -> Result<Self, DecodeError> {
        if bytes.len() > OUTPUT_LIMIT {
            return Err(DecodeError::invalid("command output exceeds 1 MiB"));
        }
        cbor::check_body(&bytes)?;
        if !text_keyed_map(&bytes)? {
            return Err(DecodeError::invalid(
                "command output must be a map with text keys",
            ));
        }
        Ok(Self(bytes))
    }
}
/// Returns whether `bytes` hold a map whose keys are all text strings.
///
/// Each value is passed over unread, whatever CBOR it holds: which keys are
/// known, and how their values must look, is for the kind's output type.
fn text_keyed_map(bytes: &[u8]) -> Result<bool, DecodeError> {
    let mut reader = Reader::new(bytes);
    let Head::Map(len) = reader.head()? else {
        return Ok(false);
    };
    let mut entries = 0;
    while len != Some(entries) {
        match reader.head()? {
            Head::Break if len.is_none() => break,
            Head::Text(key) => reader.string(true, key, None)?,
            _ => return Ok(false),
        }
        cbor::skip_value(&mut reader)?;
        entries += 1;
    }
    Ok(true)
}
impl Serialize for CommandOutput {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value: Value = cbor::from_slice(&self.0).map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for CommandOutput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OutputVisitor;
        impl<'de> Visitor<'de> for OutputVisitor {
            type Value = CommandOutput;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded command output map")
            }
            fn visit_borrowed_bytes<E: de::Error>(
                self,
                bytes: &'de [u8],
            ) -> Result<Self::Value, E> {
                if bytes.len() > OUTPUT_LIMIT {
                    return Err(E::custom("command output exceeds 1 MiB"));
                }
                CommandOutput::from_bytes(bytes.to_vec()).map_err(E::custom)
            }
            fn visit_newtype_struct<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                let value = Value::deserialize(deserializer)?;
                CommandOutput::encode(&value).map_err(de::Error::custom)
            }
        }
        deserializer.deserialize_newtype_struct(cbor::RAW_VALUE, OutputVisitor)
    }
}

/// An RFC 3339 UTC output timestamp with millisecond precision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OutputTimestamp(Timestamp);
impl OutputTimestamp {
    /// Creates a timestamp with millisecond precision and a four-digit year.
    #[must_use]
    pub fn new(value: Timestamp) -> Option<Self> {
        (value.as_nanosecond() % 1_000_000 == 0 && format!("{value:.3}").len() == 24)
            .then_some(Self(value))
    }
    /// Returns the timestamp.
    #[must_use]
    pub fn get(self) -> Timestamp {
        self.0
    }
}
impl TryFrom<String> for OutputTimestamp {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        const TEMPLATE: &[u8] = b"0000-00-00T00:00:00.000Z";
        if text.len() != TEMPLATE.len()
            || !text.bytes().zip(TEMPLATE).all(|(b, &t)| {
                if t == b'0' {
                    b.is_ascii_digit()
                } else {
                    b == t
                }
            })
            || text.get(17..19).is_none_or(|s| s >= "60")
        {
            return Err("expected a UTC timestamp with exactly three fractional digits");
        }
        text.parse::<Timestamp>()
            .ok()
            .and_then(Self::new)
            .ok_or("invalid output timestamp")
    }
}
impl From<OutputTimestamp> for String {
    fn from(value: OutputTimestamp) -> Self {
        format!("{:.3}", value.0)
    }
}

/// A SHA-256 digest written as exactly 64 lowercase hexadecimal digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OutputHash([u8; 32]);
impl OutputHash {
    /// Creates a digest from its bytes.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// Returns the digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl TryFrom<String> for OutputHash {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text.len() != 64
            || !text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("expected 64 lowercase hexadecimal digits");
        }
        let mut bytes = [0; 32];
        for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let text = std::str::from_utf8(pair).map_err(|_| "invalid hash")?;
            *byte = u8::from_str_radix(text, 16).map_err(|_| "invalid hash")?;
        }
        Ok(Self(bytes))
    }
}
impl From<OutputHash> for String {
    fn from(value: OutputHash) -> Self {
        value.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// A quarantine identifier written as a lowercase hyphenated UUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct QuarantineId(Uuid);
impl QuarantineId {
    /// Creates an identifier without imposing a UUID version.
    #[must_use]
    pub fn new(value: Uuid) -> Self {
        Self(value)
    }
    /// Returns the UUID.
    #[must_use]
    pub fn get(self) -> Uuid {
        self.0
    }
}
impl TryFrom<String> for QuarantineId {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let id = Uuid::parse_str(&text).map_err(|_| "invalid quarantine UUID")?;
        if id.hyphenated().to_string() != text {
            return Err("expected a lowercase hyphenated UUID");
        }
        Ok(Self(id))
    }
}
impl From<QuarantineId> for String {
    fn from(value: QuarantineId) -> Self {
        value.0.hyphenated().to_string()
    }
}

/// An evidence identifier written as a lowercase hyphenated UUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EvidenceId(Uuid);
impl EvidenceId {
    /// Creates an identifier without imposing a UUID version.
    #[must_use]
    pub fn new(value: Uuid) -> Self {
        Self(value)
    }
    /// Returns the UUID.
    #[must_use]
    pub fn get(self) -> Uuid {
        self.0
    }
}
impl TryFrom<String> for EvidenceId {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let id = Uuid::parse_str(&text).map_err(|_| "invalid evidence UUID")?;
        if id.hyphenated().to_string() != text {
            return Err("expected a lowercase hyphenated UUID");
        }
        Ok(Self(id))
    }
}
impl From<EvidenceId> for String {
    fn from(value: EvidenceId) -> Self {
        value.0.hyphenated().to_string()
    }
}

/// A shell session identifier written as a lowercase hyphenated UUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ShellSessionId(Uuid);
impl ShellSessionId {
    /// Creates an identifier without imposing a UUID version.
    #[must_use]
    pub fn new(value: Uuid) -> Self {
        Self(value)
    }
    /// Returns the UUID.
    #[must_use]
    pub fn get(self) -> Uuid {
        self.0
    }
}
impl TryFrom<String> for ShellSessionId {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let id = Uuid::parse_str(&text).map_err(|_| "invalid shell session UUID")?;
        if id.hyphenated().to_string() != text {
            return Err("expected a lowercase hyphenated UUID");
        }
        Ok(Self(id))
    }
}
impl From<ShellSessionId> for String {
    fn from(value: ShellSessionId) -> Self {
        value.0.hyphenated().to_string()
    }
}

/// A control ingress pinned during network isolation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedIngress {
    /// The ingress IP address, encoded as text.
    #[serde(with = "ip_text")]
    pub ip: IpAddr,
    /// The ingress port.
    pub port: u16,
}
/// The output of `isolate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolateOutput {
    /// The pinned control ingress addresses.
    pub pinned: Vec<PinnedIngress>,
    /// The applied allow entries.
    pub allow: Vec<crate::response::AllowEntry>,
    /// Whether the evidence store's entries could not be pinned through
    /// isolation, so evidence cannot be uploaded while it lasts. Required.
    pub store_unpinned: bool,
}
/// The output of `release_isolation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseIsolationOutput {
    /// When isolation was released.
    pub released_at: OutputTimestamp,
    /// Whether isolation was already released.
    pub already: bool,
}
/// One process in a process listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRow {
    /// The process id.
    pub pid: u32,
    /// The parent process id.
    pub ppid: u32,
    /// The process key: the Sysmon ProcessGuid bytes, or on macOS the 24
    /// bytes that `senta_protocol::telemetry::macos::macos_process_key`
    /// makes, which are the boot session UUID (16 bytes), the pid (4 bytes)
    /// and the pidversion (4 bytes), both integers big-endian.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "cbor::bytes::option"
    )]
    pub process_key: Option<Vec<u8>>,
    /// When the process started.
    pub start_time: OutputTimestamp,
    /// The executable path.
    pub image_path: String,
    /// The process owner.
    pub user: String,
    /// The command line, when requested and available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// The session id, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<u32>,
}
/// The output of `list_processes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListProcessesOutput {
    /// The process rows.
    pub processes: Vec<ProcessRow>,
    /// Whether the listing was shortened.
    pub truncated: bool,
}
/// A process terminated by a command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KilledProcess {
    /// The process id.
    pub pid: u32,
    /// The executable path.
    pub image_path: String,
}
/// A process skipped during termination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedProcess {
    /// The process id.
    pub pid: u32,
    /// The executable path.
    pub image_path: String,
    /// The reason, including values unknown to this crate.
    pub reason: String,
}
/// The output of `kill_process`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillProcessOutput {
    /// The processes terminated.
    pub killed: Vec<KilledProcess>,
    /// The processes skipped.
    pub skipped: Vec<SkippedProcess>,
    /// Whether the target had already exited.
    pub already: bool,
    /// Whether launchd started a process of the same path again within five
    /// seconds of the termination. A sender carries it only when true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub respawned: Option<bool>,
}
/// The output of `quarantine_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineFileOutput {
    /// The quarantine identifier.
    pub quarantine_id: QuarantineId,
    /// The original path.
    pub path: String,
    /// The file size in bytes.
    pub size: u64,
    /// The file SHA-256.
    pub sha256: OutputHash,
}
/// The output of `restore_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFileOutput {
    /// The restored path.
    pub path: String,
    /// The names of the attributes the restoration could not put back: an
    /// extended attribute by its own name (`com.apple.macl`), a file flag by
    /// the name of its constant in `sys/stat.h` (`UF_COMPRESSED`).
    ///
    /// A receiver shows the names as they are, without interpreting them. A
    /// sender leaves the field out when every attribute was put back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped_attributes: Option<Vec<String>>,
}

/// A script output stream of at most [`MAX_SCRIPT_STREAM_BYTES`] UTF-8 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ScriptStream(String);

impl ScriptStream {
    /// Creates a stream if its UTF-8 byte length fits the limit.
    #[must_use]
    pub fn new(value: String) -> Option<Self> {
        (value.len() <= MAX_SCRIPT_STREAM_BYTES).then_some(Self(value))
    }

    /// Returns the stream text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ScriptStream {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("script stream exceeds 448 KiB")
    }
}

impl From<ScriptStream> for String {
    fn from(value: ScriptStream) -> Self {
        value.0
    }
}

/// The output of a script that exited or timed out.
///
/// A `Done` result has an exit code regardless of whether it is zero. A
/// `Failed` result with reason `timeout` has none and carries the output
/// collected before the timeout. Other failures have no output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunScriptOutput {
    /// The process exit code, absent for a timeout (null also reads as absent).
    ///
    /// Windows uses the DWORD unchanged; Linux and macOS use 0–255,
    /// including 128 + signal number for a process killed by a signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    /// The captured standard output.
    pub stdout: ScriptStream,
    /// The captured standard error.
    pub stderr: ScriptStream,
    /// Whether standard output was truncated.
    pub stdout_truncated: bool,
    /// Whether standard error was truncated.
    pub stderr_truncated: bool,
    /// The start time on the endpoint clock.
    pub started_at: OutputTimestamp,
    /// The finish time on the endpoint clock, which may have moved backwards.
    pub finished_at: OutputTimestamp,
    /// The elapsed duration in milliseconds.
    pub duration_ms: u64,
    /// The number of processes the script left behind that could not be
    /// terminated. It may be zero; without the field, the endpoint does not
    /// report the number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_running: Option<u64>,
}

/// What a memory image's evidence output records of it, as the statement's
/// `memory` does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMemoryOutput {
    /// The host's `MemTotal`, in bytes.
    pub mem_total: u64,
    /// The running kernel's release.
    pub kernel: String,
    /// The version of AVML that made the image.
    pub avml_version: String,
}

/// The output of a `Done` `collect_file`, `collect_triage` or
/// `collect_memory`: the evidence staged on the endpoint.
///
/// A failed collection has no evidence, so its result carries no output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceOutput {
    /// The evidence id the command gave.
    pub evidence_id: EvidenceId,
    /// The format of the evidence file.
    pub format: EvidenceFormat,
    /// The size of the evidence file, in bytes.
    pub size: u64,
    /// The part size the file is uploaded in, in bytes.
    pub part_size: u64,
    /// The SHA-256 of the evidence file.
    pub sha256: OutputHash,
    /// The SHA-256 of each part, in part order.
    pub parts_sha256: Vec<OutputHash>,
    /// The `senta-evidence` statement, a compact JWS.
    pub statement: String,
    /// How many files a triage skipped, for `collect_triage` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_count: Option<u64>,
    /// What the memory image records, for `lime_avml` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<EvidenceMemoryOutput>,
}

/// A part an `upload_evidence` command uploaded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedPart {
    /// The part number.
    pub number: u16,
    /// The `ETag` the store answered the part with.
    pub etag: String,
}

/// The output of `upload_evidence`, `Done` and `Failed` alike.
///
/// `parts` covers only the parts of this command's `parts`, not the whole
/// evidence: all of them when `Done`, and those uploaded before the failure,
/// possibly none, when `Failed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadEvidenceOutput {
    /// The evidence id.
    pub evidence_id: EvidenceId,
    /// The parts uploaded.
    pub parts: Vec<UploadedPart>,
}

/// Where an evidence collection or upload stood when `cancel_evidence`
/// reached it.
///
/// Closed: a value other than these fails to decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceStateBefore {
    /// `none`: the endpoint knew no such evidence.
    None,
    /// `queued`: the collection had not started.
    Queued,
    /// `running`: the collection was running.
    Running,
    /// `staged`: the evidence was staged and not being uploaded.
    Staged,
    /// `uploading`: the evidence was being uploaded.
    Uploading,
}

closed_string_enum!(
    EvidenceStateBefore,
    "`none`, `queued`, `running`, `staged` or `uploading`",
    {
        None => "none",
        Queued => "queued",
        Running => "running",
        Staged => "staged",
        Uploading => "uploading",
    }
);

/// The output of a `Done` `cancel_evidence`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelEvidenceOutput {
    /// Where the evidence stood before the cancellation.
    pub state_before: EvidenceStateBefore,
}

pub(super) mod ip_text {
    use std::net::IpAddr;

    use serde::{Deserialize, Deserializer, Serializer, de};
    pub(crate) fn serialize<S: Serializer>(ip: &IpAddr, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(ip)
    }
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<IpAddr, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
    pub(crate) mod list {
        use std::net::IpAddr;

        use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
        pub(crate) fn serialize<S: Serializer>(
            ips: &[IpAddr],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            ips.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .serialize(serializer)
        }
        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<IpAddr>, D::Error> {
            Vec::<String>::deserialize(deserializer)?
                .iter()
                .map(|ip| ip.parse().map_err(de::Error::custom))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{AllowEntry, AllowProtocol, Cidr, CommandResult};
    use crate::results::CommandResultKind;

    fn round_trip<T: Serialize + DeserializeOwned + PartialEq + fmt::Debug>(value: T) {
        let output = CommandOutput::encode(&value).unwrap();
        let encoded = cbor::to_vec(&output).unwrap();
        assert_eq!(encoded.first(), output.as_bytes().first());
        let decoded: CommandOutput = cbor::from_slice(&encoded).unwrap();
        assert_eq!(decoded.decode::<T>().unwrap(), value);
        // Unknown keys are ignored whatever they hold, as they are when the
        // same map is decoded straight into the output type.
        let extended = with_unknown_keys(output.as_bytes());
        assert_eq!(cbor::from_slice::<T>(&extended).unwrap(), value);
        let decoded: CommandOutput = cbor::from_slice(&extended).unwrap();
        assert_eq!(decoded.as_bytes(), extended.as_slice());
        assert_eq!(decoded.decode::<T>().unwrap(), value);
    }

    /// Adds to an encoded map three unknown keys whose values
    /// `ciborium::Value` cannot hold: `simple(16)`, a 136-bit bignum, and a
    /// map with an integer key holding both kinds again.
    fn with_unknown_keys(map: &[u8]) -> Vec<u8> {
        let (&head, rest) = map.split_first().unwrap();
        // A definite map of at most 20 entries, so three more fit the head.
        assert!((0xa0..=0xb4).contains(&head), "{head:#x}");
        let mut out = vec![head + 3];
        out.extend_from_slice(rest);
        out.push(0x66);
        out.extend_from_slice(b"simple");
        out.push(0xf0);
        out.push(0x66);
        out.extend_from_slice(b"bignum");
        out.extend_from_slice(&[0xc2, 0x51]);
        out.extend_from_slice(&[0xff; 17]);
        out.push(0x66);
        out.extend_from_slice(b"nested");
        // {1: [simple(16), -1 - (2^136 - 1)]}
        out.extend_from_slice(&[0xa1, 0x01, 0x82, 0xf0, 0xc3, 0x51]);
        out.extend_from_slice(&[0xff; 17]);
        out
    }

    fn script_output(exit_code: Option<u32>) -> RunScriptOutput {
        RunScriptOutput {
            exit_code,
            stdout: ScriptStream::new("안녕 🌍".into()).unwrap(),
            stderr: ScriptStream::new(String::new()).unwrap(),
            stdout_truncated: false,
            stderr_truncated: true,
            started_at: OutputTimestamp::new("2026-01-01T00:01:00Z".parse().unwrap()).unwrap(),
            // Clock corrections do not make an output invalid.
            finished_at: OutputTimestamp::new("2026-01-01T00:00:00Z".parse().unwrap()).unwrap(),
            duration_ms: u64::MAX,
            left_running: None,
        }
    }

    #[test]
    fn script_output_round_trips_and_keeps_contract_order() {
        for exit_code in [None, Some(0), Some(u32::MAX)] {
            let value = script_output(exit_code);
            round_trip(value.clone());
            let encoded = CommandOutput::encode(&value).unwrap();
            let mut map: Value = cbor::from_slice(encoded.as_bytes()).unwrap();
            let Value::Map(entries) = &mut map else {
                panic!("output map")
            };
            let mut keys = vec![
                "stdout",
                "stderr",
                "stdout_truncated",
                "stderr_truncated",
                "started_at",
                "finished_at",
                "duration_ms",
            ];
            if exit_code.is_some() {
                keys.insert(0, "exit_code");
            }
            assert_eq!(
                entries
                    .iter()
                    .map(|(key, _)| key.as_text().unwrap())
                    .collect::<Vec<_>>(),
                keys
            );
            if exit_code.is_none() {
                entries.insert(0, (Value::Text("exit_code".into()), Value::Null));
                assert_eq!(
                    CommandOutput::encode(&map)
                        .unwrap()
                        .decode::<RunScriptOutput>()
                        .unwrap(),
                    value
                );
            }
        }
    }

    #[test]
    fn script_output_rejects_missing_or_mistyped_fields() {
        let encoded = CommandOutput::encode(&script_output(Some(0))).unwrap();
        let Value::Map(entries) = cbor::from_slice::<Value>(encoded.as_bytes()).unwrap() else {
            panic!("output map")
        };
        for (key, _) in &entries {
            let name = key.as_text().unwrap();
            if name == "exit_code" {
                continue;
            }
            let missing = Value::Map(entries.iter().filter(|(k, _)| k != key).cloned().collect());
            assert!(
                CommandOutput::encode(&missing)
                    .unwrap()
                    .decode::<RunScriptOutput>()
                    .is_err(),
                "missing {name}"
            );
            let null = Value::Map(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), if k == key { Value::Null } else { v.clone() }))
                    .collect(),
            );
            assert!(
                CommandOutput::encode(&null)
                    .unwrap()
                    .decode::<RunScriptOutput>()
                    .is_err(),
                "null {name}"
            );
        }
        for (name, bad) in [
            ("exit_code", Value::Integer((-1).into())),
            (
                "exit_code",
                Value::Integer((u64::from(u32::MAX) + 1).into()),
            ),
            ("exit_code", Value::Float(0.0)),
            ("stdout", Value::Bytes(b"hello".to_vec())),
            ("stderr", Value::Integer(0.into())),
            ("stdout_truncated", Value::Integer(0.into())),
            ("stderr_truncated", Value::Text("false".into())),
            ("started_at", Value::Text("2026-01-01T00:00:00Z".into())),
            (
                "finished_at",
                Value::Text("2026-01-01T00:00:00.000+00:00".into()),
            ),
            ("duration_ms", Value::Integer((-1).into())),
            (
                "duration_ms",
                Value::Tag(2, Box::new(Value::Bytes(vec![1, 0, 0, 0, 0, 0, 0, 0, 0]))),
            ),
            ("duration_ms", Value::Float(1.0)),
        ] {
            let mut malformed = entries.clone();
            malformed
                .iter_mut()
                .find(|(key, _)| key.as_text() == Some(name))
                .unwrap()
                .1 = bad;
            assert!(
                CommandOutput::encode(&Value::Map(malformed))
                    .unwrap()
                    .decode::<RunScriptOutput>()
                    .is_err(),
                "mistyped {name}"
            );
        }
    }

    #[test]
    fn script_stream_bounds_and_both_full_streams_fit_output_limit() {
        assert_eq!(MAX_SCRIPT_STREAM_BYTES, 458_752);
        assert_eq!(ScriptStream::new(String::new()).unwrap().as_str(), "");
        let text = "한".repeat(MAX_SCRIPT_STREAM_BYTES / 3) + "a";
        assert_eq!(text.len(), MAX_SCRIPT_STREAM_BYTES);
        let stream = ScriptStream::try_from(text.clone()).unwrap();
        assert_eq!(stream.as_str(), text);
        assert_eq!(String::from(stream.clone()), text);
        let oversized = text + "a";
        assert!(ScriptStream::new(oversized.clone()).is_none());
        assert!(ScriptStream::try_from(oversized.clone()).is_err());
        let output = RunScriptOutput {
            stdout: stream.clone(),
            stderr: stream,
            ..script_output(Some(0))
        };
        let encoded = CommandOutput::encode(&output).unwrap();
        assert!(encoded.as_bytes().len() < OUTPUT_LIMIT);
        assert_eq!(encoded.decode::<RunScriptOutput>().unwrap(), output);
        // Build untyped maps so oversized streams can reach typed decoding.
        for name in ["stdout", "stderr"] {
            let mut map: Value = cbor::from_slice(
                CommandOutput::encode(&script_output(None))
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
            let Value::Map(entries) = &mut map else {
                panic!("output map")
            };
            entries
                .iter_mut()
                .find(|(key, _)| key.as_text() == Some(name))
                .unwrap()
                .1 = Value::Text(oversized.clone());
            assert!(
                CommandOutput::encode(&map)
                    .unwrap()
                    .decode::<RunScriptOutput>()
                    .is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn every_output_type_round_trips_with_its_fields() {
        let timestamp: Timestamp = "2026-12-03T01:02:03.456Z".parse().unwrap();
        let at = OutputTimestamp::new(timestamp).unwrap();
        assert_eq!(String::from(at), "2026-12-03T01:02:03.456Z");
        let isolate = IsolateOutput {
            pinned: vec![PinnedIngress {
                ip: "2001:db8::1".parse().unwrap(),
                port: 0,
            }],
            allow: vec![
                AllowEntry::new(
                    Cidr::parse("192.0.2.0/8").unwrap(),
                    Some(AllowProtocol::Udp),
                    std::num::NonZeroU16::new(65535),
                )
                .unwrap(),
                AllowEntry::new(Cidr::parse("::/0").unwrap(), None, None).unwrap(),
            ],
            store_unpinned: true,
        };
        round_trip(isolate);
        round_trip(ReleaseIsolationOutput {
            released_at: at,
            already: true,
        });
        round_trip(ListProcessesOutput {
            processes: vec![
                ProcessRow {
                    pid: u32::MAX,
                    ppid: 0,
                    process_key: Some(vec![1, 2, 3]),
                    start_time: at,
                    image_path: "example".into(),
                    user: "user".into(),
                    command_line: Some(String::new()),
                    session_id: Some(0),
                },
                ProcessRow {
                    pid: 1,
                    ppid: 0,
                    process_key: None,
                    start_time: at,
                    image_path: String::new(),
                    user: String::new(),
                    command_line: None,
                    session_id: None,
                },
            ],
            truncated: true,
        });
        round_trip(KillProcessOutput {
            killed: vec![KilledProcess {
                pid: 42,
                image_path: "example".into(),
            }],
            skipped: vec![SkippedProcess {
                pid: 1,
                image_path: "init".into(),
                reason: "future_reason".into(),
            }],
            already: false,
            respawned: None,
        });
        round_trip(QuarantineFileOutput {
            quarantine_id: QuarantineId::new(Uuid::nil()),
            path: "example".into(),
            size: u64::MAX,
            sha256: OutputHash::new([255; 32]),
        });
        round_trip(RestoreFileOutput {
            path: "example".into(),
            dropped_attributes: None,
        });
    }

    /// Checks that `base`, whose optional field `key` is empty, encodes to
    /// exactly the map `legacy`, the one written before the field existed;
    /// that this map, also with a null under `key`, reads as `base`; and that
    /// each value of `filled` adds `key` alone, at the end, and comes back.
    fn assert_added_field<T>(
        base: &T,
        legacy: Vec<(&str, Value)>,
        key: &str,
        filled: Vec<(T, Value)>,
    ) where
        T: Serialize + DeserializeOwned + PartialEq + fmt::Debug,
    {
        let legacy_bytes = cbor::to_vec(&map(legacy.clone())).unwrap();
        assert_eq!(
            CommandOutput::encode(base).unwrap().as_bytes(),
            legacy_bytes
        );
        assert_eq!(&cbor::from_slice::<T>(&legacy_bytes).unwrap(), base);
        let with = |value: Value| {
            let mut entries = legacy.clone();
            entries.push((key, value));
            cbor::to_vec(&map(entries)).unwrap()
        };
        assert_eq!(&cbor::from_slice::<T>(&with(Value::Null)).unwrap(), base);
        for (value, field) in filled {
            let bytes = with(field);
            let encoded = CommandOutput::encode(&value).unwrap();
            assert_eq!(encoded.as_bytes(), bytes);
            assert_eq!(encoded.decode::<T>().unwrap(), value);
        }
        assert!(cbor::from_slice::<T>(&with(Value::Text("mistyped".into()))).is_err());
    }

    #[test]
    fn respawned_round_trips_and_is_left_out_when_absent() {
        let output = |respawned| KillProcessOutput {
            killed: Vec::new(),
            skipped: Vec::new(),
            already: true,
            respawned,
        };
        assert_added_field(
            &output(None),
            vec![
                ("killed", Value::Array(Vec::new())),
                ("skipped", Value::Array(Vec::new())),
                ("already", Value::Bool(true)),
            ],
            "respawned",
            // A sender never carries false, but a receiver takes it.
            [true, false]
                .map(|value| (output(Some(value)), Value::Bool(value)))
                .into(),
        );
    }

    #[test]
    fn dropped_attributes_round_trip_and_are_left_out_when_absent() {
        let output = |names: Option<&[&str]>| RestoreFileOutput {
            path: "example".into(),
            dropped_attributes: names
                .map(|names| names.iter().copied().map(str::to_owned).collect()),
        };
        let cases: [&[&str]; 2] = [&["com.apple.macl", "UF_COMPRESSED", "unknown"], &[]];
        assert_added_field(
            &output(None),
            vec![("path", Value::Text("example".into()))],
            "dropped_attributes",
            cases
                .map(|names| {
                    let field = names.iter().map(|&name| name.into()).collect();
                    (output(Some(names)), Value::Array(field))
                })
                .into(),
        );
    }

    #[test]
    fn left_running_round_trips_and_is_left_out_when_absent() {
        let output = |left_running| RunScriptOutput {
            left_running,
            ..script_output(Some(137))
        };
        assert_added_field(
            &output(None),
            vec![
                ("exit_code", Value::from(137)),
                ("stdout", Value::Text("안녕 🌍".into())),
                ("stderr", Value::Text(String::new())),
                ("stdout_truncated", Value::Bool(false)),
                ("stderr_truncated", Value::Bool(true)),
                ("started_at", Value::Text("2026-01-01T00:01:00.000Z".into())),
                (
                    "finished_at",
                    Value::Text("2026-01-01T00:00:00.000Z".into()),
                ),
                ("duration_ms", Value::from(u64::MAX)),
            ],
            "left_running",
            [0, 2, u64::MAX]
                .map(|count| (output(Some(count)), Value::from(count)))
                .into(),
        );
    }

    #[test]
    fn command_results_carry_outputs_with_unknown_keys_ciborium_cannot_hold() {
        let output = CommandOutput::encode(&RestoreFileOutput {
            path: "/tmp/example".into(),
            dropped_attributes: None,
        })
        .unwrap();
        let message = CommandResult {
            command_id: Uuid::nil(),
            result: CommandResultKind::Done,
            bundle: None,
            output: Some(output.clone()),
        };
        let mut wire = cbor::to_vec(&message).unwrap();
        assert!(wire.ends_with(output.as_bytes()));
        wire.truncate(wire.len() - output.as_bytes().len());
        let extended = with_unknown_keys(output.as_bytes());
        wire.extend_from_slice(&extended);
        let decoded: CommandResult = cbor::from_slice(&wire).unwrap();
        let decoded = decoded.output.unwrap();
        assert_eq!(decoded.as_bytes(), extended.as_slice());
        // Writing it again goes through `ciborium::Value`, which has no
        // simple values beyond the four it names, so it fails rather than
        // writing different bytes.
        assert!(cbor::to_vec(&decoded).is_err());
        assert_eq!(
            decoded.decode::<RestoreFileOutput>().unwrap().path,
            "/tmp/example"
        );
        // A duplicate key is refused even inside an unknown key's value.
        let mut duplicate = output.as_bytes().to_vec();
        *duplicate.first_mut().unwrap() += 1;
        duplicate.push(0x61);
        duplicate.push(b'x');
        duplicate.extend_from_slice(&[0xa2, 0x01, 0xf0, 0x01, 0xf0]);
        assert_eq!(
            cbor::from_slice::<CommandOutput>(&duplicate)
                .unwrap_err()
                .kind(),
            crate::connection::DecodeErrorKind::DuplicateKey
        );
    }

    fn map(entries: Vec<(&str, Value)>) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(key, value)| (Value::Text(key.into()), value))
                .collect(),
        )
    }

    #[test]
    fn output_map_rules_and_size_boundaries() {
        // map(1), text(1) + x, bytes(32-bit length): eight bytes overhead.
        let output = |len| map(vec![("x", Value::Bytes(vec![0; len]))]);
        let exact = output(OUTPUT_LIMIT - 8);
        let made = CommandOutput::encode(&exact).unwrap();
        assert_eq!(made.as_bytes().len(), OUTPUT_LIMIT);
        assert!(cbor::from_slice::<CommandOutput>(made.as_bytes()).is_ok());
        let too_large = output(OUTPUT_LIMIT - 7);
        assert!(CommandOutput::encode(&too_large).is_err());
        assert!(cbor::from_slice::<CommandOutput>(&cbor::to_vec(&too_large).unwrap()).is_err());
        assert!(CommandOutput::encode(&vec![1]).is_err());
        assert!(
            CommandOutput::encode(&Value::Map(vec![(
                Value::Integer(1.into()),
                Value::Bool(true)
            )]))
            .is_err()
        );
        assert!(
            CommandOutput::encode(&map(vec![
                ("x", Value::Bool(true)),
                ("x", Value::Bool(false))
            ]))
            .is_err()
        );
        let known = CommandOutput::encode(&map(vec![
            ("path", Value::Text("/tmp/example".into())),
            ("future", Value::Array(vec![Value::Bool(true)])),
        ]))
        .unwrap();
        assert_eq!(
            known.decode::<RestoreFileOutput>().unwrap().path,
            "/tmp/example"
        );
        assert!(
            CommandOutput::encode(&map(vec![]))
                .unwrap()
                .decode::<RestoreFileOutput>()
                .is_err()
        );
        // Below the top level, keys are the output type's to judge: a
        // non-text key in a known field's map fails that type's decoding.
        let pinned = |key| {
            map(vec![
                (
                    "pinned",
                    Value::Array(vec![Value::Map(vec![
                        (Value::Text("ip".into()), Value::Text("192.0.2.1".into())),
                        (Value::Text("port".into()), Value::Integer(1.into())),
                        (key, Value::Bool(true)),
                    ])]),
                ),
                ("allow", Value::Array(vec![])),
                ("store_unpinned", Value::Bool(false)),
            ])
        };
        let text = CommandOutput::encode(&pinned(Value::Text("future".into()))).unwrap();
        assert!(text.decode::<IsolateOutput>().is_ok());
        let integer = CommandOutput::encode(&pinned(Value::Integer(1.into()))).unwrap();
        assert!(integer.decode::<IsolateOutput>().is_err());
        // Incoming nonminimal encodings count toward the bound too.
        let mut nonminimal = made.as_bytes().to_vec();
        nonminimal.splice(0..1, [0xb8, 0x01]);
        assert_eq!(nonminimal.len(), OUTPUT_LIMIT + 1);
        assert!(cbor::from_slice::<CommandOutput>(&nonminimal).is_err());
    }

    #[test]
    fn output_timestamps_hashes_and_uuids_are_strict_text() {
        for text in [
            "2026-12-03T01:02:03Z",
            "2026-12-03T01:02:03.45Z",
            "2026-12-03T01:02:03.4560Z",
            "2026-12-03T01:02:03.456+00:00",
            "2026-12-03T01:02:60.456Z",
            "2026-02-30T01:02:03.456Z",
        ] {
            let output = CommandOutput::encode(&map(vec![
                ("released_at", Value::Text(text.into())),
                ("already", Value::Bool(false)),
            ]))
            .unwrap();
            assert!(output.decode::<ReleaseIsolationOutput>().is_err(), "{text}");
        }
        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        for text in [id.to_uppercase(), id.replace('-', ""), format!("{{{id}}}")] {
            assert!(cbor::from_slice::<QuarantineId>(&cbor::to_vec(&text).unwrap()).is_err());
        }
        for text in [
            "A".repeat(64),
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
        ] {
            assert!(cbor::from_slice::<OutputHash>(&cbor::to_vec(&text).unwrap()).is_err());
        }
        assert!(OutputTimestamp::new(Timestamp::from_nanosecond(1).unwrap()).is_none());
        assert!(cbor::from_slice::<OutputHash>(&cbor::to_vec(&[7u8; 32]).unwrap()).is_err());
        assert!(cbor::from_slice::<QuarantineId>(&cbor::to_vec(&vec![7u8; 16]).unwrap()).is_err());
    }
}

/// The successful output of `open_shell`. Failures carry a reason without output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenShellOutput {
    /// The session requested in the signed command, without a UUID version restriction here.
    pub session_id: ShellSessionId,
    /// The hybrid server share: exactly 1,120 bytes.
    #[serde(with = "server_share")]
    pub server_share: Vec<u8>,
    /// The endpoint-signed `senta-shell-open` transcript binding.
    pub handshake_jws: String,
    /// The endpoint's start time.
    pub started_at: OutputTimestamp,
}

mod server_share {
    use serde::{Deserialize, Deserializer, Serializer, de, ser};

    use crate::connection::cbor;
    use crate::investigation::SERVER_SHARE_BYTES;
    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        if bytes.len() != SERVER_SHARE_BYTES {
            return Err(ser::Error::custom("server_share must be 1120 bytes"));
        }
        serializer.serialize_bytes(bytes)
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        #[derive(Deserialize)]
        struct Bytes(#[serde(with = "cbor::bytes")] Vec<u8>);
        let bytes = Bytes::deserialize(deserializer)?.0;
        if bytes.len() != SERVER_SHARE_BYTES {
            return Err(de::Error::custom("server_share must be 1120 bytes"));
        }
        Ok(bytes)
    }
}

/// The declared SQLite column type. Individual values may have another type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QueryColumnType {
    /// Text.
    Text,
    /// Signed 64-bit integer.
    Integer,
    /// Floating point.
    Real,
    /// Bytes.
    Blob,
    /// Null.
    Null,
}
closed_string_enum!(QueryColumnType, "a SQLite column type", {
    Text => "text", Integer => "integer", Real => "real", Blob => "blob", Null => "null",
});

/// One column of a query result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryColumn {
    /// The column name.
    pub name: String,
    /// The declared type, independent of the type of each row value.
    #[serde(rename = "type")]
    pub r#type: QueryColumnType,
}

/// A SQLite value encoded directly in CBOR, without a variant tag.
///
/// Real values use the shortest lossless CBOR float encoding. Integers remain
/// integers; decoding never converts an integer to a real value.
#[derive(Clone, Debug, PartialEq)]
pub enum QueryValue {
    /// SQL NULL.
    Null,
    /// A signed 64-bit integer.
    Integer(i64),
    /// A floating-point value.
    Real(f64),
    /// UTF-8 text.
    Text(String),
    /// Arbitrary bytes.
    Blob(Vec<u8>),
}
impl Serialize for QueryValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Integer(value) => serializer.serialize_i64(*value),
            Self::Real(value) => serializer.serialize_f64(*value),
            Self::Text(value) => serializer.serialize_str(value),
            Self::Blob(value) => serializer.serialize_bytes(value),
        }
    }
}
impl<'de> Deserialize<'de> for QueryValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;
        impl Visitor<'_> for ValueVisitor {
            type Value = QueryValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SQLite CBOR value")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(QueryValue::Null)
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(QueryValue::Integer(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                i64::try_from(v).map(QueryValue::Integer).map_err(E::custom)
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(QueryValue::Real(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(QueryValue::Text(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(QueryValue::Text(v))
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(QueryValue::Blob(v.into()))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(QueryValue::Blob(v))
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

/// The successful output of `run_query`. Failures, including timeout, carry no output.
///
/// Each row has exactly one value per column, and `row_count` equals `rows.len()`.
/// The endpoint must also set `truncated` when stopping at the requested `max_rows`.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(try_from = "RawRunQueryOutput")]
pub struct RunQueryOutput {
    /// The result columns.
    pub columns: Vec<QueryColumn>,
    /// The result rows, each of the same width as `columns`.
    pub rows: Vec<Vec<QueryValue>>,
    /// The number of rows actually present.
    pub row_count: u64,
    /// Whether rows were omitted for any limit.
    pub truncated: bool,
    /// Monotonic execution duration in milliseconds.
    pub duration_ms: u64,
    /// Query warnings.
    pub warnings: Vec<String>,
}
#[derive(Deserialize)]
struct RawRunQueryOutput {
    columns: Vec<QueryColumn>,
    rows: Vec<Vec<QueryValue>>,
    row_count: u64,
    truncated: bool,
    duration_ms: u64,
    warnings: Vec<String>,
}
impl TryFrom<RawRunQueryOutput> for RunQueryOutput {
    type Error = &'static str;
    fn try_from(raw: RawRunQueryOutput) -> Result<Self, Self::Error> {
        let out = Self {
            columns: raw.columns,
            rows: raw.rows,
            row_count: raw.row_count,
            truncated: raw.truncated,
            duration_ms: raw.duration_ms,
            warnings: raw.warnings,
        };
        out.check()?;
        Ok(out)
    }
}
impl RunQueryOutput {
    fn check(&self) -> Result<(), &'static str> {
        if u64::try_from(self.rows.len()).ok() != Some(self.row_count) {
            return Err("row_count differs from rows length");
        }
        if self.rows.iter().any(|row| row.len() != self.columns.len()) {
            return Err("query row width differs from columns");
        }
        Ok(())
    }

    /// Keeps the longest row prefix whose encoded output fits [`OUTPUT_LIMIT`].
    ///
    /// Sets `truncated` when rows are dropped, preserving a preexisting true value.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid row widths/counts, encoding failures, or metadata
    /// that exceeds the limit even without rows.
    pub fn truncate_to_limit(mut self) -> Result<Self, EncodeError> {
        self.check().map_err(EncodeError::new)?;
        if self.prefix(self.rows.len()).fits_limit()? {
            return Ok(self);
        }
        self.truncated = true;
        if !self.prefix(0).fits_limit()? {
            return Err(EncodeError::new("query output metadata exceeds 1 MiB"));
        }
        let (mut lo, mut hi) = (0, self.rows.len());
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if self.prefix(mid).fits_limit()? {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        self.rows.truncate(lo);
        self.row_count = u64::try_from(lo).map_err(|e| EncodeError::new(e.to_string()))?;
        CommandOutput::encode(&self)?;
        Ok(self)
    }
    fn prefix(&self, len: usize) -> QueryPrefix<'_> {
        // Binary search only asks for prefixes within the existing row count.
        QueryPrefix {
            columns: &self.columns,
            rows: &self.rows[..len],
            row_count: len,
            truncated: self.truncated,
            duration_ms: self.duration_ms,
            warnings: &self.warnings,
        }
    }
}
#[derive(Serialize)]
struct QueryPrefix<'a> {
    columns: &'a [QueryColumn],
    rows: &'a [Vec<QueryValue>],
    row_count: usize,
    truncated: bool,
    duration_ms: u64,
    warnings: &'a [String],
}
impl QueryPrefix<'_> {
    fn fits_limit(&self) -> Result<bool, EncodeError> {
        // Count without copying potentially large query values, stopping at the limit.
        let mut budget = OutputBudget(OUTPUT_LIMIT);
        match ciborium::ser::into_writer(self, &mut budget) {
            Ok(()) => Ok(true),
            Err(ciborium::ser::Error::Io(_)) => Ok(false),
            Err(error) => Err(EncodeError::new(error.to_string())),
        }
    }
}
struct OutputBudget(usize);
impl std::io::Write for OutputBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| std::io::Error::other("query output exceeds limit"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Serialize for RunQueryOutput {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.check().map_err(serde::ser::Error::custom)?;
        self.prefix(self.rows.len()).serialize(serializer)
    }
}
