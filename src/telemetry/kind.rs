//! The record kind registry: which numbers belong to which family of
//! kinds, the kinds defined so far, and whether a receiver accepts a kind.
//!
//! A record's `kind` is a `u16`, split into ranges by family:
//!
//! | Range | Family |
//! | --- | --- |
//! | 1–255 | Sysmon, numbered by event ID; Windows and Linux share a number, and the header's `os` tells them apart |
//! | 1000–1099 | Windows event logs |
//! | 1100–1199 | Linux logs |
//! | 1200–1299 | macOS |
//! | 1300–1399 | Host state |
//! | 1400–1499 | Verdicts |
//!
//! Every other number, 0, 256–999 and 1500 and above, belongs to no
//! family.

use std::ops::RangeInclusive;

use crate::connection::AcceptedKind;
use crate::host::OsFamily;

/// Sysmon ProcessCreate.
pub const SYSMON_PROCESS_CREATE: u16 = 1;
/// Sysmon FileCreateTime.
pub const SYSMON_FILE_CREATE_TIME: u16 = 2;
/// Sysmon NetworkConnect.
pub const SYSMON_NETWORK_CONNECT: u16 = 3;
/// Sysmon service state change.
pub const SYSMON_SERVICE_STATE_CHANGE: u16 = 4;
/// Sysmon ProcessTerminate.
pub const SYSMON_PROCESS_TERMINATE: u16 = 5;
/// Sysmon DriverLoad.
pub const SYSMON_DRIVER_LOAD: u16 = 6;
/// Sysmon ImageLoad.
pub const SYSMON_IMAGE_LOAD: u16 = 7;
/// Sysmon CreateRemoteThread.
pub const SYSMON_CREATE_REMOTE_THREAD: u16 = 8;
/// Sysmon RawAccessRead.
pub const SYSMON_RAW_ACCESS_READ: u16 = 9;
/// Sysmon ProcessAccess.
pub const SYSMON_PROCESS_ACCESS: u16 = 10;
/// Sysmon FileCreate.
pub const SYSMON_FILE_CREATE: u16 = 11;
/// Sysmon RegistryEvent (Object create and delete).
pub const SYSMON_REGISTRY_ADD_DELETE: u16 = 12;
/// Sysmon RegistryEvent (Value Set).
pub const SYSMON_REGISTRY_VALUE_SET: u16 = 13;
/// Sysmon RegistryEvent (Key and Value Rename).
pub const SYSMON_REGISTRY_RENAME: u16 = 14;
/// Sysmon FileCreateStreamHash.
pub const SYSMON_FILE_CREATE_STREAM_HASH: u16 = 15;
/// Sysmon configuration change.
pub const SYSMON_CONFIG_CHANGE: u16 = 16;
/// Sysmon PipeEvent (Pipe Created).
pub const SYSMON_PIPE_CREATED: u16 = 17;
/// Sysmon DnsQuery.
pub const SYSMON_DNS_QUERY: u16 = 22;
/// Sysmon FileDelete.
pub const SYSMON_FILE_DELETE: u16 = 23;
/// Sysmon ProcessTampering.
pub const SYSMON_PROCESS_TAMPERING: u16 = 25;
/// Sysmon FileDeleteDetected.
pub const SYSMON_FILE_DELETE_DETECTED: u16 = 26;
/// Sysmon error.
pub const SYSMON_ERROR: u16 = 255;
/// The Windows event log.
pub const WINDOWS_EVENT_LOG: u16 = 1000;
/// An AMSI scan.
pub const AMSI_SCAN: u16 = 1001;
/// A Windows ETW event.
pub const WINDOWS_ETW: u16 = 1002;
/// journald.
pub const JOURNALD: u16 = 1100;
/// auditd.
pub const AUDITD: u16 = 1101;

/// A macOS process execution or fork.
pub const MACOS_PROCESS_EXEC: u16 = 1200;
/// A macOS process exit.
pub const MACOS_PROCESS_EXIT: u16 = 1201;
/// A macOS file creation, rename or deletion.
pub const MACOS_FILE: u16 = 1202;
/// A macOS network flow.
pub const MACOS_NETWORK: u16 = 1203;
/// A macOS volume mount or unmount.
pub const MACOS_MOUNT: u16 = 1204;
/// A macOS login, session or authentication event.
pub const MACOS_LOGIN: u16 = 1205;
/// A macOS account or group change.
pub const MACOS_ACCOUNT: u16 = 1206;
/// A macOS launch item added or removed.
pub const MACOS_LAUNCH_ITEM: u16 = 1207;
/// Access to another process on macOS that can inject code.
pub const MACOS_INJECTION: u16 = 1208;
/// A library mapped into a macOS process.
pub const MACOS_LIBRARY: u16 = 1209;
/// A macOS security feature's event.
pub const MACOS_SECURITY: u16 = 1210;
/// A macOS unified log message.
pub const MACOS_UNIFIED_LOG: u16 = 1211;

/// Host operating system state.
pub const HOST_OS: u16 = 1300;
/// Host hardware state.
pub const HOST_HARDWARE: u16 = 1301;
/// Host interface state.
pub const HOST_INTERFACE: u16 = 1302;
/// Host listening port state.
pub const HOST_LISTENING_PORT: u16 = 1303;
/// Host service state.
pub const HOST_SERVICE: u16 = 1304;
/// Host software state.
pub const HOST_SOFTWARE: u16 = 1305;
/// Host user state.
pub const HOST_USER: u16 = 1306;
/// Host group state.
pub const HOST_GROUP: u16 = 1307;
/// Host startup item state.
pub const HOST_STARTUP_ITEM: u16 = 1308;
/// Host kernel module state.
pub const HOST_KERNEL_MODULE: u16 = 1309;
/// Host root certificate state.
pub const HOST_ROOT_CERTIFICATE: u16 = 1310;
/// Host security feature state.
pub const HOST_SECURITY_FEATURE: u16 = 1311;
/// Host firewall state.
pub const HOST_FIREWALL: u16 = 1312;
/// Host patch state.
pub const HOST_PATCH: u16 = 1313;

/// An endpoint rule verdict or verdict summary.
pub const ENDPOINT_VERDICT: u16 = 1400;

pub(crate) const HOST_STATE_KINDS: RangeInclusive<u16> = 1300..=1399;

const WINDOWS: &[OsFamily] = &[OsFamily::Windows];
const LINUX: &[OsFamily] = &[OsFamily::Linux];
const MACOS: &[OsFamily] = &[OsFamily::Macos];
const WINDOWS_LINUX: &[OsFamily] = &[OsFamily::Windows, OsFamily::Linux];

/// The current schema version of every kind defined so far.
const SCHEMA_1: u16 = 1;

/// The family a record kind's number belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KindFamily {
    /// Sysmon events, 1–255.
    Sysmon,
    /// Windows event logs, 1000–1099.
    WindowsEventLog,
    /// Linux logs, 1100–1199.
    LinuxLog,
    /// macOS, 1200–1299.
    Macos,
    /// Host state, 1300–1399.
    HostState,
    /// Endpoint verdicts, 1400–1499.
    Verdict,
}

/// Returns the family a record kind's number belongs to, or `None` when it
/// belongs to none.
#[must_use]
pub fn family(kind: u16) -> Option<KindFamily> {
    match kind {
        1..=255 => Some(KindFamily::Sysmon),
        1000..=1099 => Some(KindFamily::WindowsEventLog),
        1100..=1199 => Some(KindFamily::LinuxLog),
        1200..=1299 => Some(KindFamily::Macos),
        kind if HOST_STATE_KINDS.contains(&kind) => Some(KindFamily::HostState),
        1400..=1499 => Some(KindFamily::Verdict),
        _ => None,
    }
}

/// What the registry says about a defined record kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindInfo {
    os: &'static [OsFamily],
    schema: u16,
}

impl KindInfo {
    /// Returns the OS families whose endpoints send the kind.
    #[must_use]
    pub fn os(&self) -> &'static [OsFamily] {
        self.os
    }

    /// Returns the kind's current schema version.
    #[must_use]
    pub fn schema(&self) -> u16 {
        self.schema
    }
}

/// Returns the OS families that send a record kind and its current schema
/// version, or `None` for a number that names no defined kind.
///
/// Adding a field to a kind's body raises that kind's schema version. A
/// receiver announces the kinds it accepts, each with a range of schema
/// versions, in the accepted kinds of its `HelloAck`
/// ([`crate::connection::HelloAck::accepted_kinds`]); see [`accepts`].
#[must_use]
pub fn info(kind: u16) -> Option<KindInfo> {
    let os = match kind {
        SYSMON_PROCESS_CREATE
        | SYSMON_NETWORK_CONNECT
        | SYSMON_SERVICE_STATE_CHANGE
        | SYSMON_CONFIG_CHANGE
        | SYSMON_ERROR
        | SYSMON_PROCESS_TERMINATE
        | SYSMON_PROCESS_ACCESS
        | SYSMON_FILE_CREATE
        | SYSMON_FILE_DELETE
        | HOST_OS
        | HOST_HARDWARE
        | HOST_INTERFACE
        | HOST_LISTENING_PORT
        | HOST_SERVICE
        | HOST_SOFTWARE
        | HOST_USER
        | HOST_GROUP
        | HOST_STARTUP_ITEM
        | HOST_KERNEL_MODULE
        | HOST_ROOT_CERTIFICATE
        | HOST_SECURITY_FEATURE
        | HOST_FIREWALL
        | HOST_PATCH
        | ENDPOINT_VERDICT => WINDOWS_LINUX,
        SYSMON_FILE_CREATE_TIME
        | SYSMON_DRIVER_LOAD
        | SYSMON_IMAGE_LOAD
        | SYSMON_CREATE_REMOTE_THREAD
        | SYSMON_REGISTRY_ADD_DELETE
        | SYSMON_REGISTRY_VALUE_SET
        | SYSMON_REGISTRY_RENAME
        | SYSMON_FILE_CREATE_STREAM_HASH
        | SYSMON_PIPE_CREATED
        | SYSMON_DNS_QUERY
        | SYSMON_PROCESS_TAMPERING
        | SYSMON_FILE_DELETE_DETECTED
        | WINDOWS_EVENT_LOG
        | AMSI_SCAN
        | WINDOWS_ETW => WINDOWS,
        SYSMON_RAW_ACCESS_READ | JOURNALD | AUDITD => LINUX,
        MACOS_PROCESS_EXEC | MACOS_PROCESS_EXIT | MACOS_FILE | MACOS_NETWORK | MACOS_MOUNT
        | MACOS_LOGIN | MACOS_ACCOUNT | MACOS_LAUNCH_ITEM | MACOS_INJECTION | MACOS_LIBRARY
        | MACOS_SECURITY | MACOS_UNIFIED_LOG => MACOS,
        _ => return None,
    };
    Some(KindInfo {
        os,
        schema: SCHEMA_1,
    })
}

/// Returns whether a receiver that accepts `accepted` takes a record of
/// `kind` at schema version `schema`.
///
/// It does when some element names `kind` and has
/// `schema_min ≤ schema ≤ schema_max`. An empty list accepts nothing, and
/// an element whose `schema_min` exceeds its `schema_max` accepts nothing.
#[must_use]
pub fn accepts(accepted: &[AcceptedKind], kind: u16, schema: u16) -> bool {
    accepted
        .iter()
        .any(|entry| entry.kind == kind && entry.schema_min <= schema && schema <= entry.schema_max)
}
