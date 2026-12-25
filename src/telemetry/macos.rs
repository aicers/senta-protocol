//! The bodies of the macOS record kinds (1200–1211), each at schema
//! version 1, and the macOS process key.
//!
//! | Kind | Constant | Body |
//! | --- | --- | --- |
//! | 1200 | [`kind::MACOS_PROCESS_EXEC`] | [`MacosExecBody`] |
//! | 1201 | [`kind::MACOS_PROCESS_EXIT`] | [`MacosExitBody`] |
//! | 1202 | [`kind::MACOS_FILE`] | [`MacosFileBody`] |
//! | 1203 | [`kind::MACOS_NETWORK`] | [`MacosNetworkBody`] |
//! | 1204 | [`kind::MACOS_MOUNT`] | [`MacosEventBody`] |
//! | 1205 | [`kind::MACOS_LOGIN`] | [`MacosEventBody`] |
//! | 1206 | [`kind::MACOS_ACCOUNT`] | [`MacosEventBody`] |
//! | 1207 | [`kind::MACOS_LAUNCH_ITEM`] | [`MacosEventBody`] |
//! | 1208 | [`kind::MACOS_INJECTION`] | [`MacosEventBody`] |
//! | 1209 | [`kind::MACOS_LIBRARY`] | [`MacosEventBody`] |
//! | 1210 | [`kind::MACOS_SECURITY`] | [`MacosEventBody`] |
//! | 1211 | [`kind::MACOS_UNIFIED_LOG`] | [`MacosEventBody`] |
//!
//! Kinds 1200 to 1202 and 1204 to 1210 come from Apple's Endpoint Security
//! (ES), 1203 from the content filter, and 1211 from the unified log.
//!
//! # CBOR shape
//!
//! The bodies follow the CBOR rules of [`crate::connection::cbor`]. A body
//! is a map whose keys are its field names, written in the order the type
//! declares them. Only `action`, `event` and a network body's `flow_id` are
//! required, so that a record still reads after a customer's field
//! exclusions took fields out of it. An optional field with no value is not
//! sent, and a missing key and a null both read as no value. A key the
//! receiver does not know is ignored.
//!
//! The **process fields** are `process_id`, `image`, `signing_id`,
//! `team_id`, `platform_binary`, `user_id` and `user`. Kinds 1200 to 1203
//! carry them in the body's own map; a [`MacosEventBody`] carries them in
//! the map under `process` ([`MacosProcess`]).
//!
//! Decoding checks types only. A receiver does not refuse an `action` or
//! `event` it does not know, an `event` under another kind than its own, a
//! name in `fields` the tables below do not list, a hash string of another
//! length or a value longer than the limits below, and keeps each as
//! received.
//!
//! # Values
//!
//! The rest of this page is what the sender, senta, keeps to and a receiver
//! relies on.
//!
//! - Bytes that are not UTF-8 are replaced with the replacement character,
//!   U+FFFD.
//! - A path is as ES gave it: `/private/tmp` is not shortened to `/tmp`.
//! - `sha256` and `cdhash` are lowercase hexadecimal text, not byte
//!   strings.
//! - Environment variables are carried for no event.
//!
//! In [`MacosEventBody::fields`] every value is text:
//!
//! - a number is a decimal string, and a boolean `true` or `false`;
//! - bytes are lowercase hexadecimal;
//! - a list repeats the same name, once per element;
//! - an enumeration is the name of its ES constant, without the prefix
//!   below and in lowercase: `ES_OPENSSH_AUTH_FAIL_PASSWD` is
//!   `auth_fail_passwd`. A value the ES headers do not name is a decimal
//!   string.
//!
//! | Field | Prefix taken off |
//! | --- | --- |
//! | `result_type` | `ES_OPENSSH_` |
//! | `method` | `ES_AUTHENTICATION_TYPE_` |
//! | `account_type` | `ES_OD_ACCOUNT_TYPE_` |
//! | `record_type` | `ES_OD_RECORD_TYPE_`; that of `authentication` is a string in ES and stays as it is |
//! | `item_type` | `ES_BTM_ITEM_TYPE_` |
//! | `identity_type` | `ES_TCC_IDENTITY_TYPE_` |
//! | `update_type` | `ES_TCC_EVENT_TYPE_` |
//! | `right` | `ES_TCC_AUTHORIZATION_RIGHT_` |
//! | `reason` | `ES_TCC_AUTHORIZATION_REASON_` |
//! | `install_source` | `ES_PROFILE_SOURCE_` |
//!
//! # Truncation
//!
//! - The sender cuts `args`, counted as the sum of its elements' bytes, and
//!   `command_line` at 32 KiB (32,768 bytes) each, and sets
//!   `args_truncated` to true when it cut either.
//! - It cuts each value in `fields` of kinds 1204 to 1210 at 32,768 bytes.
//! - Of the `member_name`s of `od_group_set` it carries, from the first on,
//!   only as many as keep the record within
//!   [`MAX_RECORD_LEN`](super::MAX_RECORD_LEN).
//!
//! Nothing marks a cut of the last two.
//!
//! # `event` and `fields`
//!
//! The sender carries only the names in this table, and leaves out one that
//! the event does not have or that is empty. In parentheses is the name of
//! the member of the ES structure where it differs.
//!
//! | Kind | `event` | `fields` |
//! | --- | --- | --- |
//! | 1204 | `mount`, `unmount` | `mount_point`, `mount_from`, `fs_type` (from `statfs`) |
//! | 1205 | `lw_session_login`, `lw_session_logout`, `lw_session_lock`, `lw_session_unlock` | `username`, `graphical_session_id` |
//! | 1205 | `login_login`, `login_logout` | `username`, `uid`, `success`, `failure_message` |
//! | 1205 | `openssh_login`, `openssh_logout` | `username`, `uid`, `source_address`, `success`, `result_type` |
//! | 1205 | `screensharing_attach`, `screensharing_detach` | `source_address`, `viewer_appleid`, `authentication_type`, `authentication_username`, `session_username`, `success` |
//! | 1205 | `authentication` | `method` (`type`), `success`, `record_type`, `record_name`, `node_name`, `username`, `uid`, `kerberos_principal`; only those the method has |
//! | 1205 | `su` | `from_username`, `from_uid`, `to_username`, `to_uid`, `shell`, `command` (`argv` joined with spaces), `success`, `failure_message` |
//! | 1205 | `sudo` | `from_username`, `from_uid`, `to_username`, `to_uid`, `command`, `success`, `failure_message` |
//! | 1206 | `od_create_user`, `od_delete_user`, `od_enable_user`, `od_disable_user` | `user_name`, `node_name`, `error_code` |
//! | 1206 | `od_create_group`, `od_delete_group` | `group_name`, `node_name`, `error_code` |
//! | 1206 | `od_group_add`, `od_group_remove`, `od_group_set` | `group_name`, `member_name` (a name or a UUID, by the kind of member), `node_name`, `error_code` |
//! | 1206 | `od_modify_password` | `account_type`, `account_name`, `node_name`, `error_code` |
//! | 1206 | `od_attribute_value_add`, `od_attribute_value_remove`, `od_attribute_set` | `record_type`, `record_name`, `attribute_name`, `node_name`, `error_code`; never the attribute's value, which may hold authentication material |
//! | 1207 | `btm_launch_item_add`, `btm_launch_item_remove` | `item_type`, `legacy`, `managed`, `uid`, `item_url`, `app_url`, `executable_path` |
//! | 1208 | `remote_thread_create`, `get_task` | `target_process_id`, `target_image`, `target_signing_id`, `target_team_id` |
//! | 1209 | `mmap` | `path` (`source`), `protection` (the integer as it is) |
//! | 1210 | `xp_malware_detected`, `xp_malware_remediated` | `malware_identifier`, `signature_version`, `incident_identifier`, `path` (`detected_path`, `remediated_path`), `action_type`, `success`, `result_description` |
//! | 1210 | `gatekeeper_user_override` | `path` (`file`), `sha256`, `signing_id`, `team_id` |
//! | 1210 | `tcc_modify` | `service`, `identity`, `identity_type`, `update_type`, `right`, `reason` |
//! | 1210 | `profile_add`, `profile_remove` | `identifier`, `uuid`, `install_source`, `organization`, `display_name`, `scope`, `is_update` |
//! | 1211 | `application_firewall`, `software_install`, `remote_management` | `subsystem`, `category`, `message` |
//!
//! # The header's process key
//!
//! The header's `process_key` ([`super::RecordHeader::process_key`]) is made
//! by [`macos_process_key`] and names:
//!
//! - 1200: the process newly executed, or forked;
//! - 1201: the process that ended;
//! - 1202 and 1203: the process that did it;
//! - 1204 to 1210: the process that **asked for** it, the principal
//!   process, chosen as below;
//! - 1211: none, ever, which [`super::Record::validate`] checks.
//!
//! It is empty when the process is not known.
//!
//! The principal process of kinds 1204 to 1210 is the first of these that
//! applies, and `process` of the [`MacosEventBody`] is the same process:
//!
//! 1. The ES event's `instigator`, when it has a value.
//! 2. The process of its `instigator_token`, when `instigator` is empty and
//!    `instigator_token` (ES message version 8 and later) has a value.
//! 3. The `process` of the ES message, when the event has no such members
//!    at all. When it has them and both are empty, the principal process is
//!    not known, and the message's `process` does not stand in for it.
//!
//! For authentication, OpenDirectory, BTM, profile and TCC events the
//! message's `process` is the system daemon that emitted the event. When it
//! is not the principal process, its path goes in
//! [`MacosEventBody::submitter_image`].
//!
//! # Field exclusion
//!
//! The `field_exclusions` of the `senta-policy` document name the fields of
//! the macOS kinds as follows. senta takes them out; nothing here does.
//!
//! - For 1200 to 1203, the body's field names. For 1204 to 1211, the names
//!   in `fields` and those of the process fields; a name that is both, as
//!   `signing_id` and `team_id` of `gatekeeper_user_override` are, takes
//!   out both.
//! - A required field is never taken out.
//! - `command_line` also takes out `args` and `parent_command_line`, and,
//!   when it is in the list of 1200, `command` of `su` and `sudo` in 1205
//!   as well, so that the same secret does not stay in another field.
//!
//! ```
//! use senta_protocol::telemetry::macos::{MacosEventBody, MacosField, MacosProcess};
//!
//! let body = MacosEventBody {
//!     event: "mount".to_owned(),
//!     process: Some(MacosProcess {
//!         process_id: Some(312),
//!         image: Some("/sbin/mount_apfs".to_owned()),
//!         ..MacosProcess::default()
//!     }),
//!     submitter_image: None,
//!     fields: Some(vec![MacosField {
//!         name: "mount_point".to_owned(),
//!         value: "/Volumes/Tools".to_owned(),
//!     }]),
//! };
//! let record_body = body.to_body()?;
//! assert_eq!(MacosEventBody::decode(&record_body)?, body);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::net::IpAddr;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(doc)]
use super::kind;
use super::{ProcessKey, RecordBody, ip};
use crate::connection::{DecodeError, EncodeError, cbor};
use crate::host::OsFamily;

/// The bytes of a macOS process key: the boot session UUID, the pid and
/// the pidversion.
const PROCESS_KEY_LEN: usize = 24;

/// What a macOS process key is made of, as [`read_macos_process_key`]
/// returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacosProcessKey {
    /// The UUID of the boot session, `kern.bootsessionuuid`.
    pub boot_uuid: Uuid,
    /// The process ID.
    pub pid: u32,
    /// The version of the process ID, which tells apart the processes, and
    /// the executions, that used the same pid within one boot.
    pub pidversion: u32,
}

/// Makes the key of a macOS process.
///
/// The value is 24 bytes: the 16 bytes of the boot session UUID
/// (`kern.bootsessionuuid`) in the order it is written, then the pid and
/// the pidversion, 4 bytes each, big-endian. A (pid, pidversion) pair can
/// come back after a reboot, so the boot session goes ahead of it.
///
/// The `previous_process_key`, `parent_process_key` and
/// `responsible_process_key` of a [`MacosExecBody`] hold the same 24 bytes,
/// the `value` of this key.
///
/// ```
/// use senta_protocol::telemetry::macos::{macos_process_key, read_macos_process_key};
/// use uuid::Uuid;
///
/// let boot = Uuid::from_u128(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
/// let key = macos_process_key(boot, 501, 1_234);
/// assert_eq!(key.value.len(), 24);
///
/// let read = read_macos_process_key(&key).expect("a macOS key of 24 bytes");
/// assert_eq!((read.boot_uuid, read.pid, read.pidversion), (boot, 501, 1_234));
/// ```
#[must_use]
pub fn macos_process_key(boot_uuid: Uuid, pid: u32, pidversion: u32) -> ProcessKey {
    let mut value = Vec::with_capacity(PROCESS_KEY_LEN);
    value.extend_from_slice(boot_uuid.as_bytes());
    value.extend_from_slice(&pid.to_be_bytes());
    value.extend_from_slice(&pidversion.to_be_bytes());
    ProcessKey {
        os: OsFamily::Macos,
        value,
    }
}

/// Reads what [`macos_process_key`] made a key of, or returns `None` when
/// the key's `os` is not [`OsFamily::Macos`] or its value is not 24 bytes.
#[must_use]
pub fn read_macos_process_key(key: &ProcessKey) -> Option<MacosProcessKey> {
    if key.os != OsFamily::Macos {
        return None;
    }
    let (boot_uuid, rest) = key.value.split_first_chunk::<16>()?;
    let (pid, rest) = rest.split_first_chunk::<4>()?;
    let pidversion = <[u8; 4]>::try_from(rest).ok()?;
    Some(MacosProcessKey {
        boot_uuid: Uuid::from_bytes(*boot_uuid),
        pid: u32::from_be_bytes(*pid),
        pidversion: u32::from_be_bytes(pidversion),
    })
}

/// One named value of a [`MacosEventBody`].
///
/// A CBOR map `{name, value}`, both required and both text. How a value is
/// written is under [Values](self#values).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MacosField {
    /// The field's name.
    pub name: String,
    /// The field's value.
    pub value: String,
}

/// Declares a struct that carries the process fields in its own map: its
/// required fields, then the process fields, then its other optional ones.
///
/// The bodies carry the process fields themselves rather than flatten a
/// [`MacosProcess`] into them: `#[serde(flatten)]` buffers the map through
/// serde's own data model, which drops the crate's CBOR type rules, and
/// encodes it at an indefinite length.
macro_rules! process_fields {
    (
        $(#[$meta:meta])*
        $name:ident {
            required {
                $( $(#[$required_meta:meta])* $required:ident: $required_ty:ty, )*
            }
            optional {
                $( $(#[$optional_meta:meta])* $optional:ident: $optional_ty:ty, )*
            }
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub struct $name {
            $(
                $(#[$required_meta])*
                pub $required: $required_ty,
            )*
            /// The process ID.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub process_id: Option<u32>,
            /// The path of the executable.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub image: Option<String>,
            /// The signing identifier of its code signature.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub signing_id: Option<String>,
            /// The team identifier of its code signature.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub team_id: Option<String>,
            /// Whether it is an Apple platform binary.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub platform_binary: Option<bool>,
            /// The effective user ID.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub user_id: Option<u32>,
            /// The name of that user.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub user: Option<String>,
            $(
                $(#[$optional_meta])*
                #[serde(default, skip_serializing_if = "Option::is_none")]
                pub $optional: Option<$optional_ty>,
            )*
        }
    };
}

process_fields! {
    /// The process fields of a [`MacosEventBody`], under its `process`.
    ///
    /// A CBOR map with the field names as text keys, every field optional.
    /// Kinds 1200 to 1203 carry the same fields in the body's own map.
    #[derive(Default)]
    MacosProcess {
        required {}
        optional {}
    }
}

process_fields! {
    /// The body of a process execution, kind 1200, at schema version 1.
    ///
    /// The process fields are those of the process newly executed or
    /// forked, the one the header's `process_key` names.
    MacosExecBody {
        required {
            /// What happened: `exec` or `fork`. Unknown text is preserved.
            action: String,
        }
        optional {
            /// The arguments joined with spaces, at most 32,768 bytes.
            command_line: String,
            /// The arguments, in order, at most 32,768 bytes in all.
            args: Vec<String>,
            /// Whether `args` or `command_line` was cut.
            args_truncated: bool,
            /// The working directory.
            current_directory: String,
            /// The script, for one run through its shebang line.
            script_path: String,
            /// The path of the controlling terminal.
            tty: String,
            /// The code directory hash, in lowercase hexadecimal.
            cdhash: String,
            /// The SHA-256 of the executable, in lowercase hexadecimal.
            sha256: String,
            /// Whether the executable has the quarantine attribute.
            quarantined: bool,
            /// The key of the execution before this one in the same pid,
            /// as [`macos_process_key`] makes its value.
            #[serde(with = "cbor::bytes::option")]
            previous_process_key: Vec<u8>,
            /// The key of the parent process, as [`macos_process_key`]
            /// makes its value.
            #[serde(with = "cbor::bytes::option")]
            parent_process_key: Vec<u8>,
            /// The process ID of the parent.
            parent_process_id: u32,
            /// The path of the parent's executable.
            parent_image: String,
            /// The parent's arguments joined with spaces.
            parent_command_line: String,
            /// The key of the process responsible for this one, as
            /// [`macos_process_key`] makes its value.
            #[serde(with = "cbor::bytes::option")]
            responsible_process_key: Vec<u8>,
            /// The path of the responsible process's executable.
            responsible_image: String,
        }
    }
}

process_fields! {
    /// The body of a process exit, kind 1201, at schema version 1.
    ///
    /// The process fields are those of the process that ended.
    MacosExitBody {
        required {
            /// What happened: `exit`. Unknown text is preserved.
            action: String,
        }
        optional {
            /// The exit code.
            exit_code: i32,
            /// The number of the signal that ended it.
            signal: i32,
        }
    }
}

process_fields! {
    /// The body of a file event, kind 1202, at schema version 1.
    ///
    /// The process fields are those of the process that did it.
    MacosFileBody {
        required {
            /// What happened: `create`, `rename` or `delete`. Unknown text
            /// is preserved.
            action: String,
        }
        optional {
            /// The path of the file; for a rename, its new path.
            target_filename: String,
            /// The path the file had before a rename.
            previous_filename: String,
        }
    }
}

process_fields! {
    /// The body of a network flow, kind 1203, at schema version 1.
    ///
    /// The process fields are those of the principal process, the one the
    /// flow belongs to.
    MacosNetworkBody {
        required {
            /// What happened: `connect` or `disconnect`. Unknown text is
            /// preserved.
            action: String,
            /// The flow's UUID, the same in both records of one flow.
            #[serde(with = "cbor::uuid")]
            flow_id: Uuid,
        }
        optional {
            /// The process ID of the process that opened the flow on the
            /// principal process's behalf.
            via_process_id: u32,
            /// The path of that process's executable.
            via_image: String,
            /// The IP protocol number.
            protocol: u8,
            /// Whether this Mac opened the connection.
            initiated: bool,
            /// The local address.
            #[serde(with = "ip::option")]
            local_ip: IpAddr,
            /// The local port.
            local_port: u16,
            /// The remote address.
            #[serde(with = "ip::option")]
            remote_ip: IpAddr,
            /// The remote port.
            remote_port: u16,
            /// The remote host name.
            remote_hostname: String,
            /// The name a DNS flow asked for.
            dns_query: String,
            /// The number of DNS flows gathered into this record.
            dns_count: u32,
            /// When the flow ended, in integer Unix nanoseconds.
            #[serde(with = "cbor::timestamp::option")]
            ended_at: Timestamp,
            /// The number of bytes received.
            bytes_in: u64,
            /// The number of bytes sent.
            bytes_out: u64,
        }
    }
}

/// The body of kinds 1204 to 1211, at schema version 1: an event by its
/// name, with its details as named values.
///
/// Which `event`s each kind has, and which names each event carries in
/// `fields`, is under [`event` and `fields`](self#event-and-fields).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MacosEventBody {
    /// The event's name. Unknown text is preserved.
    pub event: String,
    /// The principal process, the one the header's `process_key` names; in
    /// 1211, which has no such key, the process that logged the message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<MacosProcess>,
    /// The path of the system daemon that emitted the event, when it is not
    /// the principal process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitter_image: Option<String>,
    /// The event's named values. They keep their order, and every one is
    /// kept even when two share a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<MacosField>>,
}

/// Implements a body's conversions from and into a record's open body.
macro_rules! record_body {
    ($($name:ident),+ $(,)?) => {
        $(
            impl $name {
                /// Decodes the body of a record, checking types only.
                ///
                /// # Errors
                ///
                /// Returns the error of [`RecordBody::decode`] when a
                /// required field is missing, a field is of another type,
                /// or a map holds the same key twice.
                pub fn decode(body: &RecordBody) -> Result<Self, DecodeError> {
                    body.decode()
                }

                /// Encodes the body for a record. It does not check the
                /// sender's rules on values and lengths.
                ///
                /// # Errors
                ///
                /// Returns an error when a time is outside the range of an
                /// `i64` count of nanoseconds.
                pub fn to_body(&self) -> Result<RecordBody, EncodeError> {
                    RecordBody::encode(self)
                }
            }
        )+
    };
}

record_body!(
    MacosExecBody,
    MacosExitBody,
    MacosFileBody,
    MacosNetworkBody,
    MacosEventBody,
);
