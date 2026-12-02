//! The public field catalog for schema version one.

use crate::telemetry::kind;

/// A field's semantic value type.
///
/// Future schemas may add semantic types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldType {
    /// Text.
    Text,
    /// A signed 64-bit integer.
    Integer,
    /// A boolean.
    Bool,
    /// UTC RFC 3339 text at whole-second precision ending in `Z`,
    /// or `YYYY-MM-DD` for date-only sources.
    Time,
    /// A list of text values.
    TextList,
    /// A text-keyed map of scalars.
    Map,
}

/// The operating systems that populate a field.
///
/// Future schemas may add operating-system combinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FillingOs {
    /// Windows and Linux.
    Both,
    /// Windows only.
    Windows,
    /// Linux only.
    Linux,
}

/// A field's name, semantic type and populating operating systems.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldDefinition {
    /// The snake_case row key.
    pub name: &'static str,
    /// The semantic value type.
    pub value_type: FieldType,
    /// The operating systems that supply the field.
    pub os: FillingOs,
}

const OS: &[FieldDefinition] = &[
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "version",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "build",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "edition",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "install_time",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "last_boot",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "timezone",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "domain",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "domain_role",
        value_type: FieldType::Text,
        os: FillingOs::Windows,
    },
    FieldDefinition {
        name: "kernel_release",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
];

const HARDWARE: &[FieldDefinition] = &[
    FieldDefinition {
        name: "vendor",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "model",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "bios_vendor",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "bios_version",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "bios_date",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "cpu_model",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "cpu_cores",
        value_type: FieldType::Integer,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "memory_bytes",
        value_type: FieldType::Integer,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "virtual",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "hypervisor",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
];

const INTERFACE: &[FieldDefinition] = &[
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "alias",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "index",
        value_type: FieldType::Integer,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "type",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "mac",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "up",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "address",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "prefix_len",
        value_type: FieldType::Integer,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "dhcp",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "gateway",
        value_type: FieldType::TextList,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "dns_servers",
        value_type: FieldType::TextList,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "default_route",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
];

const LISTENING_PORT: &[FieldDefinition] = &[
    FieldDefinition {
        name: "protocol",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "address",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "port",
        value_type: FieldType::Integer,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "pid",
        value_type: FieldType::Integer,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "process_image",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "service",
        value_type: FieldType::Text,
        os: FillingOs::Windows,
    },
];

const SERVICE: &[FieldDefinition] = &[
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "display_name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "type",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "state",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "start_type",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "image_path",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "account",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "pid",
        value_type: FieldType::Integer,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "description",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
];

const SOFTWARE: &[FieldDefinition] = &[
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "version",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "publisher",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "install_time",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "source",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "arch",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "scope",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "user_sid",
        value_type: FieldType::Text,
        os: FillingOs::Windows,
    },
];

const USER: &[FieldDefinition] = &[
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "sid",
        value_type: FieldType::Text,
        os: FillingOs::Windows,
    },
    FieldDefinition {
        name: "uid",
        value_type: FieldType::Integer,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "gid",
        value_type: FieldType::Integer,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "full_name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "enabled",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "locked",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "password_last_set",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "last_logon",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "home",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "shell",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "privileged",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
];

const GROUP: &[FieldDefinition] = &[
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "sid",
        value_type: FieldType::Text,
        os: FillingOs::Windows,
    },
    FieldDefinition {
        name: "gid",
        value_type: FieldType::Integer,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "members",
        value_type: FieldType::TextList,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "member_names",
        value_type: FieldType::Map,
        os: FillingOs::Windows,
    },
    FieldDefinition {
        name: "privileged",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
];

const STARTUP_ITEM: &[FieldDefinition] = &[
    FieldDefinition {
        name: "location",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "command",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "image_path",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "user",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "enabled",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "trigger",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
];

const KERNEL_MODULE: &[FieldDefinition] = &[
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "path",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "sha256",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "signer",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "signed",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "loaded",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "size",
        value_type: FieldType::Integer,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "taint",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
];

const ROOT_CERTIFICATE: &[FieldDefinition] = &[
    FieldDefinition {
        name: "store",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "subject",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "issuer",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "sha256",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "not_before",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "not_after",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "source",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "user_sid",
        value_type: FieldType::Text,
        os: FillingOs::Windows,
    },
];

const SECURITY_FEATURE: &[FieldDefinition] = &[
    FieldDefinition {
        name: "feature",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "scope",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "state",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "detail",
        value_type: FieldType::Map,
        os: FillingOs::Both,
    },
];

const FIREWALL: &[FieldDefinition] = &[
    FieldDefinition {
        name: "row_type",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "name",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "enabled",
        value_type: FieldType::Bool,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "default_inbound",
        value_type: FieldType::Text,
        os: FillingOs::Windows,
    },
    FieldDefinition {
        name: "default_outbound",
        value_type: FieldType::Text,
        os: FillingOs::Windows,
    },
    FieldDefinition {
        name: "backend",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "hook",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "priority",
        value_type: FieldType::Integer,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "policy",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "devices",
        value_type: FieldType::TextList,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "direction",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "action",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "protocol",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "local_ports",
        value_type: FieldType::TextList,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "remote_ports",
        value_type: FieldType::TextList,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "local_addresses",
        value_type: FieldType::TextList,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "remote_addresses",
        value_type: FieldType::TextList,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "program",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "service",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "profiles",
        value_type: FieldType::TextList,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "group",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "family",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "table",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "chain",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "position",
        value_type: FieldType::Integer,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "handle",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "expr",
        value_type: FieldType::Text,
        os: FillingOs::Linux,
    },
    FieldDefinition {
        name: "rule_hash",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
];

const PATCH: &[FieldDefinition] = &[
    FieldDefinition {
        name: "id",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "title",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "installed_at",
        value_type: FieldType::Time,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "result",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
    FieldDefinition {
        name: "source",
        value_type: FieldType::Text,
        os: FillingOs::Both,
    },
];

/// Returns the schema-one fields of a registered host-state kind.
///
/// The common optional `truncated` boolean is excluded. Unknown kinds return
/// `None`; the catalog does not constrain decoding of open row maps.
#[must_use]
pub fn fields(kind: u16) -> Option<&'static [FieldDefinition]> {
    match kind {
        kind::HOST_OS => Some(OS),
        kind::HOST_HARDWARE => Some(HARDWARE),
        kind::HOST_INTERFACE => Some(INTERFACE),
        kind::HOST_LISTENING_PORT => Some(LISTENING_PORT),
        kind::HOST_SERVICE => Some(SERVICE),
        kind::HOST_SOFTWARE => Some(SOFTWARE),
        kind::HOST_USER => Some(USER),
        kind::HOST_GROUP => Some(GROUP),
        kind::HOST_STARTUP_ITEM => Some(STARTUP_ITEM),
        kind::HOST_KERNEL_MODULE => Some(KERNEL_MODULE),
        kind::HOST_ROOT_CERTIFICATE => Some(ROOT_CERTIFICATE),
        kind::HOST_SECURITY_FEATURE => Some(SECURITY_FEATURE),
        kind::HOST_FIREWALL => Some(FIREWALL),
        kind::HOST_PATCH => Some(PATCH),
        _ => None,
    }
}
