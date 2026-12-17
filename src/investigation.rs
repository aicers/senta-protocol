//! Shared investigation bounds and the single hybrid algorithm selection.

use crate::evidence::closed_string_enum;

/// The shell idle timeout, in seconds.
pub const SHELL_IDLE_SECS: u32 = 600;
/// The maximum shell duration, in seconds.
pub const SHELL_MAX_DURATION_SECS: u32 = 3_600;
/// The largest encoded shell plaintext, in bytes.
pub const MAX_SHELL_PLAINTEXT_BYTES: usize = 16_384;
/// The unacknowledged server plaintext window, in bytes.
pub const SHELL_FLOW_WINDOW_BYTES: usize = 262_144;
/// The hybrid client share length, in bytes.
pub const CLIENT_SHARE_BYTES: usize = 1_216;
/// The hybrid server share length, in bytes.
pub const SERVER_SHARE_BYTES: usize = 1_120;
/// The largest terminal dimension.
pub const MAX_SHELL_TERMINAL_SIZE: u16 = 1_000;
/// The largest requester name, in Unicode scalar values.
pub const MAX_SHELL_REQUESTER_CHARS: usize = 64;
/// The largest SQL statement, in UTF-8 bytes.
pub const MAX_QUERY_SQL_BYTES: usize = 16_384;
/// The largest query row limit.
pub const MAX_QUERY_ROWS: u32 = 10_000;
/// The largest query timeout, in seconds.
pub const MAX_QUERY_TIMEOUT_SECS: u32 = 120;
/// The query row limit suggested to user interfaces.
pub const DEFAULT_QUERY_MAX_ROWS: u32 = 1_000;
/// The query timeout suggested to user interfaces, in seconds.
pub const DEFAULT_QUERY_TIMEOUT_SECS: u32 = 30;

/// The hybrid group used by every shell handshake. Closed to unknown groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShellKem {
    /// ML-KEM-768 followed by X25519; neither component is optional.
    X25519MlKem768,
}
closed_string_enum!(ShellKem, "a shell hybrid group", { X25519MlKem768 => "x25519mlkem768" });

#[cfg(feature = "shell")]
impl ShellKem {
    pub(crate) fn kem(self) -> &'static aws_lc_rs::kem::Algorithm<aws_lc_rs::kem::AlgorithmId> {
        match self {
            Self::X25519MlKem768 => &aws_lc_rs::kem::ML_KEM_768,
        }
    }
    pub(crate) fn agreement(self) -> &'static aws_lc_rs::agreement::Algorithm {
        match self {
            Self::X25519MlKem768 => &aws_lc_rs::agreement::X25519,
        }
    }
}

/// Why a shell session ended. Unknown reasons are rejected when decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShellCloseReason {
    /// The client requested closure.
    ClientClosed,
    /// The shell process exited.
    Exited,
    /// No shell activity for 600 seconds.
    Idle,
    /// The session reached 3,600 seconds.
    MaxDuration,
    /// No first client frame arrived within 60 seconds.
    NoClient,
    /// No c2s frame for 60 seconds while control remained connected.
    ClientLost,
    /// The control connection was lost.
    ConnectionLost,
    /// Service shutdown, update or policy required closure.
    Policy,
    /// A frame or another session operation failed.
    Error,
}
closed_string_enum!(ShellCloseReason, "a shell close reason", {
    ClientClosed => "client_closed", Exited => "exited", Idle => "idle",
    MaxDuration => "max_duration", NoClient => "no_client", ClientLost => "client_lost",
    ConnectionLost => "connection_lost", Policy => "policy", Error => "error",
});
