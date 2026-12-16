//! Shared bounds of script commands and their output streams.

/// The largest script body, in UTF-8 bytes: 64 KiB.
pub const MAX_SCRIPT_BODY_BYTES: usize = 65_536;
/// The largest number of script parameters.
pub const MAX_SCRIPT_PARAMS: usize = 16;
/// The largest parameter name, in ASCII bytes.
pub const MAX_SCRIPT_PARAM_NAME_LEN: usize = 32;
/// The largest parameter value, in UTF-8 bytes.
pub const MAX_SCRIPT_PARAM_VALUE_BYTES: usize = 1_024;
/// The shortest script timeout, in seconds.
pub const MIN_SCRIPT_TIMEOUT_SECS: u32 = 60;
/// The longest script timeout, in seconds.
pub const MAX_SCRIPT_TIMEOUT_SECS: u32 = 3_600;
/// The largest stdout or stderr stream, in UTF-8 bytes: 448 KiB.
pub const MAX_SCRIPT_STREAM_BYTES: usize = 458_752;
