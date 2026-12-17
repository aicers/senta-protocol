//! Blob sender boundaries and standing admission as language-neutral inputs.

use senta_protocol::auth::active_list::{Admission, Standing, allowed};
use senta_protocol::connection::{ConnectionKind, Frame};
use senta_protocol::control::BlobChunk;
use senta_protocol::standing::SuspendReason;
use serde::{Deserialize, Serialize};

use crate::model::{Category, FORMAT_VERSION, VectorFile};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Case {
    pub name: String,
    pub input: Input,
    pub accepted: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Input {
    /// Bytes are `length` repetitions of the byte `0x07`, hash 32 zero bytes.
    Chunk {
        offset: u64,
        total: u64,
        length: usize,
    },
    Admission {
        standing: String,
        message: String,
    },
}

pub fn file() -> VectorFile<Case> {
    let mut cases = Vec::new();
    for (name, offset, total, length, accepted) in [
        ("empty", 0, 1, 0, false),
        ("one_byte", 0, 1, 1, true),
        ("one_mib", 0, 1_048_576, 1_048_576, true),
        ("over_one_mib", 0, 1_048_577, 1_048_577, false),
        ("end_equals_total", 5, 6, 1, true),
        ("end_beyond_total", 5, 5, 1, false),
        ("offset_overflow", u64::MAX, u64::MAX, 1, false),
    ] {
        cases.push(Case {
            name: format!("chunk:{name}"),
            input: Input::Chunk {
                offset,
                total,
                length,
            },
            accepted,
        });
    }
    for standing in ["active", "not_listed", "license_pending", "suspended"] {
        for message in ["blob_request", "blob_chunk", "blob_missing"] {
            cases.push(Case {
                name: format!("admission:{standing}:{message}"),
                input: Input::Admission {
                    standing: standing.into(),
                    message: message.into(),
                },
                accepted: standing == "active",
            });
        }
    }
    VectorFile {
        format_version: FORMAT_VERSION,
        category: Category::BlobTransport,
        keys: Vec::new(),
        cases,
    }
}

pub fn check(file: &VectorFile<Case>) -> Vec<String> {
    let mut errors = Vec::new();
    for case in &file.cases {
        let accepted = match &case.input {
            Input::Chunk {
                offset,
                total,
                length,
            } => {
                // Avoid allocating unreasonable data when reproducing edited inputs.
                if *length > 1_048_577 {
                    errors.push(format!(
                        "{}: length exceeds vector fixture bound",
                        case.name
                    ));
                    continue;
                }
                match BlobChunk::new([0; 32], *offset, *total, vec![7; *length]) {
                    Ok(chunk) => {
                        if Frame::from_message(&chunk).unwrap().payload().len() >= 4 * 1024 * 1024 {
                            errors
                                .push(format!("{}: chunk frame exceeds receive limit", case.name));
                        }
                        true
                    }
                    Err(_) => false,
                }
            }
            Input::Admission { standing, message } => {
                let standing = match standing.as_str() {
                    "active" => Standing::Active,
                    "not_listed" => Standing::NotListed,
                    "license_pending" => Standing::LicensePending,
                    "suspended" => Standing::Suspended {
                        reason: SuspendReason::Operator,
                    },
                    _ => {
                        errors.push(format!("{}: unknown standing", case.name));
                        continue;
                    }
                };
                match allowed(&standing, ConnectionKind::Control, message) {
                    Admission::Accept => true,
                    Admission::Unsupported => false,
                    other => {
                        errors.push(format!("{}: unexpected admission {other:?}", case.name));
                        continue;
                    }
                }
            }
        };
        if accepted != case.accepted {
            errors.push(format!(
                "{}: expected accepted={}, got {accepted}",
                case.name, case.accepted
            ));
        }
    }
    errors
}
