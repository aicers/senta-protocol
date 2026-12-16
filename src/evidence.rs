//! Shared shapes of evidence collection and upload: the part size rule, the
//! size bounds of the collection and upload commands, and the evidence file
//! formats.
//!
//! The signed `senta-command` arguments and `senta-evidence` statement of
//! `auth` and the command result outputs of `control` both use them, so
//! this module is re-exported from `auth::documents` and from `control`.

use std::num::NonZeroU64;

/// One mebibyte, 2^20 bytes.
const MIB: u64 = 1 << 20;
/// One gibibyte, 2^30 bytes.
const GIB: u64 = 1 << 30;

/// The largest `max_bytes` a `collect_file` command may give: 4 GiB.
pub const MAX_COLLECT_FILE_BYTES: u64 = 4 * GIB;

/// The largest `max_bytes` a `collect_triage` command may give: 8 GiB.
pub const MAX_COLLECT_TRIAGE_BYTES: u64 = 8 * GIB;

/// The largest `max_bytes` a `collect_memory` command may give: 64 GiB.
pub const MAX_COLLECT_MEMORY_BYTES: u64 = 64 * GIB;

/// The most parts an evidence file is uploaded in, and the largest part
/// number: 200.
pub const MAX_UPLOAD_PARTS: u16 = 200;

/// The smallest part size [`part_size`] gives: 64 MiB.
pub const MIN_PART_SIZE: u64 = 64 * MIB;

/// The largest part size an `upload_evidence` command may give: 328 MiB, the
/// part size of a 64 GiB file and of a [`MAX_EVIDENCE_SIZE`] file.
pub const MAX_PART_SIZE: u64 = 328 * MIB;

/// The largest evidence file a `senta-evidence` statement may describe:
/// 200 × 328 MiB (68,786,585,600 bytes), the most that 200 parts of
/// [`MAX_PART_SIZE`] hold.
///
/// One byte more and [`part_size`] gives 329 MiB, which no
/// `upload_evidence` command may carry. It is a little above 64 GiB so that
/// a LiME file of a host whose memory is just under 64 GiB, which its range
/// headers make slightly larger than the memory, can still be uploaded.
pub const MAX_EVIDENCE_SIZE: u64 = 200 * MAX_PART_SIZE;

/// Returns the part size an evidence file of `size` bytes is uploaded in.
///
/// It is `max(64 MiB, ⌈size / 200⌉ rounded up to a whole MiB)`, so a file is
/// never more than [`MAX_UPLOAD_PARTS`] parts. Only for a `size` of at most
/// [`MAX_EVIDENCE_SIZE`] is it at most [`MAX_PART_SIZE`].
#[must_use]
pub fn part_size(size: NonZeroU64) -> u64 {
    let per_part = size.get().div_ceil(u64::from(MAX_UPLOAD_PARTS));
    // `per_part` is at most ⌈u64::MAX / 200⌉, far from overflowing when
    // rounded up to a whole MiB.
    (per_part.div_ceil(MIB) * MIB).max(MIN_PART_SIZE)
}

/// Returns the number of parts an evidence file of `size` bytes is uploaded
/// in, `⌈size / part_size(size)⌉`, never more than [`MAX_UPLOAD_PARTS`].
///
/// Every part is [`part_size`] bytes but the last, which may be smaller.
#[must_use]
pub fn part_count(size: NonZeroU64) -> u64 {
    size.get().div_ceil(part_size(size))
}

/// Returns whether `part_size` is one [`part_size`] can give for a file of
/// at most [`MAX_EVIDENCE_SIZE`]: a whole number of MiB from
/// [`MIN_PART_SIZE`] to [`MAX_PART_SIZE`].
#[cfg(any(feature = "auth", test))]
pub(crate) fn is_upload_part_size(part_size: u64) -> bool {
    part_size.is_multiple_of(MIB) && (MIN_PART_SIZE..=MAX_PART_SIZE).contains(&part_size)
}

/// Implements `as_str`, `Display`, `Serialize` and `Deserialize` for a
/// closed enum written as one of a fixed set of strings, in JSON and in
/// CBOR alike.
///
/// `Deserialize` reads through `deserialize_str`, so only a string of the
/// set is accepted, and any other value is an error.
macro_rules! closed_string_enum {
    ($ty:ident, $expecting:literal, { $($variant:ident => $text:literal),+ $(,)? }) => {
        impl $ty {
            /// Returns the string the value is written as.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl ::std::fmt::Display for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::serde::Serialize for $ty {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $ty {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Self, D::Error> {
                const VARIANTS: &[&str] = &[$($text),+];

                struct StrVisitor;

                impl ::serde::de::Visitor<'_> for StrVisitor {
                    type Value = $ty;

                    fn expecting(
                        &self,
                        f: &mut ::std::fmt::Formatter<'_>,
                    ) -> ::std::fmt::Result {
                        f.write_str($expecting)
                    }

                    fn visit_str<E: ::serde::de::Error>(self, text: &str) -> Result<$ty, E> {
                        match text {
                            $($text => Ok($ty::$variant),)+
                            _ => Err(E::unknown_variant(text, VARIANTS)),
                        }
                    }
                }

                deserializer.deserialize_str(StrVisitor)
            }
        }
    };
}

#[cfg(feature = "control")]
pub(crate) use closed_string_enum;

/// The format of an evidence file.
///
/// Closed: a value other than these is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceFormat {
    /// `zip_aes`: an AES-encrypted ZIP archive, what `collect_file` makes.
    ZipAes,
    /// `zip`: a ZIP archive, what `collect_triage` makes.
    Zip,
    /// `lime_avml`: a LiME memory image made by AVML, what `collect_memory`
    /// makes.
    LimeAvml,
}

closed_string_enum!(EvidenceFormat, "`zip_aes`, `zip` or `lime_avml`", {
    ZipAes => "zip_aes",
    Zip => "zip",
    LimeAvml => "lime_avml",
});

#[cfg(test)]
mod tests {
    use super::*;

    fn size(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    #[test]
    fn part_size_rule() {
        let table = [
            (1, 64 * MIB, 1),
            (64 * MIB, 64 * MIB, 1),
            (64 * MIB + 1, 64 * MIB, 2),
            (200 * 64 * MIB, 64 * MIB, 200),
            (200 * 64 * MIB + 1, 65 * MIB, 197),
            (4 * GIB, 64 * MIB, 64),
            (8 * GIB, 64 * MIB, 128),
            (64 * GIB, 328 * MIB, 200),
            (MAX_EVIDENCE_SIZE, 328 * MIB, 200),
            (MAX_EVIDENCE_SIZE + 1, 329 * MIB, 200),
        ];
        for (file_size, expected_part_size, expected_count) in table {
            assert_eq!(
                part_size(size(file_size)),
                expected_part_size,
                "{file_size}"
            );
            assert_eq!(part_count(size(file_size)), expected_count, "{file_size}");
        }
        assert_eq!(MAX_EVIDENCE_SIZE, 68_786_585_600);
        assert_eq!(MAX_PART_SIZE, part_size(size(MAX_COLLECT_MEMORY_BYTES)));
        assert_eq!(
            MAX_EVIDENCE_SIZE,
            u64::from(MAX_UPLOAD_PARTS) * MAX_PART_SIZE
        );
        // The rule never gives more than 200 parts, whatever the size.
        assert_eq!(part_count(size(u64::MAX)), u64::from(MAX_UPLOAD_PARTS));
    }

    #[test]
    fn upload_part_sizes_are_those_the_rule_gives() {
        for (value, valid) in [
            (MIN_PART_SIZE - MIB, false),
            (MIN_PART_SIZE, true),
            (MIN_PART_SIZE + 1, false),
            (100 * MIB, true),
            (MAX_PART_SIZE, true),
            (MAX_PART_SIZE + MIB, false),
            (0, false),
        ] {
            assert_eq!(is_upload_part_size(value), valid, "{value}");
        }
    }
}
