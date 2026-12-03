//! Shared shapes of response-command arguments and output allow entries.

use std::net::IpAddr;
use std::num::NonZeroU16;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// An IPv4 or IPv6 address followed by its CIDR prefix length.
///
/// The prefix length is decimal without leading zeroes, except `0` itself.
/// Host bits may be set; the address is preserved without masking them.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr(String);

impl Cidr {
    /// Parses an address and a prefix length, or returns `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        let address: IpAddr = address.parse().ok()?;
        if prefix.is_empty()
            || !prefix.bytes().all(|b| b.is_ascii_digit())
            || (prefix.len() > 1 && prefix.starts_with('0'))
        {
            return None;
        }
        let prefix: u8 = prefix.parse().ok()?;
        (prefix <= if address.is_ipv4() { 32 } else { 128 }).then(|| Self(text.to_owned()))
    }

    /// Returns the CIDR text as received.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Cidr {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text).ok_or("expected an IPv4 or IPv6 CIDR")
    }
}
impl From<Cidr> for String {
    fn from(value: Cidr) -> Self {
        value.0
    }
}

/// A transport protocol in an isolation allow entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AllowProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}
impl Serialize for AllowProtocol {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}
impl<'de> Deserialize<'de> for AllowProtocol {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err(de::Error::custom("expected tcp or udp")),
        }
    }
}

/// An isolation allow entry, with a port only when a protocol is present.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawAllowEntry", into = "RawAllowEntry")]
pub struct AllowEntry {
    cidr: Cidr,
    protocol: Option<AllowProtocol>,
    port: Option<NonZeroU16>,
}
impl AllowEntry {
    /// Creates an allow entry.
    ///
    /// # Errors
    ///
    /// Returns an error if a port is given without a protocol.
    pub fn new(
        cidr: Cidr,
        protocol: Option<AllowProtocol>,
        port: Option<NonZeroU16>,
    ) -> Result<Self, &'static str> {
        if port.is_some() && protocol.is_none() {
            return Err("port requires protocol");
        }
        Ok(Self {
            cidr,
            protocol,
            port,
        })
    }
    /// Returns the CIDR.
    #[must_use]
    pub fn cidr(&self) -> &Cidr {
        &self.cidr
    }
    /// Returns the protocol.
    #[must_use]
    pub fn protocol(&self) -> Option<AllowProtocol> {
        self.protocol
    }
    /// Returns the port.
    #[must_use]
    pub fn port(&self) -> Option<NonZeroU16> {
        self.port
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct RawAllowEntry {
    cidr: Cidr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<AllowProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<NonZeroU16>,
}
impl TryFrom<RawAllowEntry> for AllowEntry {
    type Error = &'static str;
    fn try_from(raw: RawAllowEntry) -> Result<Self, Self::Error> {
        Self::new(raw.cidr, raw.protocol, raw.port)
    }
}
impl From<AllowEntry> for RawAllowEntry {
    fn from(value: AllowEntry) -> Self {
        Self {
            cidr: value.cidr,
            protocol: value.protocol,
            port: value.port,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Cidr;

    #[test]
    fn cidr_preserves_host_bits_and_accepts_prefix_boundaries() {
        for text in [
            "192.0.2.9/0",
            "192.0.2.9/24",
            "192.0.2.9/32",
            "2001:db8::9/0",
            "2001:db8::9/64",
            "2001:db8::9/128",
        ] {
            assert_eq!(Cidr::parse(text).unwrap().as_str(), text);
        }
    }

    #[test]
    fn cidr_rejects_leading_zeroes_in_prefix_lengths() {
        for text in [
            "192.0.2.0/00",
            "192.0.2.0/024",
            "192.0.2.0/00024",
            "2001:db8::/00",
            "2001:db8::/064",
            "2001:db8::/00064",
        ] {
            assert!(Cidr::parse(text).is_none(), "{text}");
        }
    }
}
