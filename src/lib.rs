//! Protocol, record formats and trust contracts shared by Clumit Endpoint,
//! REview and the event store.
//!
//! A consumer turns on the features for the parts it uses; none is on by
//! default, and any combination is supported:
//!
//! - `auth` turns on the `auth` module.
//! - `control` turns on the `control` module.
//! - `shell` enables hybrid shell handshakes and frame protection, plus
//!   `auth` and `control`.
//! - `telemetry` turns on the `telemetry` module, including Giganto field
//!   conversion and the external evaluator input trait in `telemetry::fields`.
//! - `rule-pack` enables validated deterministic CBOR packs, plus `auth` and
//!   `telemetry`, without either matching dependency.
//! - `rules` adds the byte-oriented endpoint engine, plus `rule-pack`,
//!   `regex` and `aho-corasick`.
//! - `test-util`, together with `auth`, turns on `auth::jws::test_util`:
//!   deterministic Ed25519 and ML-DSA-87 keys for tests that build signed
//!   documents. Selecting `test-util` alone still adds the `ml-dsa`
//!   dependency. The signer helpers require `auth`. Together with `shell`,
//!   it also exposes `shell::test_util` for fixed-key shell vectors.
//!
//! Outside that test signer, which needs both `auth` and `test-util`, the
//! crate signs two things under `auth` alone, both with the endpoint's own
//! identity key. One is the endpoint's certificate, which
//! `auth::tls::endpoint_certificate` self-signs with its Ed25519 key and
//! `auth::tls::endpoint_ml_dsa_87_certificate` with its ML-DSA-87 key. The
//! other is the set of endpoint key documents: `senta-evidence`,
//! `senta-shell-open` and `senta-shell-close`, signed by `auth::evidence`
//! with the same key. Every other signed document is made by whoever holds
//! its signing key, outside this crate.
//!
//! Whatever the features, the `connection` module is always public: the
//! framing, envelope, CBOR rules, version negotiation, liveness and clock
//! correction that control and telemetry connections share.
//!
//! The `results` module is public whatever the features: it holds the
//! result enums that the trust state machines produce and the control
//! channel carries.
//!
//! The `standing` module is public whatever the features too: why an
//! endpoint was suspended, which the control channel's suspension notice
//! carries and the active list records.
//!
//! The `host` module is public whatever the features too: the operating
//! system and collection mode an endpoint reports about its host, which
//! telemetry record headers and control messages both carry.
//!
//! The `telemetry_codes` module is public whatever the features as well:
//! the telemetry errors and the reasons for dropping records that
//! telemetry messages carry, and with which the active list refuses an
//! endpoint.

#[cfg(feature = "auth")]
pub mod auth;
pub mod connection;
#[cfg(feature = "control")]
pub mod control;
#[cfg(any(feature = "auth", feature = "control"))]
mod evidence;
pub mod host;
#[cfg(any(feature = "auth", feature = "control"))]
mod investigation;
#[cfg(any(feature = "auth", feature = "control"))]
mod response;
pub mod results;
#[cfg(feature = "rule-pack")]
pub mod rule_pack;
#[cfg(feature = "rules")]
pub mod rules;
#[cfg(any(feature = "auth", feature = "control"))]
mod script;
#[cfg(feature = "shell")]
pub mod shell;
pub mod standing;
#[cfg(feature = "telemetry")]
pub mod telemetry;
pub mod telemetry_codes;

/// Doctests asserting that each feature-gated module exists exactly when its
/// feature is on, and `connection` and `host` always. A module whose
/// feature is off must not resolve.
#[cfg(doctest)]
mod feature_gates {
    #[doc = "```"]
    #[doc = "use senta_protocol::connection;"]
    #[doc = "```"]
    struct Connection;

    #[doc = "```"]
    #[doc = "use senta_protocol::host;"]
    #[doc = "```"]
    struct Host;

    #[doc = "```"]
    #[doc = "use senta_protocol::standing;"]
    #[doc = "```"]
    struct Standing;

    #[cfg_attr(feature = "auth", doc = "```")]
    #[cfg_attr(not(feature = "auth"), doc = "```compile_fail,E0432")]
    #[doc = "use senta_protocol::auth;"]
    #[doc = "```"]
    struct Auth;

    #[cfg_attr(all(feature = "auth", feature = "test-util"), doc = "```")]
    #[cfg_attr(
        not(all(feature = "auth", feature = "test-util")),
        doc = "```compile_fail,E0432"
    )]
    #[doc = "use senta_protocol::auth::jws::test_util;"]
    #[doc = "```"]
    struct AuthTestUtil;

    #[cfg_attr(feature = "control", doc = "```")]
    #[cfg_attr(not(feature = "control"), doc = "```compile_fail,E0432")]
    #[doc = "use senta_protocol::control;"]
    #[doc = "```"]
    struct Control;

    #[cfg_attr(feature = "shell", doc = "```")]
    #[cfg_attr(not(feature = "shell"), doc = "```compile_fail,E0432")]
    #[doc = "use senta_protocol::shell;"]
    #[doc = "```"]
    struct Shell;

    #[cfg_attr(feature = "telemetry", doc = "```")]
    #[cfg_attr(not(feature = "telemetry"), doc = "```compile_fail,E0432")]
    #[doc = "use senta_protocol::telemetry;"]
    #[doc = "```"]
    struct Telemetry;

    #[doc = "```"]
    #[doc = "use senta_protocol::telemetry_codes;"]
    #[doc = "```"]
    struct TelemetryCodes;
}
