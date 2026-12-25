# senta-protocol

senta-protocol holds the protocol, record formats and trust contracts
shared by Clumit Endpoint (senta, a private repository), REview and the
event store. It is one Rust crate whose features select the
part a consumer needs: `auth`, `control`, `shell`, `telemetry`, `rule-pack`,
`rules` and `test-util`.

## Status

Early concept. The `auth`, `control` and `telemetry` features each turn
on a module of their own. `auth` holds the JWS verifier for signed
documents, with the kid grammar, the `typ` values and the key kinds
allowed to sign each, and the strict JSON parsing their contents go
through. It also holds the endpoint's document version state machine:
which version of each policy, group assignment, address document and
update it has verified and applied, how a recovery epoch starts them
over, and how the documents of one `Documents` message are taken in
order; and the trust chain of an install configuration, from the vendor
keys the caller passes in through the deployment certificate and the
install signing key to the key set, the address document and the
enrollment token, which gives the endpoint its first trust state and
its first document version state. `test-util` adds, with `auth`,
deterministic test keys and a signer for building signed documents in
tests. The `connection` module,
public whatever the features, holds what control and telemetry
connections share: framing, the envelope, the CBOR rules, version
negotiation, liveness, reconnection backoff and clock correction. The
`host` module, also public whatever the features, holds the operating
system and collection mode an endpoint reports about its host.
`telemetry` holds the record format: the host header, the open body,
the fixed record bytes and their hash, the network state source rule,
the record kind registry, and the bodies of the Windows event log,
journald and auditd kinds, Sysmon events, AMSI scans, Windows ETW events
and the macOS kinds, the macOS process key, and host-state snapshot
envelopes, field definitions and deterministic content hashes.

`auth` also defines the `open_shell` and `run_query` commands and signs
and verifies endpoint evidence, shell-open and shell-close statements.
`control` exposes their typed outputs, shell relay messages and directional
CBOR plaintexts. `shell` implies `auth` and `control` and adds the hybrid
handshake, transcript binding and ordered AES-256-GCM frames. Relays can
use `control` without pulling in the shell key exchange and frame API.
The language-neutral vectors in `tests/vectors` include fixed shell keys,
shares, derived keys, frames and rejection cases for other implementations.

Isolation allow entries in signed command arguments and CBOR outputs use
IPv4 or IPv6 CIDR text. Prefix lengths are decimal without leading zeroes
(except `0` itself); host bits may be set and are preserved without masking.

## Endpoint rules

`rule-pack` enables the deterministic CBOR `EndpointRulePack` schema and
validation, reusing `auth` source provenance and `telemetry` rule headers.
`rules` adds the compiled evaluator with shared literal automatons and
byte-mode regex sets. The engine accepts the public
`telemetry::fields::Event` trait, reports confirmed matches and evidence
fields, and supports per-record deadlines. Truncated values use
three-valued logic; unknown results never produce a match.

`telemetry::fields::FieldView` supplies Giganto field names and conversion
without matching dependencies. Callers choose the per-value prefix limit
(at least 4,096 bytes). The conversion helpers are also public for storage
consumers. Evaluation fixtures, hand-written ones and ones made with rulec
and the server-side Hog matcher, and their format live in
[tests/vectors](tests/vectors/README.md#endpoint-evaluation). The generator
of the latter is [tools/rulec-vectors](tools/rulec-vectors/README.md), a
package of its own that this crate does not depend on.

## License

Copyright 2026 ClumL Inc.

Licensed under [Apache License, Version 2.0][apache-license] (the "License");
you may not use this crate except in compliance with the License.

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See [LICENSE](LICENSE) for
the specific language governing permissions and limitations under the License.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the [Apache-2.0
license][apache-license], shall be licensed as above, without any additional
terms or conditions.

[apache-license]: http://www.apache.org/licenses/LICENSE-2.0
