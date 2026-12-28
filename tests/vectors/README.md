# Test vectors

The files here are language-neutral test vectors for the trust contracts
of this crate: JWS verification, the install configuration trust chain,
the key set, document version and command state machines, enrollment
results and the hardware identifier hash; and for the CBOR encoding of
control messages, the active list's updates, host-state snapshots
endpoint collection-depth bodies, macOS records and endpoint verdicts.
A signer, a verifier, an encoder or a decoder written in another language
reads them to check that it follows the same rules as the crate: it builds the
same
bytes from the same inputs, and reaches the same result for each case.

Everything a reader needs is in the JSON files and this README; nothing
requires reading Rust.

## Versions

- The vectors are pinned per crate release. A user takes the
  `tests/vectors/` directory of the tag of the crate version it targets.
  Tags are made by release-plz and have no `v` prefix: `X.Y.Z`.
- The bytes of a released version's vector files never change within
  that version. A change to the vectors goes into the next version.
- The first version that pins the vectors is the crate's first
  release. The vectors on `main` before the first release, and between
  releases, are not pinned: they may change at any commit.
- Neither the vector files nor this README name a crate version, so that
  the version bump of a release does not make the committed files differ
  from the generator's output.
- Every file carries `format_version`, an integer, now `1`. It is raised
  when the format changes: the meaning of a field, or the structure of a
  file. Adding cases, or changing values within the same format, leaves
  it as it is.

## Files

Each file holds one category, named by the file name without `.json`:

| File | Category |
| --- | --- |
| `jws.json` | JWS verification of the fifteen `typ`s |
| `trust_chain.json` | install configuration trust chain |
| `keyset.json` | key set rotation, recovery and catch-up |
| `leak.json` | a leaked customer key, before and after recovery |
| `document_versions.json` | document version state machine |
| `enroll_result.json` | enrollment result checks |
| `commands.json` | command targets, scripts, lifetimes and retention |
| `hardware_hash.json` | hardware identifier hash |
| `control_cbor.json` | CBOR control bodies and shell relay messages |
| `active_list.json` | CBOR of the active list's updates |
| `host_state.json` | host-state snapshot bodies and content hashes |
| `endpoint_depth.json` | Sysmon, AMSI and ETW collection-depth bodies |
| `macos.json` | macOS records of kinds 1200–1211 and process keys |
| `verdict.json` | verdicts, summaries and sender boundaries |
| `blob_transport.json` | blob sender bounds and standing admission |
| `shell.json` | hybrid handshake, directional keys and protected shell frames |

There are no subdirectories, and no file here other than the JSON
vector files and this README.

## Regenerating

The files are the output of a generator, in
`tests/test_vectors/` of this repository. To write them again:

```sh
cargo test --no-default-features \
  --features auth,control,shell,telemetry,test-util \
  --test test_vectors -- --ignored regenerate_vectors
```

The tests of the same target fail when a committed JSON vector file
differs in any byte from the generator's output, when the generator
produces a file that is not committed, and when a JSON vector file is
committed that the generator does not produce. This README is not
compared. They also run every case through the crate and compare its
results with the expected ones, and fail when a case name repeats within
a file.

The generator writes each file as JSON indented by two spaces, with the
members of each object in a fixed order, ending in one newline. Nothing
in the output is random: signing keys come from fixed seeds, shell KEM
inputs are fixed constants, and every UUID and time is fixed, so generating
again gives the same bytes. Some cases of `rule_evaluation.json` come from
a second generator, whose committed output this one reads; see Cases made
with rulec.

## Notation

- Field names are snake_case.
- Bytes are unpadded base64url (RFC 4648 section 5, no `=`), except in
  `control_cbor.json`, `active_list.json`, `host_state.json` and
  `endpoint_depth.json`, `macos.json` and `verdict.json`, which write
  bytes in standard base64 (see their section).
- Times are RFC 3339 UTC strings, such as `2026-01-02T00:00:00Z`.
- UUIDs are lowercase hyphenated strings.
- Versions, sequence numbers (`seq`) and recovery epochs are JSON
  integers.
- A field marked optional below is left out when it has no value; it is
  never written as `null` unless this README says that `null` means
  something.

## The top level of a file

Every file except `shell.json` is one JSON object with these members, in
this order:

- `format_version`: the format version, an integer (see Versions).
- `category`: the file's category, as in the table above.
- `keys`: the keys the file's documents use; an empty list in
  `hardware_hash.json`, `control_cbor.json`, `active_list.json` and
  `host_state.json`, `endpoint_depth.json` and `macos.json`, which use
  none.
- `cases`: the cases. Each has a `name`, unique within the file, and a
  `description` for people to read.

`shell.json` instead writes `format_version`, `category`, `inputs`,
`handshake` and `cases`, in that order. Its case fields and shared inputs
are described under Shell handshake and frames.

### Keys

Each entry of `keys` has:

- `kid`: the key's kid, as JWS headers carry it.
- `kind`: the kind of key: `vendor`, `install_signing`, `customer`,
  `recovery` or `agent`. `vendor-other-1` is listed as a `vendor` key: it
  is meant as one, though its kid follows neither vendor prefix. An
  `agent` key is an endpoint's own identity key, `agent-<endpoint id>:1`,
  which signs its evidence, shell handshake and shell closure documents.
- `seed` is the 32-byte key-generation seed for the algorithm in `jwk`.
- `jwk` is the public key in one of these forms, shown in serialization
  order below.

```json
{"kty":"OKP","crv":"Ed25519","x":"<32-byte compressed Ed25519 point>"}
{"kty":"AKP","alg":"ML-DSA-87","pub":"<2592-byte raw ML-DSA-87 key>"}
```

Both forms contain exactly the members shown. Parsers accept any member
order and reject extra or duplicate members. Key bytes and seeds use
canonical unpadded base64url.

**The seeds are for tests only and are not secret.** No key here signs
anything outside these vectors.

## Results

Three result enums of the crate are written in the shape their CBOR
form has:

- `DocumentResult`, what receiving a signed document comes to;
- `CommandResultKind`, what a command comes to;
- `InstallConfigFailure`, why an install configuration failed.

A variant without content is its tag as a string: `"bad_signature"`. A
variant with content is an object of exactly one member, the tag mapped
to the content: `{"keyset_gap": {"have_epoch": 1, "have_version": 3}}`,
or `{"rejected": "wrong_target"}` for a `CommandResultKind` holding a
`DocumentResult`.

The other results are written as below. None of their outer tags is a
tag of the three enums, nor of one another. The `<why>` of a failed
enrollment is read only inside `enroll_failed`: its `rejected` there
holds a `DocumentResult` and is not a `CommandResultKind`.

- A JWS that verified:
  `{"verified": {"payload_sha256": <bytes>}}`.
- An install configuration whose trust chain verified, with the trust
  state it gives:
  `{"installed": {"recovery_epoch": …, "keyset_version": …,
  "recovery_key_version": …}}`.
- An install configuration whose trust chain failed:
  `{"install_failed": {"failure": <InstallConfigFailure>, "step": <n>,
  "document": <typ>}}`. `document` is the `typ` of the document the
  failure is about. `step` is the step that failed:
  1. reading the install configuration before its signature is verified;
  2. the deployment certificate against the vendor keys;
  3. the install configuration against the deployment certificate's
     install signing key, and its `install_id`;
  4. the key set against its own `current_kid`, and its customer ids;
  5. the address document and the enrollment token against the key set.
- An enrollment that succeeded: `{"enrolled": <endpoint_id>}`.
- An enrollment that failed: `{"enroll_failed": <why>}`, where `<why>`
  is `"spki_mismatch"`, `"attempt_id_mismatch"`, `"token_id_mismatch"`
  or `"recovery_epoch_mismatch"` for the comparison with the attempt
  that failed; `{"rejected": <DocumentResult>}` when the enrollment
  result did not verify; or `{"chain": {"index": <n>, "result":
  <DocumentResult>}}` when the chain stopped at its document `n`.
- A command accepted to run: `"execute"`.
- A step that has no result of its own and completed: `"ok"`.
- A document of a list that was not processed, because a key document
  before it stopped the chain: `"not_processed"`.

## `jws.json`

Each case verifies one JWS as a document of one `typ`.

- `signed_by` (optional): the kid whose key signed the JWS. It is
  present exactly when the signature is that key's genuine signature of
  the signing input `<header segment>.<payload segment>`; in the
  `json_serialization` cases the segments are the `protected` and
  `payload` members, and the signature is the `signature` member.
- `input.jws`: the text handed to the verifier, as it is. It is a
  compact JWS, except in the `json_serialization` cases, where it is the
  flattened JWS JSON serialization of a valid document.
- `input.header_json`, `input.payload_json` (optional): the header and
  the payload, base64url-decoded, as JSON strings, present when the
  bytes are UTF-8. They are for reading only. They are not rewritten as
  nested JSON, so a repeated key or a number such as 2^53 stays as it
  was signed.
- `input.expected_typ`: the `typ` the document is verified as.
- `input.expected_spki_sha256` (endpoint key documents only): the SHA-256 of
  the endpoint's SubjectPublicKeyInfo DER the statement is verified
  against, as unpadded base64url. It is present exactly in the
  `senta-evidence`, `senta-shell-open` and `senta-shell-close` cases, whose
  `trusted_keys` and `revoked_kids` are
  empty: a statement is never verified with a key source. See
  [`senta-evidence`](#senta-evidence).
- `input.trusted_keys`: the keys the verifier's key source holds, each a
  `kid` of the key list and the `kind` it is registered as. The key
  source finds a key only under exactly its kid. When a trusted entry
  has a `key_kid`, use the public key from that key list entry and
  register it under the entry's `kid`. This models a kid registered
  with the wrong algorithm.
- `input.revoked_kids`: kids the key source reports as revoked. Any kid
  in neither list is unknown.
- `expected`: `{"verified": …}`, or the `DocumentResult` of the failure.
  A `senta-evidence`, `senta-shell-open` or `senta-shell-close` case may
  also expect `"endpoint_id_mismatch"` or `"spki_mismatch"`.

The `payload_sha256` of a valid case is the SHA-256 of the payload
segment base64url-decoded: the exact bytes signed, never the JSON of
`payload_json` serialized again.

### Signing

To reproduce a JWS with `signed_by`, take `header_json` and `payload_json`
as UTF-8 bytes, encode them with canonical unpadded base64url, and join
them with `.`. Sign that ASCII string with the key derived from
`signed_by`'s seed and JWK algorithm. Append `.` and the canonical
unpadded base64url signature. For rejection cases, the protected header
can claim a different algorithm from the one used to sign.

- Ed25519 uses RFC 8032 key derivation and signing and produces a
  64-byte signature. The JWS algorithm is `EdDSA`.
- ML-DSA-87 uses FIPS 204 key generation from the 32-byte seed.
  The vectors use pure ML-DSA signing with the empty context and the
  deterministic variant (32 zero bytes for `rnd`). The signature is
  4627 bytes and the JWS algorithm is `ML-DSA-87`.

Ordinary protected headers contain exactly the string members `alg`,
`typ` and `kid`, in that order and with no whitespace. Verification
first requires a canonical base64url signature segment that decodes to
64 or 4627 bytes, then checks that the length matches the algorithm in
the header. A registered key with a different algorithm gives a
signature error. A `json_serialization` case uses the same three
base64url strings as the `protected`, `payload` and `signature` members
of one JSON object.

### Cases

Each of the fifteen `typ`s has these cases, named `<typ>:<case>`:

| Case | Expected |
| --- | --- |
| `valid` | `verified`, with the payload hash |
| `alg_not_eddsa`: `alg` is `ES256` | `schema_error` |
| `typ_mismatch`: header `typ` of another `typ` | `schema_error` |
| `crit_header`: header has `crit` | `schema_error` |
| `unknown_header_member`: `extra` | `schema_error` |
| `unknown_content_field` | `schema_error` |
| `missing_content_field` | `schema_error` |
| `duplicate_content_key` | `schema_error` |
| `integer_2_pow_53` | `schema_error` |
| `signature_bit_flipped` | `bad_signature` |
| `json_serialization` | `schema_error` |
| `wrong_key_class` | `wrong_key_class` |

`signature_bit_flipped` flips the lowest bit of the first signature
byte of the `valid` case. `wrong_key_class` is signed by a key of a
kind the `typ` does not allow; for endpoint key documents, a customer key.
`typ_mismatch` gives the header the `typ` after the case's own in this
order, the first again after the last: `senta-deployment-cert`,
`senta-install-config`, `senta-keyset`, `senta-recovery-key`,
`senta-enroll`, `senta-enroll-result`, `senta-policy`, `senta-assign`,
`senta-addresses`, `senta-update`, `senta-command`, `senta-evidence`,
`senta-shell-open`, `senta-shell-close`.

`integer_2_pow_53` sets an integer field to 2^53, one above the largest
integer a content accepts. The field is `recovery_key_version` for
`senta-install-config` and `senta-recovery-key`, `keyset_version` for
`senta-keyset`, `recovery_epoch` for `senta-enroll-result`, `version`
for `senta-policy`, `senta-assign`, `senta-addresses` and
`senta-update`, `seq` for `senta-command`, and `size` for
`senta-evidence`, and `input_bytes` for `senta-shell-close`.
`senta-deployment-cert`, `senta-enroll` and `senta-shell-open` have no such
case: their contents have no integer
field, and a number added to them would be an unknown field instead.

The ML-DSA-87 cases accept an assignment and a keyset containing both
key algorithms. They also reject `ML-DSA-44`, a 64-byte signature under
an `ML-DSA-87` header, an AKP JWK with `priv`, and an ML-DSA-87 JWS
whose kid is registered with an Ed25519 key.

### `senta-evidence`

The verification order in this section also applies to `senta-shell-open`
and `senta-shell-close`, each with its own expected `typ` and strict schema.
The same endpoint identity key signs all three. The shell cases include
Ed25519 and ML-DSA-87 identities, a different expected SPKI, a wrong key
class, and a header/body endpoint mismatch. Unknown close reasons are
schema errors. Shell statements never have a public inspection function.

An evidence statement is signed by the endpoint's own identity key, the
key of its TLS certificate, under the kid `agent-<endpoint id>:1`, with
the `alg` of that key: `EdDSA` for an Ed25519 identity, `ML-DSA-87` for
an ML-DSA-87 one. The content's `endpoint_key` is that key as a JWK, OKP
or AKP. A verifier checks it in this order, and the first check to fail
gives the result:

1. The JWS checks before the key lookup: the format, the header, the
   `typ` `senta-evidence`, the kid grammar and the key kind. An agent
   kid's version is always `1`; any other version is a kid grammar
   failure. A failure gives its `DocumentResult`.
2. The content's strict parse, every rule of its schema below included:
   `schema_error`.
3. The kid's endpoint id against the content's `endpoint_id`:
   `endpoint_id_mismatch`.
4. The SHA-256 of the SubjectPublicKeyInfo DER of `endpoint_key`,
   compared in constant time with `expected_spki_sha256`:
   `spki_mismatch`. The DER is the whole `SubjectPublicKeyInfo`, tag and
   length included: RFC 8410's for Ed25519 (OID 1.3.101.112, no
   parameters, the 32-byte key), RFC 9881's for ML-DSA-87 (OID
   2.16.840.1.101.3.4.3.19, no parameters, the 2592-byte key). It is the
   hash of the endpoint certificate's SubjectPublicKeyInfo.
5. The signature, with `endpoint_key` alone: a header `alg` other than
   the key's algorithm, or a signature that does not verify, is
   `bad_signature`.

The content is read in step 2 only to choose the key; what is accepted
is the content once the signature has verified.

The content's members, in the order the crate serializes them:
`evidence_id`, `command_id`, `endpoint_id` (lowercase hyphenated UUIDs),
`endpoint_key`, `kind` (`collect_file`, `collect_triage` or
`collect_memory`), `started_at`, `finished_at` (RFC 3339 UTC times),
`format` (`zip_aes`, `zip` or `lime_avml`), `size`, `part_size`
(integers from 1), `sha256`, `parts_sha256_digest` (32 bytes, unpadded
base64url), `manifest_sha256` (32 bytes or `null`), `memory` (an object
of `mem_total`, `kernel` and `avml_version`, or `null`) and
`senta_version` (SemVer). Every member is required: `manifest_sha256`
and `memory` are written as `null`, never left out.
`parts_sha256_digest` is the SHA-256 of the parts' SHA-256 hashes joined
in part order as raw bytes. The rules across the members:

- `kind` and `format` pair as `collect_file` and `zip_aes`,
  `collect_triage` and `zip`, `collect_memory` and `lime_avml`.
- `manifest_sha256` is a hash for `zip_aes` and `zip`, and `null` for
  `lime_avml`; `memory` is an object for `lime_avml`, and `null`
  otherwise.
- `size` is at most 68786585600 (200 × 328 MiB).
- `part_size` is the part size rule's for `size`:
  `max(64 MiB, ⌈size / 200⌉ rounded up to a whole MiB)`, where a MiB is
  2^20 bytes.
- `finished_at` is not before `started_at`.

Besides the cases every `typ` has, `senta-evidence` has these. The
`valid` case is a `collect_triage` statement of an Ed25519 identity,
verified against that identity's SPKI hash; every case is verified
against it unless it says otherwise.

- `valid_collect_memory`, `valid_collect_file`: `verified`; a
  `lime_avml` statement of the largest size, and a `zip_aes` one of one
  byte.
- `valid_ml_dsa_87`: an ML-DSA-87 identity's statement, with an AKP
  `endpoint_key`, against its SPKI hash: `verified`.
- `eddsa_header_with_akp_key`: an `EdDSA` header over the ML-DSA-87
  identity's AKP `endpoint_key`, against that identity's SPKI hash:
  `bad_signature`.
- `ed25519_statement_for_ml_dsa_87_identity`: the `valid` statement
  against the ML-DSA-87 identity's SPKI hash: `spki_mismatch`.
- `other_spki`: the `valid` statement against another hash:
  `spki_mismatch`.
- `endpoint_id_mismatch`: a kid naming another endpoint than
  `endpoint_id`: `endpoint_id_mismatch`.
- `kid_version_2`: the kid `agent-<endpoint id>:2`: `schema_error`.
- `other_key_signature`: the `valid` header and payload, signed by
  another Ed25519 key, `signed_by` `agent-<another endpoint id>:1`, than
  the `endpoint_key`: `bad_signature`.
- `sha256_altered`: the `valid` signature over a payload whose `sha256`
  was changed: `bad_signature`.
- `kind_format_mismatch`, `manifest_sha256_null_for_zip`,
  `manifest_sha256_for_lime_avml`, `memory_null_for_lime_avml`,
  `memory_for_zip`, `manifest_sha256_missing`, `memory_missing`,
  `size_0`, `size_above_max`, `part_size_not_the_rule`,
  `finished_before_started`: each breaks one rule: `schema_error`.

### The fields of `senta-policy` and `senta-update`

The `valid` `senta-policy` has a `sysmon_configs` entry for `windows`
and one for `linux`, `existing_sysmon` `keep`, and a
`windows_sysmon_package`. The `valid` `senta-update` is for a group, and
has `packages` for three platforms: `windows-x86_64-msi`,
`linux-x86_64-deb` and `linux-x86_64-rpm`.

The payload of every case of these two `typ`s, and of `senta-command`,
`senta-addresses` and `senta-evidence`, that verifies writes its
members in the order the crate serializes the content, so a signer in
another language that writes the same content in that order signs the
same bytes. The order is:

- `senta-policy`: `recovery_epoch`, `group_id`, `version`,
  `collection_mode`, `sysmon_configs`, `existing_sysmon`,
  `windows_sysmon_package` (left out when there is none),
  `field_exclusions`, `audit_settings`, `event_log_channels`,
  `status_ui`, `host_state`, `depth`, `self_protection` (each of the last
  three is left out when absent).
- `host_state`: `tables`, keyed by decimal kind strings; each table writes
  `enabled`, `interval_secs`.
- `depth`: `amsi`, `etw_disabled`.
- `self_protection`: `enabled`.
- an entry of `sysmon_configs`: `os`, `sha256`, `sources`.
- `windows_sysmon_package`: `version`, `sha256`, `size`, `sources`.
- `senta-update`: `recovery_epoch`, `version`, `group_id` or
  `endpoint_id`, `target_version`, `packages` (left out when
  `target_version` is `null`), `rollback`, `issued_at`, `expires_at`.
- an entry of `packages`: `platform`, `sha256`, `size`, `sources`.
- the `args` of a `senta-command`: `allow`, `release_token_sha256`,
  `include_command_line`, `target`, `tree`, `evidence_id`, `path`,
  `sha256`, `quarantine_id`, `profile`, `max_bytes`, `part_size`,
  `parts`, `script_id`, `revision`, `interpreter`, `body`, `body_sha256`,
  `params`, `session_id`, `shell`, `kem`, `client_share`, `cols`, `rows`,
  `requester`, `sql`, `max_rows`, `timeout_secs`, `sensitive_tables`, each
  written only when the kind has it;
  an entry of `parts` writes `number`, `url`. Script parameter names are
  written in byte order; a reader accepts any order.
- `senta-addresses`: `recovery_epoch`, `version`, `control_entries`,
  `telemetry_entries`, `trust_roots`, `distribution_points`,
  `evidence_store` (left out when absent); `evidence_store` writes
  `host`, `entries`.

Besides the cases above, these two `typ`s have the cases below, each a
change of the `valid` content signed by the same key. Every case named
`valid_…` is `verified`, with its payload hash; every other one is
`schema_error`.

`senta-policy`:

- `valid_host_state`: adds `host_state` with an enabled and a disabled table.
- `valid_without_windows_sysmon_package`: leaves out
  `windows_sysmon_package`.
- `valid_empty_sysmon_configs`: `sysmon_configs` is `[]`.
- `valid_unknown_os`: a `sysmon_configs` entry has the `os` `macos`.
- `valid_existing_sysmon_take_over`: `existing_sysmon` is `take_over`.
- `sysmon_configs_repeated_os`: two `sysmon_configs` entries have the
  `os` `windows`.
- `sysmon_configs_empty_os`: a `sysmon_configs` entry has the `os` `""`.
- `sysmon_configs_empty_sources`: a `sysmon_configs` entry has the
  `sources` `[]`.
- `sysmon_configs_unknown_field`: a `sysmon_configs` entry has an
  unknown field.
- `existing_sysmon_missing`: leaves out `existing_sysmon`.
- `existing_sysmon_unknown`: `existing_sysmon` is `replace`.
- `windows_sysmon_package_null`: `windows_sysmon_package` is `null`.
- `windows_sysmon_package_empty_version`: its `version` is `""`.
- `windows_sysmon_package_sha256_31_bytes`: its `sha256` is 31 bytes.
- `windows_sysmon_package_size_0`: its `size` is `0`.
- `windows_sysmon_package_empty_sources`: its `sources` is `[]`.
- `windows_sysmon_package_unknown_field`: it has an unknown field.
- `sysmon_config_present`: also has `sysmon_config`, the field
  `sysmon_configs` replaced.

`senta-update`:

- `valid_null_target_version`: an update of an endpoint whose
  `target_version` is `null`, without `packages`.
- `valid_one_platform`: `packages` has the `windows-x86_64-msi` entry
  alone.
- `valid_unknown_platform`: `packages` has an entry for
  `macos-aarch64-pkg`.
- `packages_missing`: leaves out `packages`.
- `packages_empty`: `packages` is `[]`.
- `packages_repeated_platform`: two `packages` entries have the
  `platform` `windows-x86_64-msi`.
- `packages_empty_platform`: a `packages` entry has the `platform` `""`.
- `packages_empty_sources`: a `packages` entry has the `sources` `[]`.
- `packages_size_0`: a `packages` entry has the `size` `0`.
- `packages_sha256_33_bytes`: a `packages` entry has a `sha256` of 33
  bytes.
- `packages_unknown_field`: a `packages` entry has an unknown field.
- `null_target_version_with_packages`: the `valid_null_target_version`
  content with `packages`.
- `package_sha256_present`: also has `package_sha256`, a field
  `packages` replaced.
- `package_size_present`: also has `package_size`, a field `packages`
  replaced.
- `sources_present`: also has a top-level `sources`, a field `packages`
  replaced.

`senta-addresses`:

- `evidence_store`: adds an `evidence_store` whose `host` is
  `store.example:9443` and whose `entries` include one on port 443:
  `verified`. The `host` is a lowercase DNS name with its port always
  written, never 443; the `entries` are addresses, at least one.
- `evidence_store_port_443`: the `host` is `store.example:443`:
  `schema_error`.

## `control_cbor.json` and `active_list.json`

These two files hold CBOR encodings, not signed documents.
`control_cbor.json` holds bodies of `EnrollRequest`, `StatusReport`
and `CommandResult`, shell relay messages and the three blob messages;
`active_list.json` holds
updates of the active list, `ListUpdate`. Each case is one value written
twice: as its CBOR bytes, and as a JSON view of the same value. A
decoder decodes `cbor` and compares what it gets with `value`; an
encoder encodes the value `value` shows and compares its bytes with
`cbor`.

Each case has:

- `name`: `<type>:<case>`, where `<type>` is `enroll_request` or
  `status_report`, `command_result`, `shell_data`, `shell_closed` or
  `shell_closed_ack`, `blob_request`, `blob_chunk` or `blob_missing` in
  `control_cbor.json`, and
  `list_update` in `active_list.json`.
- `description`: for people to read.
- `type` (`control_cbor.json` only): `enroll_request` or
  `status_report`, `command_result`, `shell_data`, `shell_closed` or
  `shell_closed_ack`, `blob_request`, `blob_chunk` or `blob_missing`, the
  message whose body the bytes encode.
- `value`: the JSON view of the value (below).
- `cbor`: the CBOR bytes, in **standard base64 with padding** (RFC 4648
  section 4: the alphabet with `+` and `/`, padded with `=`). This is not
  the unpadded base64url the other files use.

The bytes of a `control_cbor.json` case are the message body alone, the
`b` of the envelope `[t, b]`: neither the envelope nor the frame. The
bytes of an `active_list.json` case are the whole update.

Every map and array in the bytes has a definite length, every integer is
in its shortest form, every map's keys are text strings in the order the
JSON view lists them, and an optional field without a value is left out,
never written as null. An encoder that follows these rules and the view
writes exactly `cbor`. The same rules hold for the `cbor` of
`host_state.json` (see Host-state bodies).

### The JSON view

The view follows the CBOR value:

- a map is an object with the same keys in the same order;
- an array is an array;
- a text string is a string, an integer a number (negative where the
  CBOR integer is), and `true` and `false` themselves;
- an enum is written as its CBOR form is: a variant without content is
  its tag, a string (`"tpm"`), and one with content an object of one
  member, the tag mapped to the content (`{"suspended": {"reason":
  "revoked"}}`). A tag the crate does not know is kept as it is, so the
  view shows it as any other tag.

The fields below are where the view differs from that rule. A UUID,
which CBOR writes as a byte string of its 16 bytes, is the lowercase
hyphenated string. A point in time, which CBOR writes as an integer
count of nanoseconds since the Unix epoch, is an RFC 3339 UTC string
ending in `Z`, with a fraction of a second only when it has one and no
trailing zero: `2026-01-02T00:00:00Z`, `2026-01-01T23:58:29.876543211Z`.
Any other byte string is standard base64 with padding, as `cbor` is.
`[]` stands for every element of a list:

- `EnrollRequest`:
  - UUIDs: `attempt_id`.
  - Times: none.
  - Other byte strings: `hardware.machine_id_hash`.
- `StatusReport`:
  - UUIDs: `documents[].target.group`, `documents[].target.endpoint`,
    `documents[].target.customer`, `transport.entries[].entry_id`,
    `response.isolation.isolated.command_id`,
    `problems[].quarantine_recovery_pending.command_id`.
  - Times: `transport.entries[].last_success_at`,
    `clock.offset.measured_at`, `problems[].maintenance_mode.until`,
    `response.isolation.isolated.since`,
    `response.isolation.released_locally.at`,
    `problems[].verdict_paused.from`, `problems[].verdict_paused.to`.
  - Other byte strings: `hardware.machine_id_hash`, `rule_pack.pack_sha256`.
- `BlobRequest`, `BlobChunk`, `BlobMissing`:
  - UUIDs and times: none.
  - Other byte strings: `sha256`, and `bytes` in `BlobChunk`.
- `CommandResult`:
  - UUIDs: `command_id`.
  - Times: none in integer form.
  - Other byte strings: `output.processes[].process_key`, `output.server_share`.
- `ShellData`, `ShellClosed`, `ShellClosedAck`:
  - UUIDs: `session_id`, with RFC 9562 byte order.
  - Times: none.
  - Other byte strings: `ct` in `ShellData`.
- `ListUpdate`:
  - UUIDs: `full.entries[].endpoint_id`,
    `full.entries[].customer_endpoint_id`,
    `diff.upserts[].endpoint_id`, `diff.upserts[].customer_endpoint_id`,
    `diff.removals[]`.
  - Times: none.
  - Other byte strings: `full.entries[].spki_sha256`,
    `diff.upserts[].spki_sha256`.

`CommandResult.output` is a map embedded directly in the result, at most
1,048,576 encoded bytes. Its times are CBOR text with exactly three
fractional digits and `Z`; its SHA-256 hashes are 64 lowercase hex digits;
its `quarantine_id` is lowercase hyphenated UUID text. These are already
text in CBOR, so the view leaves them unchanged. Pinned ingress IPs and
status-report `addresses` are IP text, including IPv6 in compressed form.
Missing `response` or `rule_pack` means none; missing `addresses` means an
empty list. Each is omitted when empty. `response.commands` differs: when
missing, the endpoint does not know the field, and an empty list is
written as one, `[]`, and means that it has no response command yet. The
two must stay apart when a report is decoded and encoded again.

In `output.rows[][]` only, `{"$bytes":"<standard base64>"}` denotes a
CBOR byte string and `{"$float64":"<16 lowercase hex digits>"}` denotes
the IEEE 754 binary64 bits of a real value. Encode the latter using the
shortest lossless half-, single- or double-precision CBOR float. Null,
integers and text retain their ordinary JSON form. Column types describe
columns and need not match each value's actual SQLite type.

Every other string of a view is a CBOR text string, and every number a
CBOR integer. The `enroll_token` of an `EnrollRequest` is a fixed test
value in the form of a compact JWS; nothing verifies it.

### Cases

`control_cbor.json`:

- `command_result:open_shell`: session UUID text, the 1,120-byte server
  share, the signed handshake and the endpoint's millisecond timestamp.
- `command_result:run_query`: all five SQLite value types, with `truncated`
  true; row width and row count are checked on both encoding and decoding.
- `shell_data:s2c`: the opaque CBOR body to forward, without an envelope
  or length prefix. The ciphertext includes the GCM tag.
- `shell_closed:exited`: a closure statement with an unauthenticated reason
  copy. Use the verified statement's reason.
- `shell_closed_ack:ack`: REview's acknowledgement of the closure.
- `blob_request:request`, `blob_missing:missing`, `blob_chunk:final`:
  a request, unavailable response and final three-byte chunk.
- `status_report:rule_pack`: verified/applied versions, current hash and
  rule count, compilation error, cumulative counters and a paused kind.
- `status_report:macos_with_versions`: a macOS endpoint's
  `collection.macos` with every approval `approved`, both extension
  versions and non-zero drop counts. Like the three below, it has the
  required `sysmon.state` as `none` and `audit_policy` as `off`, which a
  receiver does not show for macOS, and hardware with the
  `IOPlatformSerialNumber` as `smbios_serial` and no `smbios_uuid`.
- `status_report:macos_without_versions`: the same without
  `es_extension_version` and `content_filter_version`, with a `pending`
  and a `revoked` approval.
- `status_report:macos_unknown_approval`: an approval tag the crate does
  not know, `deferred`, for `content_filter`.
- `status_report:macos_problems`: `macos_approval_missing` for
  `es_extension`, `full_disk_access` and `content_filter`, and
  `macos_extension_outdated` for `es_extension` and `content_filter`, each
  also with a target the crate does not know.
- `status_report:macos_commands`: `response.commands` with the `state`s
  `ready`, `limited` and `blocked` and the `missing` values
  `content_filter`, `filter_outdated`, `responder_full_disk_access`, `es`
  and `responder`. An entry has `kind`, `state` and `missing`, all
  required; `missing` is `[]` when nothing is. The entries are put together
  to cover the values, not as one Mac would report them.
- `status_report:macos_commands_empty`: `response.commands` as an empty
  list, which is not the same as the missing key of the `response_*` cases.
- `status_report:macos_commands_unknown_values`: a `kind`,
  `future_command`, a `state`, `degraded`, and a `missing` value,
  `future_requirement`, that the crate does not know, each to be kept.
- `status_report:macos_responder_full_disk_access_pending`, `_approved`,
  `_partial` and `_revoked`: the full disk access of the engine that
  carries out response commands, in
  `collection.macos.responder_full_disk_access`, with each value;
  `_unknown` has `deferred`, which the crate does not know. The
  `full_disk_access` beside it is the Endpoint Security extension's. The
  engine's is optional, so none of them has a `macos_approval_missing`.
- `status_report:quarantine_recovery_blocked`: the original file path of a
  quarantine whose cleanup macOS prevents.
- `enroll_request:with_smbios`: a Windows endpoint's request whose
  hardware has `smbios_uuid` and `smbios_serial`.
- `enroll_request:without_smbios`: a Linux endpoint's request in VDI
  mode whose hardware has neither.
- `status_report:optional_fields_absent`: every optional field left out:
  a slot without `target`, `verified_version`, `applied_version` and
  `in_use`, a Sysmon without `version`, an entry without
  `last_success_at`, a clock without `offset`, hardware without SMBIOS
  fields.
- `status_report:empty_lists`: no document slot, no telemetry entry and
  no problem.
- `status_report:optional_fields_present`: every optional field present:
  slots of each target kind and slot state, a document in use from a
  prior epoch, a Sysmon version, a last success with nanoseconds, a
  negative clock offset, both SMBIOS fields.
- `status_report:every_problem`: the original `Problem` values, among them
  `sysmon_stopped`, `sysmon_config_changed` and `unexpected_restart`, a
  `signature_rejected` with and without `typ` and `kid`, and a tag the
  crate does not know, `disk_full`.
- `status_report:unknown_tags`: a tag the crate does not know in each
  field that takes one.
- `status_report:collection_depth_problems`: `tamper_repaired` with known
  and unknown targets, and `maintenance_mode` with its end time.

- `status_report:response_none`, `response_isolated`,
  `response_released_locally` and `response_unknown`: all four isolation
  tags, host IPv4/IPv6 addresses and an application error outside the tag.
  The `none` case has `applied: false` and `last_error`.
- `status_report:quarantine_staging_lost`: the original file path and
  staging directory device/inode.
- `status_report:quarantine_recovery_pending`: the id of a quarantine
  command whose recovery has not finished, with no path or error text.
- `command_result:isolate`, `release_isolation`, `list_processes`,
  `kill_process`, `quarantine_file` and `restore_file`: a `done` result
  with the corresponding output type, including process-key bytes.
- `command_result:failed_with_output`: a `failed` result carrying
  `kill_process` output, with an unknown skipped-process reason retained.
- `command_result:collect_triage` and `collect_memory`: a `done`
  collection's evidence output, with its `senta-evidence` statement
  signed by the agent key of `jws.json`'s `valid` statement. The
  output's sizes and hashes are those the statement signs, and
  `parts_sha256_digest` is the SHA-256 of `parts_sha256` joined.
  `skipped_count` is present for the triage, `memory` for the memory
  image. A failed collection carries no output.
- `command_result:upload_evidence`: a `done` upload of a command that
  carried parts 3, 5 and 6, with an ETag for each.
  `upload_evidence_failed` and `upload_evidence_failed_before_any_part`:
  `failed` uploads of the same command, carrying the parts uploaded
  before the failure: part 3, and none.
- `command_result:cancel_evidence`: a `done` cancellation whose
  `state_before` is `uploading`.
- `command_result:run_script`: a `done` script with exit code 0, Korean
  and emoji in stdout, empty stderr and both truncation flags false.
  `command_result:run_script_timeout`: a `failed` script with reason
  `timeout`, no `exit_code` key and the output collected before timeout.
  Script output keys are `exit_code` (omitted when absent), `stdout`,
  `stderr`, `stdout_truncated`, `stderr_truncated`, `started_at`,
  `finished_at`, `duration_ms`, `left_running` (omitted when absent), in
  that order. Each stream is at most 458,752 UTF-8 bytes.
- `command_result:kill_process_respawned`: a `kill_process` output with
  `respawned` true, the only value a sender writes.
- `command_result:restore_file_dropped_attributes`: a `restore_file` output
  whose `dropped_attributes` names an extended attribute and a file flag.
- `command_result:run_script_left_running`: a `run_script` output with
  `left_running` 2. Zero is written too: a missing key means that the
  endpoint does not report the number.

The `isolate` output's `store_unpinned`, which tells whether the evidence
store could not be pinned through isolation, is required.

`active_list.json`:

- `list_update:full_every_state`: a `full` list of five entries, one in
  each state: `active`, `license_pending`, and `suspended` for
  `revoked`, `operator` and `license`.
- `list_update:full_empty`: a `full` list with no entry.
- `list_update:diff_every_state`: a `diff` upserting five entries, one
  in each state, and removing two endpoints.
- `list_update:diff_removals_only`: a `diff` that only removes one
  endpoint.

## `trust_chain.json`

Each case verifies one install configuration's trust chain.

- `input.install_config`: the `senta-install-config` JWS.
- `input.vendor_keys`: the kids, in the key list, of the vendor public
  keys the verifier trusts. A kid that follows no vendor prefix, such as
  `vendor-other-1`, cannot be in this list.
- `input.trust_test_keys`: whether vendor test keys
  (`vendor-test-<number>`) are trusted.
- `expected`: `{"installed": …}` or `{"install_failed": …}`.

## `hardware_hash.json`

Each case hashes one machine identifier.

- `input.machine_id_kind`: `linux` for a Linux machine-id, `windows` for
  a Windows MachineGuid, `macos` for a macOS IOPlatformUUID.
- `input.machine_id`: the identifier as read. A machine-id is 32
  hexadecimal digits of either case. A MachineGuid is hexadecimal digits
  of either case in the groups `8-4-4-4-12`, with or without braces. An
  IOPlatformUUID is the same without braces; one in braces is refused.
- `input.hw_salt`: the install's 32-byte `hw_salt`.
- `expected.machine_id_hash`: the 32-byte hash.

The hash is HMAC-SHA256 keyed with the identifier's 16 bytes, over the
ASCII `clumit-endpoint` followed by the 32 bytes of `hw_salt`. The 16
bytes are the hexadecimal digits decoded in the order written: for a
MachineGuid that is RFC 4122 byte order, the digits as they stand in the
`8-4-4-4-12` notation, not the little-endian field order of the Windows
`GUID` structure. An IOPlatformUUID is read in the same order. A
machine-id, a MachineGuid and an IOPlatformUUID of the same 16 bytes, in
either case and, for a MachineGuid, with or without braces, have the same
hash.

## Sequence files

`keyset.json`, `leak.json`, `document_versions.json`,
`enroll_result.json` and `commands.json` hold sequence cases: a starting
state, then steps taken in order, each with its own expected result.

- `initial`: what the starting state is built from, as in
  `trust_chain.json`: `install_config`, `vendor_keys` and
  `trust_test_keys`. Every case starts from an install configuration
  whose chain verifies; nothing outside the file adds to the state.
- `steps`: the steps, each with:
  - `action`: what the step does (below);
  - `input`: what the action takes;
  - `env`: the step's environment: the endpoint's own clock and the
    like;
  - `expected`: the step's result;
  - `state` (optional): the state expected after the step (below).

The command cases also include every response kind, the evidence kinds
`collect_file`, `collect_triage`, `collect_memory`, `upload_evidence` and
`cancel_evidence` among them, as well as `run_script`, `open_shell` and
`run_query`, both `kill_process`
target forms and mixed
isolation allow entries. Each valid response command
lives exactly fifteen minutes. `response_lifetime_exceeded` and
`run_script_lifetime_exceeded`, `open_shell_lifetime_exceeded` and
`run_query_lifetime_exceeded` live fifteen minutes and one second:
verification rejects them as schema errors, without
raising the sequence floor. `diagnose_24_hours` retains the existing
24-hour lifetime. In `jws.json`, the response command cases check member
order and reject mixed/empty targets, empty process keys, unknown arguments,
ports without protocols, unknown protocols, invalid CIDRs, short release
hashes, null arguments and arguments belonging to another kind.
The `run_script_…` cases accept empty and 65,536-byte bodies, zero and
16 parameters, 1- and 32-byte names, empty and 1,024-byte values, timeouts
60 and 3,600, and PowerShell as well as sh. They reject the adjacent
out-of-range values, leading BOMs, mismatched body hashes, invalid names,
NUL values, duplicate parameter names, unknown interpreters, revision 0
and uppercase script UUIDs. The 1,024- and 1,025-byte values include Korean
to distinguish UTF-8 byte length from character count.

The `open_shell_…` cases accept terminal sizes 1 and 1,000, requester
names of 1 and 64 scalar values, and all three interpreters. They reject
non-v4 session UUIDs, 1,215/1,217-byte shares, unknown groups/interpreters,
terminal sizes 0/1,001, empty or 65-character names and Cc controls.
The `run_query_…` cases accept SQL of 1 and 16,384 UTF-8 bytes, row limits
1/10,000 and timeouts 1/120. They reject SQL of 0/16,385 bytes or with NUL,
row limits 0/10,001, timeouts 0/121 and a missing required argument.

CIDR prefix lengths must not have leading zeroes, except `0` itself.
The `senta-command:invalid_cidr_prefix_…` cases reject zero-padded IPv4 and
IPv6 prefix lengths. The `senta-command:valid_cidr_…` cases accept `/0`
and addresses with host bits set, preserving the original text.

### Starting state and how steps change it

1. Verify `initial` as a trust chain. Its trust state is stored as the
   endpoint's trust state, and its address document makes the first
   document version state: at the key set's recovery epoch, with no
   endpoint id, and the address slot holding the install configuration's
   address document as verified and applied.
2. There is no command state until an enrollment step succeeds. Its
   `endpoint_id` becomes the endpoint's id, and the command state starts
   at that point: that endpoint id, the current recovery epoch, no
   sequence floor and no records. A later successful enrollment with the
   same id keeps the command state as it is.
3. Each step is given the trust state stored last.
4. A step that changes the trust state (`receive_keyset`,
   `receive_chain`, `receive_enroll_result`,
   `receive_enroll_result_message`) stores it first. Then each recovery
   epoch change it brought, in order, restarts the document versions for
   the new epoch, and the command state's sequence floor if there is a
   command state. `receive_documents_message` does the same within the
   action.
5. Documents apply successfully unless `env.apply_error` supplies the
   application failure text for `receive_document` or `resume_versions`.
   The rule-pack cases use this to check three failures and a halted slot.

### Actions

- `receive_keyset`: `input.jws`, one `senta-keyset`. `expected`: its
  `DocumentResult`.
- `receive_chain`: `input.documents`, `senta-keyset` and
  `senta-recovery-key` JWSs taken in order as a catch-up chain.
  `expected`: one result per document in the order of the list, a
  `DocumentResult` or `"not_processed"` after the document the chain
  stopped at.
- `receive_enroll_result`: `input.chain`, the catch-up chain, and
  `input.enroll_result`, the `senta-enroll-result` JWS. `env.attempt`:
  the attempt the result is held against, with `spki_sha256` (the
  endpoint's own), `attempt_id` and `token_id`. `expected`:
  `{"chain": [<result per chain document>], "result": <enrollment>}`.
- `receive_enroll_result_message`: as `receive_enroll_result`, with the
  chain and the result carried in `input.message`: the bytes of an
  approved `enroll_result` control message. They are the CBOR envelope
  `[t, b]`, the payload of the frame without its 4-byte length prefix;
  the body's approved outcome holds the `enroll_result` JWS and the
  `chain` list.
- `receive_document`: `input.jws`, one `senta-policy`, `senta-assign`,
  `senta-addresses`, `senta-rule-pack` or `senta-update`. `env.now` and
  `env.senta_version`, the senta version installed. `expected`: its
  `DocumentResult`.
- `restart_versions`: restores the persisted version state; no input.
  `expected`: `"ok"`.
- `resume_versions`: retries pending applications with the current trust
  state; no input. `env.apply_error` optionally causes an application
  failure. `expected`: `[[<slot>, <DocumentResult>], ...]`.
- `receive_documents_message`: `input.message`, the bytes of a
  `documents` control message, encoded as for
  `receive_enroll_result_message`, whose body's `documents` list holds
  the JWSs of one `Documents` message; with `env.now` and
  `env.senta_version`. `expected`: one result per document in the order
  of the list, a `DocumentResult` or `"not_processed"`.
- `receive_command`: `input.jws`, one `senta-command`, with `env.now`.
  `expected`: `"execute"`, or the `CommandResultKind` to report.
- `finish_command`: `input.command_id` and `input.result`, the
  `CommandResultKind` an accepted command finished with, and `env.now`,
  the time it finished at. `expected`: `"ok"`.
- `prune`: no input, with `env.now`. Removes every finished record — a
  result or a rejection — for which `env.now` is more than one hour after
  the later of its command's `expires_at` and the time it finished (the
  `env.now` of its `finish_command`, or of the `receive_command` that
  rejected it). A record exactly one hour after is kept, and a running
  record is never removed. `expected`: the removed `command_id`s, in
  ascending order.

The `prune_…` command cases check that retention:
`prune_keeps_running_records`, `prune_a_late_finish` and
`prune_an_early_finish`.

### Expected state

`state` names only what the case looks at; a member left out is not
checked.

- `keyset`: `{"recovery_epoch": …, "keyset_version": …}` of the trust
  state's key set.
- `recovery_key_version`: the version of the recovery key trusted.
- `slot`: one document version slot, with:
  - `slot`: `"assign"`, `"addresses"`, `"endpoint_update"`,
    `{"policy": <group_id>}`, `{"rule_pack": <group_id>}` or
    `{"group_update": <group_id>}`;
  - `verified_version`, `applied_version`: the slot's versions in the
    current recovery epoch, `null` when it has none.
- `document_details`: a `slot` in the form above, `current` as
  `[recovery_epoch, version]` (or `null`), `untrusted`, and `status` as
  `normal`, `pending`, `pending_out_of_target` or `halted`. These show that
  the applied document survives recovery while its version floor resets.
- `last_seq`: the `seq` of the last command accepted in the current
  recovery epoch, `null` when none has been.
- `endpoint_id`: the endpoint's id, `null` before it has enrolled.

### Versions and sequence numbers

The documents an issuing side would make in the ordinary way carry
versions and `seq`s by its rule: the Unix time in milliseconds of the
document's issue time, or, when that is not above the previous value for
the same (`typ`, target) or the same endpoint, the previous value + 1.
Documents that break the rule on purpose, and documents sent again,
carry the values their case sets, such as the largest integer
9007199254740991 for a forged `seq`.

## Host-state bodies

`host_state.json` contains Windows and Linux full snapshots for each kind
1300–1313, a two-part partial snapshot, a single-part partial snapshot,
an unchanged result, a failed result and invalid row values. Each case has
`kind`, `os`, a readable `value`, standard-base64 `cbor` bytes and `decodes`.
Full and unchanged cases also carry `content_hash`. `excluded_fields` lists
one array of hash-excluded field names per row, in the body's row order.
The two multipart cases share a snapshot number, hash, partial flag and error;
compute their hash over all rows from both parts together. `unchanged` refers
to the `1300:windows` full snapshot.

Hashing omits `os.last_boot`, `listening_port.pid`, `service.state`,
`service.pid`, `user.last_logon`, `group.member_names`, `firewall.handle`
and `security_feature.detail` only on rows whose `feature` is
`defender_signature_age`. The other security-feature row retains its detail.
No exclusion is implicit in the library: the vector generator passes this
rule to its public content-hash function.

For each row, omit those keys, encode the copy using RFC 8949 section 4.2.1
core deterministic CBOR (shortest integer and length encodings, definite
lengths, map keys in lexicographic order of their encoded bytes), sort the
encoded row copies lexicographically, concatenate them without a surrounding
array or separators and take SHA-256. Write the digest as 64 lowercase hex
characters. The envelope keeps the original rows in that order, including
the keys omitted from hashing. List elements keep their input order.

The invalid `bytes` case represents its byte-string cell as standard base64
in the readable view; the other invalid cells use ordinary JSON arrays or
null. These bodies must fail decoding. All other cases must decode and
encode back to their given bytes.

A case's `cbor` is the body alone, exactly as a record carries it under
its `body` key. It follows the encoding rules of `control_cbor.json` and
`active_list.json`: every map and array, the envelope included, has a
definite length, every integer is in its shortest form, and map keys are
in the order the readable `value` lists them. A decoder also accepts an
envelope written as an indefinite-length map; an encoder never writes
one.

The `senta-policy:valid_host_state` JWS
case shows optional `host_state` immediately after `status_ui`, decimal kind
keys and each table's `enabled`, `interval_secs` member order.

## Endpoint collection-depth bodies

`endpoint_depth.json` contains Sysmon 4, 16 and 255 for Windows and Linux,
AMSI scans and a Windows ETW event. Each case has `name`, `description`,
`kind`, `os`, `value`, `cbor` and `decodes`. `cbor` is standard base64 of
exactly the CBOR map a record carries under its `body` key, without a
record envelope. All maps and arrays have definite lengths, as in
`host_state.json`. `value` keeps the same member and array order, with
UUIDs as lowercase strings, timestamps as RFC 3339 UTC and byte strings
as standard base64. In ETW `properties`, the readable `value` of a field
is tagged as `{"text":"..."}` or `{"bytes":"..."}` to distinguish text
from bytes; the CBOR itself carries the plain text or byte string.
Repeated property names are preserved.

Sysmon cases also carry `input`, the original manifest field names and
text values, and `event_time`, the extracted `UtcTime`. The fields that
remain in the body have snake_case keys and text values. No process key
is extracted from these three kinds.

AMSI cases carry `original_bytes` in standard base64: the complete bytes
AMSI received, UTF-16LE without a BOM for the text samples. Hashing those
bytes with SHA-256 gives `content_sha256`, and their length gives
`original_size`. A case with `stored_sha256` also carries
`stored_hash_input` in standard base64. Its first byte is `0x74` for
`content_text`, followed by its UTF-8 bytes, or `0x62` for
`content_bytes`, followed by those bytes. SHA-256 of this entire input is
`stored_sha256`. The `repeat` case uses exactly the same original bytes
and stored hash input as `amsi:full_text`, while carrying no content.
The truncated full case hashes the complete original script for
`content_sha256` and only its stored prefix, with the `0x74` marker, for
`stored_sha256`. The suppressed case carries no process fields and has a
positive `suppressed_count`. `invalid:amsi_hash_length` has a 31-byte
`content_sha256` and must fail decoding.

The generator tests independently recalculate these hashes, reproduce
Sysmon conversion, decode each body through the crate, rebuild its bytes
and check that they are the exact bytes under a record's `body` key.
The `jws.json` collection-depth cases show policy member order and strict
rejections. `control_cbor.json` adds a separate status report containing
`tamper_repaired` with known and unknown targets and `maintenance_mode`
with its `until` timestamp. Earlier cases retain their existing bytes.

## macOS records and process keys

`macos.json` contains records of the macOS kinds 1200–1211 and macOS
process keys. Each case has `name`, `description`, `type` and `value`.

A case of `type` `record` is a whole record, header and body, not the
body alone: `cbor` is its bytes in standard base64, exactly those a
record batch carries, and `value` their JSON view, with the encoding
rules and the view of `control_cbor.json`. The fields that differ from the
plain view are:

- UUIDs: `header.endpoint_id`, `header.stream`, `body.flow_id`.
- Times: `header.event_time`, `header.collected_at`,
  `header.clock_offset.measured_at`, `body.ended_at`.
- Other byte strings: `header.ips[]`, `header.default_route_ip`,
  `body.local_ip` and `body.remote_ip`, each the 4 or 16 bytes of an
  address; `header.process_key.value`, `body.previous_process_key`,
  `body.parent_process_key` and `body.responsible_process_key`.

`sha256` and `cdhash` are hexadecimal text in the CBOR too, as is every
`value` of `body.fields`.

Each kind has two records, `<kind>:<what>:full` and `<kind>:<what>:bare`,
where `<what>` is the body's `action` in 1200–1203 and its `event` in
1204–1211:

- `full` has every optional field the kind, or that `event`, uses, and
  every optional field of the header.
  - `submitter_image` is present for `od_group_set`,
    `btm_launch_item_add` and `tcc_modify`. The other events have none: it
    is there only when a system daemon emitted the event for the principal
    process.
  - 1211 never has a `process_key` in its header. Its `process` shows
    every field, although a log line may not give all of them.
  - `od_group_set` repeats `member_name`; both the order and the repeats
    are to be kept.
  - `connect` shows every field at once, so it carries `remote_hostname`
    beside `dns_query`.
- `bare` has none of them, in the header or the body: the body is `action`
  alone, `action` and `flow_id` in 1203, and `event` alone in 1204–1211.
  A body whose fields a customer excluded still decodes.

A case of `type` `process_key` makes a process key. `value` has
`boot_uuid`, the boot session UUID (`kern.bootsessionuuid`), `pid` and
`pidversion`; `process_key` is the resulting key's 24 bytes in standard
base64: the UUID's 16 bytes in the order written, then `pid` and
`pidversion` as 4 bytes each, big-endian. A header carries it as
`{"os": "macos", "value": <the 24 bytes>}`, and the body's
`previous_process_key`, `parent_process_key` and
`responsible_process_key` as the 24 bytes alone. The cases are the key of
the `full` records' headers, one whose every byte differs, and the
smallest and largest `pid` and `pidversion`.

## Shell handshake and frames

`shell.json` uses category `shell`, format version 1. All bytes in this
file are unpadded base64url. `inputs` holds the client's expanded 2,400-byte
ML-KEM-768 decapsulation key, 1,184-byte encapsulation key and 32-byte
X25519 private key; the server's 32-byte X25519 private key; and its
1,088-byte ML-KEM ciphertext. The ML-KEM key and ciphertext were generated
once with aws-lc-rs `DecapsulationKey::generate` and `encapsulate` and then
committed as generator constants. Regeneration decapsulates the fixed
ciphertext; it does not encapsulate again. The classical private inputs
are respectively 32 bytes of `0x11` and `0x22`. These are public test keys.

`handshake` gives `client_share`, `server_share`, `ss` (ML-KEM shared
secret followed by X25519 shared secret), `th` (SHA-256 of the shares
concatenated client first), and the `c2s` and `s2c` AES keys. It also gives
the endpoint seed, expected SPKI hash, signed-command content and the
endpoint-signed `handshake_jws`, so clients can reproduce verification
and finish using only this file.

The client share is the encapsulation key followed by the X25519 public
key; the server share is the fixed ciphertext followed by its X25519
public key. Reject an all-zero X25519 shared secret. Derive 32 bytes for
each direction with HKDF-SHA256: IKM `ss`, salt the session UUID's 16 RFC
9562 bytes, info ASCII `senta-shell/1` followed by one space,
ASCII `c2s` or `s2c`, then `th`. Before deriving keys, verify the shell-open
JWS against the expected SPKI, then compare its session/command/endpoint/
group to the signed command, its client hash to the sent share, and its
server hash to the share actually received.

Shell-open content order is `session_id`, `command_id`, `endpoint_id`,
`endpoint_key`, `kem`, `client_share_sha256`, `server_share_sha256`,
`started_at`. Shell-close order is `session_id`, `command_id`,
`endpoint_id`, `endpoint_key`, `started_at`, `closed_at`, `reason`,
`input_bytes`, `input_sha256`, `output_bytes`, `output_sha256`, then
`exit_code` when present. Byte counts are nonnegative integers through
2^53 − 1; exit codes are u32. Clock order is not checked.

Each frame case gives `dir`, `seq`, encoded CBOR `plaintext`, ciphertext
`ct` including the 16-byte AES-256-GCM tag, and `expected` (`opened` or
`rejected`). Process successful frames in file order, maintaining a
separate sequence in each direction starting at zero. For each rejection,
reset the session: `skipped_seq` starts with sequence 1; `replayed_seq`
uses `received_before` to open that sequence once and then repeats it;
`ct_altered` flips the first
ciphertext bit; `server_share_altered` flips the first received server
share byte while preserving the signed handshake, with the altered bytes
in `received_server_share`. Each must be rejected.

The nonce is four zero bytes followed by the eight-byte big-endian
sequence. AAD is the 16-byte session UUID, the three ASCII direction bytes,
and the eight-byte big-endian sequence. Refuse missing, reordered or
repeated sequence numbers, authentication failures and wrong-direction
plaintexts; close the session with `error`. Stop sealing at `u64::MAX`.

Plaintexts are externally tagged CBOR enums. Unit c2s variants are text
`"close"` and `"keep_alive"`. The other c2s forms are
`{"input":{"bytes":<byte string>}}`,
`{"resize":{"cols":<integer>,"rows":<integer>}}` and
`{"ack":{"seq":<u64>}}`. The s2c forms are
`{"output":{"bytes":<byte string>}}`, `{"ack":{"seq":<u64>}}` and
`{"exit":{"code":<u32>}}`. Every map has the member order shown and a
definite length. Resize dimensions are 1–1,000. A plaintext is at most
16,384 encoded bytes; ciphertext is at most 16,400 bytes. The unacknowledged
s2c plaintext window is 262,144 bytes. Idle timeout is 600 seconds and the
maximum session duration is 3,600 seconds; callers enforce these timers
and the flow window. Suggested query defaults are 1,000 rows and 30 seconds.

## Endpoint verdicts

`verdict.json` uses the common top-level format and category `verdict`.
Each case has `name`, a readable CBOR `value`, standard-base64 `cbor`
bytes, `sender_accepts` and standard-base64 `record_cbor` for the full
record. Accepted cases pin the exact `to_body()` sender output in both
CBOR fields, including map key order. Verdict records carry a process
key; summary records omit it.
Decoding checks types even for cases whose
sender validation fails. Cases cover `not_sent` with nested `{schema,
body}` evidence, `fields_excluded`, `fields_changed`, `summary`, unknown
source/reason/action values and keys, shape violations (including evidence
without `record_truncated`), and evidence of
exactly 65,536 and 65,537 bytes. The evidence body is an open map, never
a byte string. UUIDs and timestamps use the common telemetry encoding.

`control_cbor.json` additionally covers `blob_request`, `blob_chunk` and
`blob_missing`, and status reports with `rule_pack` and `verdict_paused`.
The optional `rule_pack` counters accumulate since the senta service
started. Blob chunks carry bytes directly and are limited to 1 MiB.
`jws.json` covers customer-signed `senta-rule-pack`, its empty form,
pack bounds, all-or-none pack fields and strict JSON validation.

## `blob_transport.json`

Each case has `name`, `input` and `accepted`. An input's `operation` is
`chunk` or `admission`. Chunk inputs specify `offset`, `total` and
`length`; the byte payload is `length` repetitions of `0x07`, and its
SHA-256 field is 32 zero bytes. The bytes are fixtures, so no hash match
is claimed. `accepted` reports whether the sender can construct that
chunk. Cases cover empty, one-byte, 1 MiB and oversized chunks, exact and
excess end offsets, and integer overflow. Every accepted chunk's framed
encoding must fit the 4 MiB receive limit.

Admission inputs specify `standing` and `message`. Each of the three
blob messages is accepted for `active` and answered with `unsupported`
for `not_listed`, `license_pending` and `suspended`.

## Endpoint evaluation

`rule_evaluation.json` has category `rule_evaluation` and the common
`format_version`, `keys` and `cases` envelope. Each case includes a
`name`, `description`, standard-base64 `record_cbor` and `pack_cbor`,
`prefix_bytes`, and `expected`. Expected matches contain `rule_index`
(zero-based pack position), sorted unique `matched_fields`, and
`truncated`. An empty expected list means no confirmed match.

A case whose name starts with `rulec_` was made with rulec (see Cases made
with rulec below). Every other case is hand-authored, its expected matches
included. The two have the same shape, and a reader treats them alike.

This file is entirely generated by `tests/test_vectors/rules_cases.rs`,
which writes the hand-authored cases and then those of the committed
`tests/test_vectors/rulec_cases.json`. Editing the JSON here alone fails
the reproducibility checks, and regeneration discards the edits.
Evaluation runs every case, without a hard-coded case count. To regenerate
and evaluate all vectors with matching:

```sh
cargo test --all-features --test test_vectors -- --ignored regenerate_vectors
cargo test --all-features --test test_vectors
```

The endpoint engine accepts a `telemetry::fields::Event`, including one
implemented outside this crate. `FieldView::new` converts a parsed senta
record to Giganto fields and truncates individual values at a caller's
prefix limit (at least 4,096 bytes). Evaluation validates original lengths,
uses three-valued logic for truncated data and returns only confirmed
matches. Regex flags must not enable Unicode: matching and case folding
are byte-oriented, with ASCII case folding only. Condition expressions
have a maximum depth of 64 to bound validation and evaluation stacks;
empty selections, groups, Boolean argument lists and field names are invalid.

### Cases made with rulec

These cases check the endpoint evaluator against the matcher the server
side uses. A generator in `tools/rulec-vectors/` of this repository makes
them from Clumit Sigma rules and senta records written for the purpose;
they are neither SigmaHQ rules nor data of a real host.

- The pack is what rulec's endpoint target (`rulec::endpoint::convert`)
  makes of the rules. Its `sources` are empty.
- Which rules match comes from the Hog matcher: rulec's `compile` and
  `Matcher::matches`, with an empty `home_net`, on the record read as the
  giganto-client record Giganto stores.
- `matched_fields` comes from this crate's evaluator. It contains every
  field the Hog matcher names and may contain more.
- `prefix_bytes` is 65536, and every value is shorter, so `truncated` is
  always false. The hand-authored cases cover truncated values.

The generator uses rulec at tag `0.4.1` with its `endpoint` feature,
giganto-client at tag `0.38.0`, and the senta-protocol of the same
checkout. It writes nothing when a rule is dropped in conversion, when the
two sides match different rules, when the Hog matcher names a field the
evaluator does not, or when a field a rule reads has different values in
the two forms of the record.

Building it compiles vectorscan (C++), which needs CMake, a C++ compiler
and the Boost headers (`libboost-dev` on Debian and Ubuntu, `boost` in
Homebrew). To make the cases again, and then this file:

```sh
cargo run --manifest-path tools/rulec-vectors/Cargo.toml -- write
cargo test --all-features --test test_vectors -- --ignored regenerate_vectors
```

The first command also writes the list below. Each entry gives the start
of the case names, which the name of the record completes, then the input
rules, `tools/rulec-vectors/inputs/rules/<name>.yml`, and the input
records, in `tools/rulec-vectors/inputs/cases/`.

<!-- BEGIN rulec inputs -->

- `rulec_sysmon_process_create_*`: rule `sysmon_process_create`; records
  `match`, `no_match`.
- `rulec_sysmon_file_create_time_*`: rule `sysmon_file_create_time`; records
  `match`, `no_match`.
- `rulec_sysmon_network_connect_*`: rule `sysmon_network_connect`; records
  `match`, `no_match`.
- `rulec_sysmon_service_state_change_*`: rule `sysmon_service_state_change`;
  records `match`, `no_match`.
- `rulec_sysmon_process_terminate_*`: rule `sysmon_process_terminate`;
  records `match`, `no_match`.
- `rulec_sysmon_driver_load_*`: rule `sysmon_driver_load`; records `match`,
  `no_match`.
- `rulec_sysmon_image_load_*`: rule `sysmon_image_load`; records `match`,
  `no_match`.
- `rulec_sysmon_create_remote_thread_*`: rule `sysmon_create_remote_thread`;
  records `match`, `no_match`.
- `rulec_sysmon_raw_access_read_*`: rule `sysmon_raw_access_read`; records
  `match`, `no_match`.
- `rulec_sysmon_process_access_*`: rule `sysmon_process_access`; records
  `match`, `no_match`.
- `rulec_sysmon_file_create_*`: rule `sysmon_file_create`; records `match`,
  `no_match`.
- `rulec_sysmon_registry_add_delete_*`: rule `sysmon_registry_add_delete`;
  records `match`, `no_match`.
- `rulec_sysmon_registry_value_set_*`: rule `sysmon_registry_value_set`;
  records `match`, `no_match`.
- `rulec_sysmon_registry_rename_*`: rule `sysmon_registry_rename`; records
  `match`, `no_match`.
- `rulec_sysmon_file_create_stream_hash_*`: rule
  `sysmon_file_create_stream_hash`; records `match`, `no_match`.
- `rulec_sysmon_config_change_*`: rule `sysmon_config_change`; records
  `match`, `no_match`.
- `rulec_sysmon_pipe_created_*`: rule `sysmon_pipe_created`; records
  `match`, `no_match`.
- `rulec_sysmon_dns_query_*`: rule `sysmon_dns_query`; records `match`,
  `no_match`.
- `rulec_sysmon_file_delete_*`: rule `sysmon_file_delete`; records `match`,
  `no_match`.
- `rulec_sysmon_process_tampering_*`: rule `sysmon_process_tampering`;
  records `match`, `no_match`.
- `rulec_sysmon_file_delete_detected_*`: rule `sysmon_file_delete_detected`;
  records `match`, `no_match`.
- `rulec_sysmon_error_report_*`: rule `sysmon_error_report`; records
  `match`, `no_match`.
- `rulec_windows_event_log_*`: rule `windows_event_log`; records `match`,
  `no_match`.
- `rulec_amsi_*`: rule `amsi`; records `match`, `no_match`.
- `rulec_journald_*`: rule `journald`; records `match`, `match_bytes`,
  `no_match`.
- `rulec_auditd_*`: rule `auditd`; records `match`, `no_match`.
- `rulec_ps_script_*`: rules `ps_script_event_log`, `ps_script_amsi`;
  records `event_log_match`, `event_log_no_match`, `amsi_match`,
  `amsi_no_match`.
- `rulec_os_process_create_*`: rules `os_windows_process_create`,
  `os_linux_process_create`; records `windows`, `linux`, `windows_no_match`,
  `linux_no_match`.
- `rulec_os_network_connect_*`: rules `os_windows_network_connect`,
  `os_linux_network_connect`; records `windows`, `linux`,
  `windows_no_match`, `linux_no_match`.
- `rulec_os_other_*`: rule `os_windows_file_create`; records `windows`,
  `windows_no_match`, `linux`.
- `rulec_integer_equals_*`: rule `integer_equals`; records `match`,
  `no_match`.
- `rulec_string_equals_*`: rule `string_equals`; records `match`,
  `no_match`.
- `rulec_empty_value_*`: rule `empty_value`; records `match`, `no_match`.
- `rulec_endswith_*`: rule `endswith`; records `match`, `no_match`.
- `rulec_contains_*`: rule `contains`; records `match`, `no_match`.
- `rulec_startswith_*`: rule `startswith`; records `match`, `no_match`.
- `rulec_cased_*`: rule `cased`; records `match`, `no_match`.
- `rulec_regex_ignore_case_*`: rule `regex_ignore_case`; records `match`,
  `no_match`.
- `rulec_regex_cased_*`: rule `regex_cased`; records `match`, `no_match`.
- `rulec_regex_dollar_*`: rule `regex_dollar`; records `match`,
  `match_at_end`, `no_match`.
- `rulec_encoded_base64offset_*`: rule `encoded_base64offset`; records
  `match`, `no_match`.
- `rulec_encoded_windash_*`: rule `encoded_windash`; records `match`,
  `match_en_dash`, `no_match`.
- `rulec_encoded_wide_*`: rule `encoded_wide`; records `match`, `no_match`.
- `rulec_all_values_*`: rule `all_values`; records `match`, `no_match`.
- `rulec_null_*`: rule `null`; records `match`, `no_match`.
- `rulec_exists_*`: rules `exists_true`, `exists_false`; records `present`,
  `present_empty`, `missing`.
- `rulec_len_equals_*`: rule `len_equals`; records `match`, `no_match`.
- `rulec_len_compare_*`: rules `len_gt`, `len_gte`, `len_lt`, `len_lte`;
  records `below`, `at`, `above`.
- `rulec_fieldref_*`: rule `fieldref`; records `match`, `no_match`.
- `rulec_fieldref_cased_*`: rule `fieldref_cased`; records `match`,
  `no_match`.
- `rulec_cidr_*`: rule `cidr`; records `match`, `match_ipv6`,
  `match_mapped`, `no_match`.
- `rulec_cidr_text_*`: rule `cidr_text`; records `match`, `no_match`.
- `rulec_number_compare_*`: rules `number_gt`, `number_gte`, `number_lt`,
  `number_lte`; records `below`, `at`, `above`.
- `rulec_neq_*`: rule `neq`; records `match`, `no_match`.
- `rulec_wildcard_*`: rule `wildcard`; records `match`, `no_match`.
- `rulec_wildcard_anchored_*`: rule `wildcard_anchored`; records `match`,
  `no_match`.
- `rulec_several_values_*`: rule `several_values`; records `match`,
  `no_match`.
- `rulec_one_of_*`: rule `one_of`; records `match`, `match_both`,
  `no_match`.
- `rulec_all_of_*`: rule `all_of`; records `match`, `no_match`.
- `rulec_not_*`: rule `not`; records `match`, `no_match`.
- `rulec_not_only_*`: rule `not_only`; records `match`, `no_match`.
- `rulec_nested_*`: rule `nested`; records `match`, `no_match`.
- `rulec_never_*`: rule `never`; records `match`, `no_match`.
- `rulec_several_rules_*`: rules `several_rules_image`,
  `several_rules_redirect`, `several_rules_parent`; records `all_match`,
  `two_match`, `none_match`.

<!-- END rulec inputs -->
