# Generator of the rulec-made evaluation cases

Makes `tests/test_vectors/rulec_cases.json`, the cases of
`tests/vectors/rule_evaluation.json` whose names start with `rulec_`. Their
rules are converted by rulec's endpoint target, as real packs are, and their
expected matches are those of the Hog matcher the server side uses.

It is a package of its own because rulec needs vectorscan (C++), which
senta-protocol must not depend on, not even for its tests. The crate's own
tests read the committed output and need neither rulec nor this package.

## Running

```sh
cargo run --manifest-path tools/rulec-vectors/Cargo.toml -- write
cargo test --all-features --test test_vectors -- --ignored regenerate_vectors
```

The first command writes the cases and the list of inputs in this file and
in `tests/vectors/README.md`. The second writes `rule_evaluation.json` with
them. `check` in place of `write` writes nothing and fails when a committed
file differs from what the generator makes; CI runs that.

The build needs CMake, a C++ compiler and the Boost headers for vectorscan:
`libboost-dev` on Debian and Ubuntu, `boost` in Homebrew. The program reads
only files of this checkout and does not access the network.

## Dependencies

| Crate | Version |
| --- | --- |
| rulec | git tag `0.4.1`, feature `endpoint` |
| giganto-client | git tag `0.38.0`, the one rulec uses |
| senta-protocol | this checkout, for rulec too |

rulec asks for a released senta-protocol. The `[patch]` in `Cargo.toml`
gives it this checkout instead, so the pack types are one and a change to
the evaluator or the field view is what the generator checks. When rulec
does not build with this checkout, the generator does not build.

`Cargo.lock` is committed, but CI does not pass `--locked`: it holds the
version of senta-protocol, which a release raises.

## What a case holds

- The pack: the rules of a group, converted by `rulec::endpoint::convert`.
- The matched rules: those `rulec::Matcher::matches` gives for the record,
  with an empty `home_net`. `src/giganto.rs` reads the record as the
  giganto-client record Giganto stores.
- The matched fields: those of this crate's evaluator.
- `truncated`: false. The prefix limit is 65,536 bytes and every value is
  shorter.

The generator fails, without writing anything, and names the rule, the
record and the values of both sides, when:

- rulec drops an input rule;
- the evaluator and the Hog matcher match different rules;
- the Hog matcher names a field that is not among the evaluator's;
- a field that a pack rule reads has other values in the giganto-client
  record than in the field view of the senta record;
- a match rests on a value that was cut.

## Inputs

- `inputs/rules/<name>.yml`: one converted Clumit Sigma rule, for one kind,
  as `rulec::read_rules` reads it. The rules are written for these vectors
  and are not copies of SigmaHQ rules.
- `inputs/cases/<topic>.json`: groups of rules and of the records judged
  against the pack of those rules. A Sysmon record gives the `fields` of
  its event in Windows notation; another gives its `body`, with a byte
  string written as `{"$hex": "00ff"}`. Each record is one case,
  `rulec_<group>_<record>`.

Put no data of a real customer or host, and no secret, in them. Every rule
needs a record it matches and another of the same kind and OS it does not;
the tests check this, and that every kind and condition form is covered.

The groups, by the start of their case names:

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
