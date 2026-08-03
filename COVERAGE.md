# AI-StackAir Code Coverage Report
**Generated**: 2026-08-03T22:30:00+02:00
**Tool**: `cargo-llvm-cov` (LLVM Source-Based Code Coverage)
**Target Crate**: `aero-stack` (`crates/aero-stack/src/`)

---

## Executive Summary

| Metric | Total | Executed / Covered | Coverage % |
|---|---|---|---|
| **Regions** | 2,988 | 2,707 | **90.60%** |
| **Functions** | 157 | 140 | **89.17%** |
| **Lines** | 1,861 | 1,648 | **88.55%** |

---

## Module-by-Module Code Coverage Breakdown

| Source File | Executed Lines | Total Lines | Line Coverage % | Executed Functions | Total Functions | Function Coverage % | Status |
|---|---|---|---|---|---|---|---|
| [`checksum.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/checksum.rs) | 49 | 50 | **98.00%** | 4 | 4 | **100.00%** | ✅ PASSED |
| [`llc.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/llc.rs) | 135 | 137 | **98.54%** | 13 | 13 | **100.00%** | ✅ PASSED |
| [`hicuts.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/hicuts.rs) | 186 | 196 | **94.90%** | 17 | 17 | **100.00%** | ✅ PASSED |
| [`esis.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/esis.rs) | 138 | 148 | **93.24%** | 8 | 8 | **100.00%** | ✅ PASSED |
| [`error.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/error.rs) | 33 | 33 | **100.00%** | 2 | 2 | **100.00%** | ✅ PASSED |
| [`clnp.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/clnp.rs) | 305 | 339 | **89.97%** | 24 | 28 | **85.71%** | ✅ PASSED |
| [`cotp.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/cotp.rs) | 287 | 337 | **85.16%** | 22 | 24 | **91.67%** | ✅ PASSED |
| [`filter.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/filter.rs) | 515 | 621 | **82.93%** | 50 | 61 | **81.97%** | ✅ PASSED |

---

## Test Suite Execution Details

### 1. `aero-stack` Core Unit Tests (24 Passing)
- `checksum::tests::test_fletcher16_calculation_and_verification`
- `llc::tests::test_llc_parse_iso_clns`
- `llc::tests::test_llc_builder_roundtrip`
- `llc::tests::test_llc_iframe_and_sframe_parsing`
- `llc::tests::test_llc_snap_extension_builder_and_parse`
- `llc::tests::test_llc_buffer_too_short`
- `clnp::tests::test_clnp_builder_and_options_parsing`
- `clnp::tests::test_clnp_all_options_variants_and_builder`
- `cotp::tests::test_cotp_cr_builder_and_options_parsing`
- `cotp::tests::test_cotp_cc_dr_dc_dt_builders_and_options`
- `esis::tests::test_esis_esh_builder_and_parse`
- `esis::tests::test_esis_ish_and_rd_builders_and_parse`
- `error::tests::test_error_display_formatting_all_variants`
- `hicuts::tests::test_hicuts_default_deny`
- `hicuts::tests::test_hicuts_allow_rule`
- `hicuts::tests::test_hicuts_range_methods_and_deep_tree_split`
- `filter::tests::test_soc_logging_and_rate_limiting`
- `filter::tests::test_clnp_option_authorization_filtering`
- `filter::tests::test_cotp_option_authorization_filtering`
- `filter::tests::test_default_deny_clnp_sp_policy`
- `filter::tests::test_default_require_atn_security_policy`
- `filter::tests::test_atomic_flip_flop_double_buffering`
- `filter::tests::test_multiple_allowed_pdu_types_configuration`
- `filter::tests::test_dynamic_add_remove_set_rules_and_builder_configs`

### 2. Integration & Defensive Test Suites (22 Passing)
- `code_coverage_tests::test_coverage_checksum_edge_cases`
- `code_coverage_tests::test_coverage_llc_frame_methods_and_errors`
- `code_coverage_tests::test_coverage_clnp_parser_error_cases`
- `code_coverage_tests::test_coverage_clnp_flow_reassembly_and_flags`
- `code_coverage_tests::test_coverage_cotp_parser_error_cases_and_options`
- `code_coverage_tests::test_coverage_esis_parser_error_cases`
- `code_coverage_tests::test_coverage_soc_logging_formatting_and_snapshot`
- `teardrop_attack_tests::test_teardrop_clnp_overlapping_offsets_denied`
- `teardrop_attack_tests::test_stateful_reassembly_overlapping_fragments_denied`
- `teardrop_attack_tests::test_rfc1858_first_fragment_min_header_requirement_denied`
- `teardrop_attack_tests::test_rfc1858_non_zero_offset_l4_overwrite_prohibited`
- `teardrop_attack_tests::test_teardrop_cotp_length_indicator_overflow_denied`
- `teardrop_attack_tests::test_teardrop_cotp_option_tlv_overflow_denied`
- `teardrop_attack_tests::test_teardrop_clnp_integer_overflow_boundary_denied`
- `teardrop_attack_tests::test_teardrop_clnp_segment_len_smaller_than_header_len_denied`
- `teardrop_attack_tests::test_teardrop_esis_address_length_overflow_denied`
- `teardrop_attack_tests::test_teardrop_full_pipeline_malformed_packets_denied`
- `flood_attack_tests::test_l2_llc_flood_attack_sustains_50mbps`
- `flood_attack_tests::test_l3_clnp_flood_attack_sustains_50mbps`
- `flood_attack_tests::test_l3_esis_flood_attack_sustains_50mbps`
- `flood_attack_tests::test_l4_cotp_flood_attack_sustains_50mbps`
- `flood_attack_tests::test_full_pipeline_encapsulated_flood_attack_sustains_50mbps`

---

## Artifacts & LCOV Files
- LCOV Data File: [`lcov.info`](file:///Users/jean-baptiste/AI-StackAir/lcov.info)
