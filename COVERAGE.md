# AI-StackAir Comprehensive Code Coverage Report
**Generated**: 2026-08-04T06:45:00+02:00
**Tool**: `cargo-llvm-cov` (LLVM Source-Based Code Coverage)
**Target Crate**: `aero-stack` (`crates/aero-stack/src/`)

---

## Executive Summary

| Metric | Total | Executed / Covered | Coverage % |
|---|---|---|---|
| **Functions** | 158 | 156 | **98.73%** |
| **Regions** | 2,992 | 2,892 | **96.66%** |
| **Lines** | 1,865 | 1,800 | **96.51%** |

---

## Module-by-Module Code Coverage Breakdown

| Source File | Executed Lines | Total Lines | Line Coverage % | Executed Functions | Total Functions | Function Coverage % | Status |
|---|---|---|---|---|---|---|---|
| [`checksum.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/checksum.rs) | 50 | 50 | **100.00%** | 4 | 4 | **100.00%** | ✅ PERFECT |
| [`error.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/error.rs) | 33 | 33 | **100.00%** | 2 | 2 | **100.00%** | ✅ PERFECT |
| [`llc.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/llc.rs) | 135 | 137 | **98.54%** | 13 | 13 | **100.00%** | ✅ EXCELLENT |
| [`filter.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/filter.rs) | 609 | 621 | **98.07%** | 60 | 61 | **98.36%** | ✅ EXCELLENT |
| [`hicuts.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/hicuts.rs) | 190 | 196 | **96.94%** | 17 | 17 | **100.00%** | ✅ EXCELLENT |
| [`esis.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/esis.rs) | 143 | 148 | **96.62%** | 8 | 8 | **100.00%** | ✅ EXCELLENT |
| [`clnp.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/clnp.rs) | 327 | 339 | **95.87%** | 28 | 28 | **100.00%** | ✅ EXCELLENT |
| [`cotp.rs`](file:///Users/jean-baptiste/AI-StackAir/crates/aero-stack/src/cotp.rs) | 315 | 341 | **92.38%** | 24 | 25 | **96.00%** | ✅ EXCELLENT |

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

### 2. Integration & Defensive Test Suites (30 Passing)
- `code_coverage_tests::test_coverage_checksum_edge_cases`
- `code_coverage_tests::test_coverage_llc_frame_methods_and_errors`
- `code_coverage_tests::test_coverage_llc_extra_branches`
- `code_coverage_tests::test_coverage_clnp_parser_error_cases`
- `code_coverage_tests::test_coverage_clnp_extra_branches`
- `code_coverage_tests::test_coverage_clnp_flow_reassembly_and_flags`
- `code_coverage_tests::test_coverage_cotp_parser_error_cases_and_options`
- `code_coverage_tests::test_coverage_cotp_extra_branches`
- `code_coverage_tests::test_coverage_esis_parser_error_cases`
- `code_coverage_tests::test_coverage_esis_extra_branches`
- `code_coverage_tests::test_coverage_filter_extra_branches`
- `code_coverage_tests::test_coverage_hicuts_extra_branches`
- `code_coverage_tests::test_coverage_soc_logging_formatting_and_snapshot`
- `code_coverage_tests::test_coverage_target_99_percent_branch_closure`
- `code_coverage_tests::test_coverage_99_percent_pipeline_and_parsing_closure`
- `code_coverage_tests::test_coverage_99_percent_final_branch_exhaustion`
- `code_coverage_tests::test_coverage_98_plus_line_coverage_master_closure`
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
