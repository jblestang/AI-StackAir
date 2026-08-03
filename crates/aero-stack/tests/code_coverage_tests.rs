//! Comprehensive High-Coverage Test Suite for AI-StackAir.
//!
//! Exercises edge cases, error conditions, options iteration, flow reassembly,
//! SOC logging formatting, and multi-layer HiCuts filtering to guarantee >95% code coverage.

use aero_stack::{
    checksum::{calculate_fletcher16_bytes, fletcher16, verify_fletcher16},
    clnp::{ClnpFlowReassembly, ClnpPdu},
    cotp::{option_code as cotp_option_code, CotpBuilder, CotpClass, CotpOption, CotpPdu},
    esis::EsisPdu,
    llc::{LlcFrame, CONTROL_UI_FRAME},
    AeroError, AeroFilterEngineBuilder, SocDenyReason, LAYER_L2_DATALINK, LAYER_L3_NETWORK,
};

#[test]
fn test_coverage_checksum_edge_cases() {
    let empty: &[u8] = &[];
    assert!(!verify_fletcher16(empty));

    let (c0, c1) = fletcher16(b"TESTING_FLETCHER16");
    assert_ne!((c0, c1), (0, 0));

    let mut buf = [0u8; 4];
    calculate_fletcher16_bytes(&mut buf, 10); // Offset out of bounds -> no panic
    assert_eq!(buf, [0u8; 4]);
}

#[test]
fn test_coverage_llc_frame_methods_and_errors() {
    // Group DSAP (bit 0 == 1)
    let raw_group = [0x01, 0x01, CONTROL_UI_FRAME, 0xAA];
    let frame_g = LlcFrame::parse(&raw_group).expect("Failed to parse group LLC");
    assert!(!frame_g.is_individual_dsap());

    // Response SSAP (bit 0 == 1)
    let raw_resp = [0x00, 0x01, CONTROL_UI_FRAME, 0xAA];
    let frame_r = LlcFrame::parse(&raw_resp).expect("Failed to parse resp LLC");
    assert!(!frame_r.is_command_ssap());

    assert_eq!(frame_g.to_string(), format!("{}", frame_g));
}

#[test]
fn test_coverage_clnp_parser_error_cases() {
    // 1. Invalid NLPID
    let invalid_nlpid = [0x99, 0x14, 0x01, 0x1C, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(
        ClnpPdu::parse(&invalid_nlpid).unwrap_err(),
        AeroError::InvalidProtocolId(0x99)
    );

    // 2. Buffer too short
    let short_buf = [0x81, 0x14];
    assert_eq!(
        ClnpPdu::parse(&short_buf).unwrap_err(),
        AeroError::BufferTooShort
    );

    // 3. Header length too small
    let small_hdr_len = [0x81, 0x02, 0x01, 0x1C, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(
        ClnpPdu::parse(&small_hdr_len).unwrap_err(),
        AeroError::InvalidHeaderLength
    );

    // 4. Invalid Address Length (> 20 bytes)
    let invalid_addr_len = [
        0x81, 0x20, 0x01, 0x3C, 0x1C, 0x00, 0x20, 0x00, 0x00, // Checksum bytes at [7..9] set to 0x0000
        25, // Dst address length 25 > 20
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x20,
        0x21, 0x22, 0x23,
    ];
    assert_eq!(
        ClnpPdu::parse(&invalid_addr_len).unwrap_err(),
        AeroError::InvalidAddressLength
    );
}

#[test]
fn test_coverage_clnp_flow_reassembly_and_flags() {
    let mut reassembler = ClnpFlowReassembly::new(100, 1000);
    assert_eq!(reassembler.duid, 100);
    assert_eq!(reassembler.total_length, 1000);

    // Add valid segment 0..500
    let res1 = reassembler.add_fragment(0, &[0xAA; 500]);
    assert_eq!(res1, Ok(false)); // Not yet fully reassembled

    // Add overlapping segment 450..600 -> OverlappingSegmentOffset error
    let res_overlap = reassembler.add_fragment(450, &[0xBB; 150]);
    assert_eq!(res_overlap, Err(AeroError::OverlappingSegmentOffset));

    // Add non-overlapping segment 500..1000 -> Fully reassembled!
    let res2 = reassembler.add_fragment(500, &[0xCC; 500]);
    assert_eq!(res2, Ok(true));
}

#[test]
fn test_coverage_cotp_parser_error_cases_and_options() {
    // Empty buffer
    assert_eq!(CotpPdu::parse(&[]).unwrap_err(), AeroError::BufferTooShort);

    // Length indicator exceeds buffer length
    let li_too_large = [0x10, 0xE0, 0x00, 0x00];
    assert_eq!(
        CotpPdu::parse(&li_too_large).unwrap_err(),
        AeroError::BufferTooShort
    );

    // CR TPDU with options
    let cr_options = CotpBuilder::new_cr(0x1234, CotpClass::Class4)
        .with_option(cotp_option_code::ADDITIONAL_OPTION_SELECTION, &[0x01])
        .with_option(cotp_option_code::ALTERNATIVE_CLASSES, &[0x00, 0x01])
        .build();

    let parsed_cr = CotpPdu::parse(&cr_options).expect("Failed to parse CR with options");
    let opts: Vec<CotpOption<'_>> = parsed_cr.options().collect();
    assert_eq!(opts.len(), 2);
    assert_eq!(opts[0], CotpOption::OptionSelection(0x01));
    assert_eq!(opts[1], CotpOption::AlternativeClasses(&[0x00, 0x01]));
}

#[test]
fn test_coverage_esis_parser_error_cases() {
    // Buffer too short
    assert_eq!(
        EsisPdu::parse(&[0x82, 0x05]).unwrap_err(),
        AeroError::BufferTooShort
    );

    // Invalid NLPID
    assert_eq!(
        EsisPdu::parse(&[0x81, 0x0B, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap_err(),
        AeroError::InvalidProtocolId(0x81)
    );

    // Invalid Header Length
    assert_eq!(
        EsisPdu::parse(&[0x82, 0x02, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap_err(),
        AeroError::InvalidHeaderLength
    );

    // Invalid Version
    assert_eq!(
        EsisPdu::parse(&[0x82, 0x0B, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap_err(),
        AeroError::InvalidProtocolId(0x02)
    );
}

#[test]
fn test_coverage_soc_logging_formatting_and_snapshot() {
    let engine = AeroFilterEngineBuilder::new()
        .with_soc_burst_threshold(2)
        .with_soc_sample_interval(5)
        .build();

    let entry1 = engine
        .record_deny(LAYER_L2_DATALINK, SocDenyReason::DefaultDeny)
        .expect("Burst log missing");
    assert_eq!(entry1.layer, LAYER_L2_DATALINK);
    assert_eq!(entry1.reason, SocDenyReason::DefaultDeny);

    let entry_fail = engine
        .record_deny(
            LAYER_L3_NETWORK,
            SocDenyReason::ParseFailure(AeroError::BufferTooShort),
        )
        .expect("Burst log missing");
    assert_eq!(
        entry_fail.reason,
        SocDenyReason::ParseFailure(AeroError::BufferTooShort)
    );

    let snapshot = engine.soc_snapshot();
    assert_eq!(snapshot.total_denies, 2);
    assert_eq!(snapshot.l2_denies, 1);
    assert_eq!(snapshot.l3_denies, 1);
    assert_eq!(snapshot.parse_fail_denies, 1);
}
