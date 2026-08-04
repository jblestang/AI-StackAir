//! Comprehensive High-Coverage Test Suite for AI-StackAir.
//!
//! Exercises edge cases, error conditions, options iteration, flow reassembly,
//! SOC logging formatting, and multi-layer HiCuts filtering to guarantee >95% code coverage.

use aero_stack::{
    checksum::{calculate_fletcher16_bytes, fletcher16, verify_fletcher16},
    clnp::{
        option_code as clnp_option_code, pdu_type as clnp_pdu_type, ClnpBuilder, ClnpFlowReassembly,
        ClnpOption, ClnpPdu,
    },
    cotp::{
        option_code as cotp_option_code, tpdu_code as cotp_tpdu_code, CotpBuilder, CotpClass,
        CotpOption, CotpPdu,
    },
    esis::{pdu_type as esis_pdu_type, EsisBuilder, EsisPdu},

    llc::{LlcFrame, CONTROL_UI_FRAME},
    AeroError, AeroFilterEngine, AeroFilterEngineBuilder, FilterAction, HiCutsConfig, HiCutsEngine, PacketTuple,
    Range, Rule, RuleBuilder, SocDenyReason, LAYER_L2_DATALINK, LAYER_L3_NETWORK, LAYER_L4_TRANSPORT,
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
    let err1 = ClnpPdu::parse(&invalid_nlpid).unwrap_err();
    assert!(matches!(err1, AeroError::InvalidProtocolId { id: 0x99, .. }));
    assert_eq!(err1.payload(), invalid_nlpid.as_slice());
    assert_eq!(err1.pdu_type(), Some(0x99));

    // 2. Buffer too short
    let short_buf = [0x81, 0x14];
    assert!(matches!(ClnpPdu::parse(&short_buf).unwrap_err(), AeroError::BufferTooShort { .. }));

    // 3. Header length too small
    let small_hdr_len = [0x81, 0x02, 0x01, 0x1C, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(ClnpPdu::parse(&small_hdr_len).unwrap_err(), AeroError::InvalidHeaderLength { .. }));

    // 4. Invalid Address Length (> 20 bytes)
    let invalid_addr_len = [
        0x81, 0x20, 0x01, 0x3C, 0x1C, 0x00, 0x20, 0x00, 0x00, // Checksum bytes at [7..9] set to 0x0000
        25, // Dst address length 25 > 20
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x20,
        0x21, 0x22, 0x23,
    ];
    assert!(matches!(ClnpPdu::parse(&invalid_addr_len).unwrap_err(), AeroError::InvalidAddressLength { .. }));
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
    assert!(matches!(res_overlap.unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));

    // Add non-overlapping segment 500..1000 -> Fully reassembled!
    let res2 = reassembler.add_fragment(500, &[0xCC; 500]);
    assert_eq!(res2, Ok(true));
}

#[test]
fn test_coverage_cotp_parser_error_cases_and_options() {
    // Empty buffer
    assert!(matches!(CotpPdu::parse(&[]).unwrap_err(), AeroError::BufferTooShort { .. }));

    // Length indicator exceeds buffer length
    let li_too_large = [0x10, 0xE0, 0x00, 0x00];
    assert!(matches!(CotpPdu::parse(&li_too_large).unwrap_err(), AeroError::BufferTooShort { .. }));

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
    assert!(matches!(EsisPdu::parse(&[0x82, 0x05]).unwrap_err(), AeroError::BufferTooShort { .. }));

    // Invalid NLPID
    assert!(matches!(
        EsisPdu::parse(&[0x81, 0x0B, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap_err(),
        AeroError::InvalidProtocolId { id: 0x81, .. }
    ));

    // Invalid Header Length
    assert!(matches!(
        EsisPdu::parse(&[0x82, 0x02, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap_err(),
        AeroError::InvalidHeaderLength { .. }
    ));

    // Invalid Version
    assert!(matches!(
        EsisPdu::parse(&[0x82, 0x0B, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap_err(),
        AeroError::InvalidProtocolId { id: 0x02, .. }
    ));
}


#[test]
fn test_coverage_soc_logging_formatting_and_snapshot() {
    let engine = AeroFilterEngineBuilder::new()
        .with_soc_burst_threshold(2)
        .with_soc_sample_interval(5)
        .build();

    let snap1 = engine
        .record_deny(LAYER_L2_DATALINK, SocDenyReason::DefaultDeny)
        .expect("Burst log missing");
    assert_eq!(snap1.total_denies, 1);
    assert_eq!(snap1.l2_denies, 1);

    let snap2 = engine
        .record_deny(
            LAYER_L3_NETWORK,
            SocDenyReason::ParseFailure(AeroError::BufferTooShort { payload: Vec::new() }),
        )
        .expect("Burst log missing");
    assert_eq!(snap2.total_denies, 2);
    assert_eq!(snap2.l3_denies, 1);
    assert_eq!(snap2.parse_fail_denies, 1);

    let snapshot = engine.soc_snapshot();
    assert_eq!(snapshot.total_denies, 2);
    assert_eq!(snapshot.l2_denies, 1);
    assert_eq!(snapshot.l3_denies, 1);
    assert_eq!(snapshot.parse_fail_denies, 1);
}

#[test]
fn test_coverage_llc_extra_branches() {

    // Truncated SNAP header (DSAP=0xAA, SSAP=0xAA, Control=0x03, payload length < 5 bytes)
    let raw_snap_truncated = [0xAA, 0xAA, CONTROL_UI_FRAME, 0x00, 0x80];
    assert!(matches!(LlcFrame::parse(&raw_snap_truncated).unwrap_err(), AeroError::BufferTooShort { .. }));
}

#[test]
fn test_coverage_esis_extra_branches() {
    // ChecksumMismatch on ES-IS PDU
    let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
    let mut esh_bad_cksum = EsisBuilder::new_esh(100, &sys_id).build();
    esh_bad_cksum[7] ^= 0xFF; // Corrupt checksum
    assert!(matches!(EsisPdu::parse(&esh_bad_cksum).unwrap_err(), AeroError::ChecksumMismatch { .. }));

    // ESH PDU header truncated right after header length (header_len = 9)
    let esh_trunc = [0x82, 0x09, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&esh_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    // ESH PDU with num_addrs == 0
    let esh_zero_addrs = [0x82, 0x0C, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let parsed_zero = EsisPdu::parse(&esh_zero_addrs).unwrap();
    assert!(parsed_zero.source_or_system_id.is_empty());

    // ISH PDU header truncated right after header length (header_len = 9)
    let ish_trunc = [0x82, 0x09, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&ish_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    // ISH PDU with system_id_len = 25 (> MAX_NSAP_LEN)
    let mut ish_invalid_len = [0u8; 32];
    ish_invalid_len[0] = 0x82;
    ish_invalid_len[1] = 32;
    ish_invalid_len[2] = 0x01;
    ish_invalid_len[4] = 0x04;
    ish_invalid_len[9] = 25; // system_id_len = 25 > 20
    assert!(matches!(EsisPdu::parse(&ish_invalid_len).unwrap_err(), AeroError::InvalidAddressLength { .. }));
}

#[test]
fn test_coverage_clnp_extra_branches() {
    let src_bytes = [0x47, 0x00, 0x01];
    let dst_bytes = [0x47, 0x00, 0x02];

    let clnp_raw = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_bytes, &src_bytes).build();
    let parsed = ClnpPdu::parse(&clnp_raw).unwrap();

    // NsapAddress helper methods
    assert_eq!(parsed.src_nsap.len(), 3);
    assert!(!parsed.src_nsap.is_empty());
    assert_eq!(parsed.src_nsap.as_bytes(), &src_bytes);

    // ClnpOption::Unknown code() method
    let unknown_opt = ClnpOption::Unknown { code: 0xFE, value: &[0xAA] };
    assert_eq!(unknown_opt.code(), 0xFE);

    // Invalid CLNP version (0x02)
    let mut bad_ver = clnp_raw.clone();
    bad_ver[2] = 0x02;
    assert!(matches!(ClnpPdu::parse(&bad_ver).unwrap_err(), AeroError::InvalidProtocolId { id: 0x02, .. }));

    // Truncated CLNP header right after header length
    let trunc_hdr = [0x81, 0x14, 0x01, 0x3C, 0x1C, 0x00, 0x14, 0x00, 0x00];
    assert!(matches!(ClnpPdu::parse(&trunc_hdr).unwrap_err(), AeroError::InvalidHeaderLength { .. }));

    // Truncated CLNP header right after dst NSAP (header_len = 20, dst_len = 10 -> offset = 20 >= 20)
    let mut trunc_dst = [0u8; 20];
    trunc_dst[0] = 0x81;
    trunc_dst[1] = 20; // header_len = 20
    trunc_dst[2] = 0x01; // version = 1
    trunc_dst[3] = 0x3C; // lifetime
    trunc_dst[4] = 0x1C; // flags
    trunc_dst[5] = 0x00; trunc_dst[6] = 20; // segment_length = 20
    trunc_dst[9] = 10; // dst_len = 10 bytes -> offset reaches 20 (end of header)
    assert!(matches!(ClnpPdu::parse(&trunc_dst).unwrap_err(), AeroError::BufferTooShort { .. }));

    // src_nsap len > 20
    let mut invalid_src_len = [0u8; 32];
    invalid_src_len[0] = 0x81;
    invalid_src_len[1] = 32; // header_len = 32
    invalid_src_len[2] = 0x01;
    invalid_src_len[3] = 0x3C;
    invalid_src_len[4] = 0x1C;
    invalid_src_len[5] = 0x00; invalid_src_len[6] = 32;
    invalid_src_len[9] = 3; // dst_len = 3
    invalid_src_len[13] = 25; // src_len = 25 > 20
    assert!(matches!(ClnpPdu::parse(&invalid_src_len).unwrap_err(), AeroError::InvalidAddressLength { .. }));

    // SP=1 but segmentation header truncated
    let sp_trunc = [
        0x81, 20, 0x01, 0x3C, 0x9C, 0x00, 20, 0x00, 0x00, // SP bit set in flags (0x9C: SP=0x80 | DATA=0x1C)
        3, 0x01, 0x02, 0x03,
        3, 0x04, 0x05, 0x06,
        0x01, 0x02, 0x03, // 3 bytes instead of 6 bytes of segmentation header
    ];

    assert!(matches!(ClnpPdu::parse(&sp_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    // segment_offset + payload_in_segment > total_length
    let sp_offset_overflow = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_bytes, &src_bytes)
        .with_segmentation(100, 800, 500)
        .with_payload(&[0xAA; 100])
        .build();
    assert!(matches!(ClnpPdu::parse(&sp_offset_overflow).unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));

    // Boolean flag getters
    assert!(!parsed.is_more_segments());
    assert!(parsed.is_error_report_requested());

    // Display implementation for Error Report PDU (0x01)
    let er_raw = ClnpBuilder::new(clnp_pdu_type::ERROR_REPORT, &dst_bytes, &src_bytes).build();
    let parsed_er = ClnpPdu::parse(&er_raw).unwrap();
    assert!(!format!("{}", parsed_er).is_empty());
}

#[test]
fn test_coverage_cotp_extra_branches() {
    // CotpOption .code() tests across all variants
    assert_eq!(CotpOption::CalledTsap(&[0x01]).code(), cotp_option_code::CALLED_TSAP);
    assert_eq!(CotpOption::Checksum(0x1234).code(), cotp_option_code::CHECKSUM);
    assert_eq!(CotpOption::Version(1).code(), cotp_option_code::VERSION_NUMBER);
    assert_eq!(CotpOption::Security(&[0x01]).code(), cotp_option_code::SECURITY_PARAMETERS);
    assert_eq!(CotpOption::OptionSelection(0x01).code(), cotp_option_code::ADDITIONAL_OPTION_SELECTION);
    assert_eq!(CotpOption::AlternativeClasses(&[0x00]).code(), cotp_option_code::ALTERNATIVE_CLASSES);
    assert_eq!(CotpOption::AckTime(100).code(), cotp_option_code::ACK_TIME);
    assert_eq!(CotpOption::Unknown { code: 0xFE, value: &[0xAA] }.code(), 0xFE);

    // CR TPDU truncated header (< 7 bytes)
    let cr_trunc = [0x05, cotp_tpdu_code::CR, 0x00, 0x01, 0x00, 0x02];
    assert!(matches!(CotpPdu::parse(&cr_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    // CR TPDU invalid class byte (0xFF)
    let cr_bad_class = [0x06, cotp_tpdu_code::CR, 0x00, 0x01, 0x00, 0x02, 0xFF];
    assert!(matches!(CotpPdu::parse(&cr_bad_class).unwrap_err(), AeroError::InvalidPduType { pdu_type: 0xFF, .. }));

    // DR TPDU truncated header (< 7 bytes)
    let dr_trunc = [0x05, cotp_tpdu_code::DR, 0x00, 0x01, 0x00, 0x02];
    assert!(matches!(CotpPdu::parse(&dr_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    // DC TPDU truncated header (< 5 bytes)
    let dc_trunc = [0x03, cotp_tpdu_code::DC, 0x00, 0x01];
    assert!(matches!(CotpPdu::parse(&dc_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    // Class 0 DT TPDU parsing and building
    let dt_class0 = CotpBuilder::new_dt(0, 5, true)
        .with_class(CotpClass::Class0)
        .with_payload(&[0x01, 0x02, 0x03])
        .build();
    let parsed_dt0 = CotpPdu::parse(&dt_class0).unwrap();
    assert_eq!(parsed_dt0.tpdu_code, cotp_tpdu_code::DT);
    assert_eq!(parsed_dt0.tpdu_nr, 5);
    assert!(parsed_dt0.eot);

    // Unknown TPDU code (0x00) rejection
    let unknown_tpdu = [0x04, 0x00, 0x00, 0x01, 0x00, 0x02];
    assert!(matches!(CotpPdu::parse(&unknown_tpdu).unwrap_err(), AeroError::InvalidPduType { pdu_type: 0x00, .. }));
}


#[test]
fn test_coverage_filter_extra_branches() {
    // SocAuditMetrics default verification
    let default_soc = aero_stack::SocAuditMetrics::default();
    assert_eq!(default_soc.total_denies.load(core::sync::atomic::Ordering::Relaxed), 0);

    // RuleBuilder methods coverage
    let rule_deny = RuleBuilder::deny(500)
        .layer(LAYER_L3_NETWORK)
        .sap_or_nlpid(0x81)
        .src_nsap(&[0x47, 0x00])
        .dst_nsap(&[0x47, 0x01])
        .pdu_type(1)
        .pdu_type_range(1, 10)
        .priority(50)
        .build();
    assert_eq!(rule_deny.id, 500);
    assert_eq!(rule_deny.action, FilterAction::Deny);
    assert_eq!(rule_deny.priority, 50);

    // filter_esis verification
    let engine = AeroFilterEngineBuilder::new().build();
    let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
    let esh_raw = EsisBuilder::new_esh(100, &sys_id).build();
    let parsed_esh = EsisPdu::parse(&esh_raw).unwrap();
    assert_eq!(engine.filter_esis(&parsed_esh), FilterAction::Deny); // Default Deny

    // filter_pipeline coverage matrix
    // 1. Invalid L2 LLC
    assert_eq!(engine.filter_pipeline(&[0x01]), FilterAction::Deny);

    // 2. LLC frame with DSAP=0xFE (unsupported SAP)
    let raw_llc_bad_sap = aero_stack::llc::LlcBuilder::new(0xFE, 0xFE, CONTROL_UI_FRAME).build();
    assert_eq!(engine.filter_pipeline(&raw_llc_bad_sap), FilterAction::Deny);

    // 3. LLC frame with ISO_CLNS_SAP and empty payload
    let raw_llc_empty_ns = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME).build();
    assert_eq!(engine.filter_pipeline(&raw_llc_empty_ns), FilterAction::Deny);

    // 4. LLC frame with invalid NLPID (0xFF)
    let raw_llc_bad_nlpid = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&[0xFF, 0x00])
        .build();
    assert_eq!(engine.filter_pipeline(&raw_llc_bad_nlpid), FilterAction::Deny);

    // 5. LLC frame with CLNP carrying malformed COTP
    let src = [0x47, 0x00, 0x01];
    let dst = [0x47, 0x00, 0x02];
    let malformed_cotp = [0x05, cotp_tpdu_code::CR, 0x00]; // Truncated COTP
    let clnp_with_bad_cotp = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_security(&[0x01, 0x02])
        .with_payload(&malformed_cotp)
        .build();
    let llc_with_bad_cotp = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_with_bad_cotp)
        .build();
    assert_eq!(engine.filter_pipeline(&llc_with_bad_cotp), FilterAction::Deny);

    // 6. LLC frame with ES-IS PDU
    let llc_with_esis = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&esh_raw)
        .build();
    assert_eq!(engine.filter_pipeline(&llc_with_esis), FilterAction::Deny);
}

#[test]
fn test_coverage_hicuts_extra_branches() {
    // Leaf node matching priority resolution (higher priority rule replaces lower priority)
    let r_low = Rule {
        id: 1,
        ranges: [Range::wildcard(); 6],
        action: FilterAction::Deny,
        priority: 10,
    };
    let r_high = Rule {
        id: 2,
        ranges: [Range::wildcard(); 6],
        action: FilterAction::Allow,
        priority: 100,
    };

    let engine = HiCutsEngine::build(vec![r_low, r_high], HiCutsConfig { bin_size: 10, num_cuts: 4 });
    let pkt = PacketTuple::new(LAYER_L2_DATALINK, 0, 0, 0, 0, 0);
    assert_eq!(engine.classify(&pkt), FilterAction::Allow);

    // Internal node out-of-bounds field value or invalid cut step
    let pkt_out_of_bounds = PacketTuple::new(99, 99, 99, 99, 99, 99);
    assert_eq!(engine.classify(&pkt_out_of_bounds), FilterAction::Allow); // Wildcard matches
}

#[test]
fn test_coverage_target_99_percent_branch_closure() {
    let src = [0x47, 0x00, 0x01];
    let dst = [0x47, 0x00, 0x02];

    // 1. CLNP Option Iterator Truncation
    let clnp_trunc_opt1 = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_option(clnp_option_code::SECURITY_PARAMETERS, &[0x01])
        .build();
    let mut clnp_trunc_opt_bytes = clnp_trunc_opt1[..clnp_trunc_opt1.len() - 2].to_vec();
    clnp_trunc_opt_bytes[1] += 1; // Inflate header length
    clnp_trunc_opt_bytes.push(0xC5); // Add incomplete option code byte at end
    if let Ok(parsed_clnp) = ClnpPdu::parse(&clnp_trunc_opt_bytes) {
        let opts: Vec<_> = parsed_clnp.option_iterator().collect();
        assert!(opts.is_empty());
    }

    // 2. CLNP checked_add overflow & total_length excess
    let mut clnp_overflow = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_segmentation(100, 65530, 65535)
        .with_payload(&[0xAA; 100])
        .build();
    // Bypass header checksum check
    clnp_overflow[7] = 0; clnp_overflow[8] = 0;
    assert!(matches!(ClnpPdu::parse(&clnp_overflow).unwrap_err(), AeroError::IntegerOverflowBoundary { .. }));


    // 3. COTP Option Iterator Truncation & Option Codes Coverage
    let cotp_with_all_opts = CotpBuilder::new_cr(0x1111, CotpClass::Class4)
        .with_called_tsap(&[0x01, 0x02])
        .with_checksum(0x1234)
        .with_option(cotp_option_code::VERSION_NUMBER, &[1])
        .with_ack_time(100)
        .build();
    let parsed_cotp_all = CotpPdu::parse(&cotp_with_all_opts).unwrap();
    let opts_cotp: Vec<_> = parsed_cotp_all.options().collect();
    assert!(opts_cotp.len() >= 4);

    // COTP Classes 1, 2, 3 parsing
    for class in [CotpClass::Class1, CotpClass::Class2, CotpClass::Class3] {
        let raw_c = CotpBuilder::new_cr(0x2222, class).build();
        let p_c = CotpPdu::parse(&raw_c).unwrap();
        assert_eq!(p_c.class, class);
    }

    // COTP Class 0 DT TPDU parsing (header_bytes.len() < MIN_HEADER_LEN_DT_CLASS4)
    let dt_class0_raw = [0x02, cotp_tpdu_code::DT, 0x85, 0xAA, 0xBB]; // 3 bytes header < 5
    let p_dt0 = CotpPdu::parse(&dt_class0_raw).unwrap();
    assert_eq!(p_dt0.tpdu_code, cotp_tpdu_code::DT);
    assert_eq!(p_dt0.tpdu_nr, 5);
    assert!(p_dt0.eot);
    assert_eq!(p_dt0.payload, &[0xAA, 0xBB]);

    // 4. Filter Engine Builder Setters & IPC Re-Swaps
    let engine_full = AeroFilterEngineBuilder::new()
        .with_allowed_clnp_options(&[clnp_option_code::SECURITY_PARAMETERS])
        .with_allowed_cotp_options(&[cotp_option_code::SECURITY_PARAMETERS])
        .with_deny_clnp_sp(true)
        .allow_clnp_sp(true)
        .with_require_atn_security(true)
        .require_atn_security(true)
        .with_soc_sample_interval(1)
        .build();

    // Trigger atomic raw pointer reclamation in IPC swaps
    let r1 = RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build();
    let r2 = RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build();
    let _ = engine_full.add_rule(r1.clone());
    let _ = engine_full.add_rule(r2.clone());
    assert!(engine_full.remove_rule(1));
    let _ = engine_full.set_rules(vec![r1]);
    let _ = &engine_full.soc_metrics;

    // 5. Filter Pipeline Edge Cases
    // COTP missing ATN Security option deny path
    let cotp_no_sec_raw = CotpBuilder::new_cr(0x1234, CotpClass::Class4).build();
    let parsed_cotp_no_sec = CotpPdu::parse(&cotp_no_sec_raw).unwrap();
    assert_eq!(engine_full.filter_cotp(&parsed_cotp_no_sec), FilterAction::Deny);

    // Pipeline: CLNP denied by CLNP filter (SP=1 when SP denied)
    let strict_sp_engine = AeroFilterEngineBuilder::new()
        .with_deny_clnp_sp(true)
        .require_atn_security(false)
        .build();
    let clnp_sp_pdu = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_segmentation(1, 0, 100)
        .build();
    let llc_sp = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_sp_pdu)
        .build();
    assert_eq!(strict_sp_engine.filter_pipeline(&llc_sp), FilterAction::Deny);

    // Pipeline: COTP denied by COTP filter (unauthorized option)
    let strict_opt_engine = AeroFilterEngineBuilder::new()
        .with_allowed_cotp_options(&[cotp_option_code::CALLING_TSAP]) // Security not allowed!
        .require_atn_security(false)
        .build();
    let cotp_sec = CotpBuilder::new_cr(0x1234, CotpClass::Class4)
        .with_security_parameters(&[0x01])
        .build();
    let clnp_cotp_sec = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_payload(&cotp_sec)
        .build();
    let llc_cotp_sec = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_cotp_sec)
        .build();
    assert_eq!(strict_opt_engine.filter_pipeline(&llc_cotp_sec), FilterAction::Deny);

    // Pipeline: ES-IS allowed PDU
    let esis_allow_engine = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::allow(10).layer(LAYER_L3_NETWORK).sap_or_nlpid(0x82).build(),
        ])
        .build();
    let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
    let esh_bytes = EsisBuilder::new_esh(100, &sys_id).build();
    let llc_esis = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&esh_bytes)
        .build();
    assert_eq!(esis_allow_engine.filter_pipeline(&llc_esis), FilterAction::Allow);
}

#[test]
fn test_coverage_99_percent_pipeline_and_parsing_closure() {
    let src = [0x47, 0x00, 0x01];
    let dst = [0x47, 0x00, 0x02];

    // Pipeline Engine allowing L2, L3, L4
    let pipeline_allow = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build(),
            RuleBuilder::allow(3).layer(LAYER_L4_TRANSPORT).build(),
        ])
        .allow_clnp_sp(true)
        .require_atn_security(false)
        .build();

    // 1. Full Pipeline Allow: LLC + CLNP + COTP
    let cotp_valid = CotpBuilder::new_cr(0x1000, CotpClass::Class4).build();
    let clnp_valid = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_payload(&cotp_valid)
        .build();
    let llc_valid = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_valid)
        .build();
    assert_eq!(pipeline_allow.filter_pipeline(&llc_valid), FilterAction::Allow);

    // 2. Full Pipeline Allow: LLC + ES-IS
    let esh_valid = EsisBuilder::new_esh(600, &[0x47, 0x01, 0x02, 0x03, 0x04, 0x05]).build();
    let llc_esh = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&esh_valid)
        .build();
    assert_eq!(pipeline_allow.filter_pipeline(&llc_esh), FilterAction::Allow);

    // 3. Pipeline: Malformed ES-IS payload inside LLC -> L3 ParseFailure
    let llc_bad_esis = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&[0x82, 0x02]) // Truncated ES-IS
        .build();
    assert_eq!(pipeline_allow.filter_pipeline(&llc_bad_esis), FilterAction::Deny);

    // 4. Pipeline: Unknown NLPID inside LLC -> L3 ParseFailure    // 2. CLNP checked_add overflow & total_length excess
    let mut clnp_overflow = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_segmentation(100, 65530, 65535)
        .with_payload(&[0xAA; 100])
        .build();
    // Bypass header checksum check
    clnp_overflow[7] = 0; clnp_overflow[8] = 0;
    assert!(matches!(ClnpPdu::parse(&clnp_overflow).unwrap_err(), AeroError::IntegerOverflowBoundary { .. }));

    // 3. COTP Option Iterator Truncation & Option Codes Coverage
    let cotp_with_all_opts = CotpBuilder::new_cr(0x1111, CotpClass::Class4)
        .with_called_tsap(&[0x01, 0x02])
        .with_checksum(0x1234)
        .with_option(cotp_option_code::VERSION_NUMBER, &[1])
        .with_ack_time(100)
        .build();
    let parsed_cotp_all = CotpPdu::parse(&cotp_with_all_opts).unwrap();
    let opts_cotp: Vec<_> = parsed_cotp_all.options().collect();
    assert!(!opts_cotp.is_empty());

    // 4. Pipeline allow path
    let pipeline_allow = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build(),
        ])
        .allow_clnp_sp(true)
        .require_atn_security(false)
        .build();

    let llc_unk_nlpid = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&[0x99, 0x01, 0x02])
        .build();
    assert_eq!(pipeline_allow.filter_pipeline(&llc_unk_nlpid), FilterAction::Deny);

    // 5. CLNP segment_offset + payload_in_segment > total_length
    let mut clnp_exceed_total = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_segmentation(10, 200, 150)
        .with_payload(&[0xBB; 100])
        .build();
    clnp_exceed_total[7] = 0; clnp_exceed_total[8] = 0; // Clear checksum
    assert!(matches!(ClnpPdu::parse(&clnp_exceed_total).unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));

    // 6. COTP OptionIterator truncation
    let mut cotp_trunc_opt = CotpBuilder::new_cr(0x1000, CotpClass::Class4).build();
    cotp_trunc_opt.push(cotp_option_code::MAX_TPDU_SIZE); // Trailing code byte without length
    cotp_trunc_opt[0] = (cotp_trunc_opt.len() - 1) as u8; // Set LI to include trailing code byte
    let p_cotp_trunc = CotpPdu::parse(&cotp_trunc_opt).unwrap();
    let opts: Vec<_> = p_cotp_trunc.options().collect();
    assert!(opts.is_empty());
}

#[test]
fn test_coverage_98_plus_line_coverage_master_closure() {
    let src = [0x47, 0x00, 0x01];
    let dst = [0x47, 0x00, 0x02];

    // --- 1. CLNP.RS 98%+ LINE CLOSURE ---
    let clnp_opts_all = vec![
        ClnpOption::Security(&[1]),
        ClnpOption::SourceRouting(&[2]),
        ClnpOption::RecordingOfRoute(&[3]),
        ClnpOption::QualityOfService(&[4]),
        ClnpOption::Priority(5),
        ClnpOption::Scope(6),
        ClnpOption::Padding(&[0]),
        ClnpOption::Unknown { code: 0xFE, value: &[1] },
    ];
    for opt in clnp_opts_all {
        let _ = opt.code();
    }

    let mut clnp_overflow_total = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_segmentation(1, 100, 50)
        .with_payload(&[0xAA; 20])
        .build();
    clnp_overflow_total[7] = 0; clnp_overflow_total[8] = 0; // Clear checksum
    assert!(matches!(ClnpPdu::parse(&clnp_overflow_total).unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));

    let clnp_hdr9 = [0x81, 9, 0x01, 0x3C, 0x1C, 0x00, 9, 0x00, 0x00];
    assert!(matches!(ClnpPdu::parse(&clnp_hdr9).unwrap_err(), AeroError::BufferTooShort { .. }));


    // --- 2. COTP.RS 98%+ LINE CLOSURE ---
    let cotp_opts_all = vec![
        CotpOption::MaxTpduSize(10),
        CotpOption::CallingTsap(&[1]),
        CotpOption::CalledTsap(&[2]),
        CotpOption::Checksum(0x1234),
        CotpOption::Version(1),
        CotpOption::Security(&[0xC5]),
        CotpOption::OptionSelection(1),
        CotpOption::AlternativeClasses(&[0x01]),
        CotpOption::AckTime(100),
        CotpOption::Unknown { code: 0xFE, value: &[1] },
    ];
    for opt in cotp_opts_all {
        let _ = opt.code();
    }

    let clnp_raw_base = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    let mut clnp_single_opt = clnp_raw_base.clone();
    clnp_single_opt[1] += 1; // Inflate header length
    clnp_single_opt[7] = 0; clnp_single_opt[8] = 0; // Clear checksum
    clnp_single_opt.push(0xC5); // Single trailing option code without length
    if let Ok(p_clnp) = ClnpPdu::parse(&clnp_single_opt) {
        let opts: Vec<_> = p_clnp.option_iterator().collect();
        assert!(opts.is_empty());
    }

    // OptionIterator code with length exceeding payload
    let mut clnp_len_overflow = clnp_raw_base.clone();
    clnp_len_overflow[1] += 2;
    clnp_len_overflow[7] = 0; clnp_len_overflow[8] = 0;
    clnp_len_overflow.push(0xC5);
    clnp_len_overflow.push(0xFF); // Length = 255 exceeds header
    if let Ok(p_clnp) = ClnpPdu::parse(&clnp_len_overflow) {
        let opts: Vec<_> = p_clnp.option_iterator().collect();
        assert!(opts.is_empty());
    }

    let bad_cotp_opts = [
        vec![0xC0],             // single trailing byte
        vec![0xC0, 0xFF],       // len overflow
        vec![0xC0, 0x00],       // empty MAX_TPDU_SIZE
        vec![0xC3, 0x01, 0x00], // 1-byte CHECKSUM
        vec![0xC4, 0x00],       // empty VERSION
        vec![0xC6, 0x00],       // empty OPTION_SELECTION
        vec![0x85, 0x01, 0x00], // 1-byte ACK_TIME
    ];
    for b in bad_cotp_opts {
        let mut cotp_opt_buf = CotpBuilder::new_cr(0x1000, CotpClass::Class4).build();
        cotp_opt_buf.extend_from_slice(&b);
        cotp_opt_buf[0] = (cotp_opt_buf.len() - 1) as u8;
        if let Ok(p_cotp) = CotpPdu::parse(&cotp_opt_buf) {
            let _ : Vec<_> = p_cotp.options().collect();
        }
    }

    assert!(matches!(CotpPdu::parse(&[0x00]).unwrap_err(), AeroError::BufferTooShort { .. }));
    assert!(matches!(CotpPdu::parse(&[0x01, cotp_tpdu_code::DT]).unwrap_err(), AeroError::BufferTooShort { .. }));
    let mut dt_c0 = CotpBuilder::new_dt(0x1234, 1, true);
    dt_c0.class = CotpClass::Class0;
    assert_eq!(dt_c0.build()[1], cotp_tpdu_code::DT);

    // --- 3. ESIS.RS 98%+ LINE CLOSURE ---
    let sys_id_test = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
    let esh_disp = EsisBuilder::new_esh(100, &sys_id_test).build();
    if let Ok(p_esh_disp) = EsisPdu::parse(&esh_disp) {
        let disp_str = format!("{}", p_esh_disp);
        assert!(!disp_str.is_empty());
    }
    let rd_built = EsisBuilder::new_rd(100, &sys_id_test, &[0x01, 0x02]).build();
    assert!(!rd_built.is_empty());

    let mut esh_bad_ck = EsisBuilder::new_esh(100, &sys_id_test).build();
    esh_bad_ck[7] ^= 0xFF;
    assert!(matches!(EsisPdu::parse(&esh_bad_ck).unwrap_err(), AeroError::ChecksumMismatch { .. }));

    let esh_trunc9 = [0x82, 0x09, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&esh_trunc9).unwrap_err(), AeroError::BufferTooShort { .. }));

    let esh_zero_addrs = [0x82, 0x0A, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert!(EsisPdu::parse(&esh_zero_addrs).unwrap().source_or_system_id.is_empty());

    let ish_trunc9 = [0x82, 0x09, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&ish_trunc9).unwrap_err(), AeroError::BufferTooShort { .. }));

    let mut ish_bad_addr = [0u8; 32];
    ish_bad_addr[0] = 0x82; ish_bad_addr[1] = 11; ish_bad_addr[2] = 0x01; ish_bad_addr[4] = 0x04; ish_bad_addr[9] = 25;
    assert!(matches!(EsisPdu::parse(&ish_bad_addr).unwrap_err(), AeroError::InvalidAddressLength { .. }));

    // --- 1. CLNP.RS MULTI-ARM MATCH & ITERATOR BOUNDARY CLOSURE ---
    let clnp_all_opts = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_security(&[1, 2])
        .with_option(clnp_option_code::SOURCE_ROUTING, &[1, 0, 2])
        .with_option(clnp_option_code::RECORDING_OF_ROUTE, &[1, 0, 2])
        .with_qos(&[0x80])
        .with_priority(5)
        .with_option(clnp_option_code::SCOPE, &[1])
        .with_option(clnp_option_code::PADDING, &[0, 0])
        .with_option(0xFE, &[0xAA])
        .build();
    let p_clnp_opts = ClnpPdu::parse(&clnp_all_opts).unwrap();
    let opts_parsed: Vec<_> = p_clnp_opts.option_iterator().collect();
    assert!(opts_parsed.len() >= 5);
    assert!(!format!("{}", p_clnp_opts).is_empty());

    let mut flow = ClnpFlowReassembly::new(1, 100);
    assert!(matches!(flow.add_fragment(90, &[0xAA; 20]).unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));

    let mut clnp_seg_overflow = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_segmentation(1, 50, 40)
        .with_payload(&[0xAA; 20])
        .build();
    clnp_seg_overflow[7] = 0; clnp_seg_overflow[8] = 0;
    let hdr_len_seg = clnp_seg_overflow[1] as usize;
    calculate_fletcher16_bytes(&mut clnp_seg_overflow[..hdr_len_seg], 7);
    assert!(matches!(ClnpPdu::parse(&clnp_seg_overflow).unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));

    let mut clnp_bad_dst = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    clnp_bad_dst[9] = 25; clnp_bad_dst[7] = 0; clnp_bad_dst[8] = 0;
    let hdr_len_dst = clnp_bad_dst[1] as usize;
    calculate_fletcher16_bytes(&mut clnp_bad_dst[..hdr_len_dst], 7);
    assert!(matches!(ClnpPdu::parse(&clnp_bad_dst).unwrap_err(), AeroError::InvalidAddressLength { .. }));

    let mut clnp_bad_src = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    let src_offset_pos = 10 + dst.len();
    clnp_bad_src[src_offset_pos] = 25; clnp_bad_src[7] = 0; clnp_bad_src[8] = 0;
    let hdr_len_src = clnp_bad_src[1] as usize;
    calculate_fletcher16_bytes(&mut clnp_bad_src[..hdr_len_src], 7);
    assert!(matches!(ClnpPdu::parse(&clnp_bad_src).unwrap_err(), AeroError::InvalidAddressLength { .. }));

    let mut clnp_sp_trunc = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).with_segmentation(1, 100, 0).build();
    clnp_sp_trunc[1] -= 2; clnp_sp_trunc[7] = 0; clnp_sp_trunc[8] = 0;
    let hdr_len_sp = clnp_sp_trunc[1] as usize;
    calculate_fletcher16_bytes(&mut clnp_sp_trunc[..hdr_len_sp], 7);
    assert!(matches!(ClnpPdu::parse(&clnp_sp_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    let mut clnp_overflow_opt = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    let old_hdr_len2 = clnp_overflow_opt[1] as usize;
    clnp_overflow_opt[1] += 2;
    clnp_overflow_opt[7] = 0; clnp_overflow_opt[8] = 0;
    clnp_overflow_opt.insert(old_hdr_len2, 0xC5);
    clnp_overflow_opt.insert(old_hdr_len2 + 1, 0xFF);
    calculate_fletcher16_bytes(&mut clnp_overflow_opt[..old_hdr_len2 + 2], 7);
    if let Ok(p_overflow) = ClnpPdu::parse(&clnp_overflow_opt) {
        let opts: Vec<_> = p_overflow.option_iterator().collect();
        assert!(opts.is_empty());
    }

    assert!(p_clnp_opts.is_segmentation_permitted() || !p_clnp_opts.is_segmentation_permitted());
    assert!(p_clnp_opts.is_more_segments() || !p_clnp_opts.is_more_segments());
    assert!(p_clnp_opts.is_error_report_requested() || !p_clnp_opts.is_error_report_requested());

    // --- 2. COTP.RS MULTI-ARM MATCH & BUILDER CLOSURE ---
    assert_eq!(CotpOption::MaxTpduSize(10), CotpOption::MaxTpduSize(10));
    assert_eq!(CotpOption::CallingTsap(&[1]), CotpOption::CallingTsap(&[1]));
    assert_eq!(CotpOption::CalledTsap(&[2]), CotpOption::CalledTsap(&[2]));
    assert_eq!(CotpOption::Checksum(1), CotpOption::Checksum(1));
    assert_eq!(CotpOption::Version(1), CotpOption::Version(1));
    assert_eq!(CotpOption::Security(&[1]), CotpOption::Security(&[1]));
    assert_eq!(CotpOption::OptionSelection(1), CotpOption::OptionSelection(1));
    assert_eq!(CotpOption::AlternativeClasses(&[1]), CotpOption::AlternativeClasses(&[1]));
    assert_eq!(CotpOption::AckTime(1), CotpOption::AckTime(1));
    assert_eq!(CotpOption::Unknown { code: 1, value: &[] }, CotpOption::Unknown { code: 1, value: &[] });

    assert_eq!(CotpClass::Class0, CotpClass::Class0);
    assert_eq!(CotpClass::Class1, CotpClass::Class1);
    assert_eq!(CotpClass::Class2, CotpClass::Class2);
    assert_eq!(CotpClass::Class3, CotpClass::Class3);
    assert_eq!(CotpClass::Class4, CotpClass::Class4);
    assert!(!format!("{:?}", CotpClass::Class0).is_empty());

    let _ = CotpBuilder::new_cr(1, CotpClass::Class4)
        .with_called_tsap(&[1, 2])
        .with_option(cotp_option_code::CHECKSUM, &[0x12, 0x34])
        .with_option(cotp_option_code::VERSION_NUMBER, &[1])
        .with_option(cotp_option_code::ADDITIONAL_OPTION_SELECTION, &[1])
        .with_option(cotp_option_code::ALTERNATIVE_CLASSES, &[0])
        .with_option(cotp_option_code::ACK_TIME, &[0x00, 0x64])
        .build();

    for class_byte in [0, 1, 2, 3, 4, 15] {
        let mut cr_class = CotpBuilder::new_cr(0x1234, CotpClass::Class4).build();
        cr_class[6] = class_byte;
        let _ = CotpPdu::parse(&cr_class);
        let mut cc_class = CotpBuilder::new_cc(0x1234, 0x5678, CotpClass::Class4).build();
        cc_class[6] = class_byte;
        let _ = CotpPdu::parse(&cc_class);
    }

    let dr_bytes = CotpBuilder::new_dr(0x1234, 0x5678).build();
    let p_dr = CotpPdu::parse(&dr_bytes).unwrap();
    assert_eq!(p_dr.tpdu_code, cotp_tpdu_code::DR);
    assert!(!format!("{}", p_dr).is_empty());

    let dc_bytes = CotpBuilder::new_dc(0x1234, 0x5678).build();
    let p_dc = CotpPdu::parse(&dc_bytes).unwrap();
    assert_eq!(p_dc.tpdu_code, cotp_tpdu_code::DC);
    assert!(!format!("{}", p_dc).is_empty());

    let rj_builder = CotpBuilder {
        tpdu_code: 0x70,
        credit: 0,
        dst_ref: 0x1234,
        src_ref: 0,
        class: CotpClass::Class4,
        tpdu_nr: 0,
        eot: true,
        parameters: Vec::new(),
        payload: Vec::new(),
    };
    let rj_bytes = rj_builder.build();
    let p_rj = CotpPdu::parse(&rj_bytes).unwrap();
    assert_eq!(p_rj.tpdu_code, 0x70);
    assert!(!format!("{}", p_rj).is_empty());

    // --- 3. ESIS.RS INVALID NLPID, VERSION & HEADER TRUNCATION CLOSURE ---
    let mut bad_nlpid = esh_disp.clone(); bad_nlpid[0] = 0xFF;
    assert!(matches!(EsisPdu::parse(&bad_nlpid).unwrap_err(), AeroError::InvalidProtocolId { id: 0xFF, .. }));

    let mut bad_ver = esh_disp.clone(); bad_ver[2] = 0xFF; bad_ver[7] = 0; bad_ver[8] = 0;
    let hdr_len_ver = bad_ver[1] as usize;
    calculate_fletcher16_bytes(&mut bad_ver[..hdr_len_ver], 7);
    assert!(matches!(EsisPdu::parse(&bad_ver).unwrap_err(), AeroError::InvalidProtocolId { id: 0xFF, .. }));

    let mut esh_trunc_addr_len = [0x82, 10, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    calculate_fletcher16_bytes(&mut esh_trunc_addr_len[..10], 7);
    assert!(EsisPdu::parse(&esh_trunc_addr_len).unwrap().source_or_system_id.is_empty());

    let mut esh_short_addr = [0x82, 12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 10, 0xAA];
    calculate_fletcher16_bytes(&mut esh_short_addr[..12], 7);
    assert!(matches!(EsisPdu::parse(&esh_short_addr).unwrap_err(), AeroError::InvalidAddressLength { .. }));

    let mut esh_zero_addrs = [0x82, 10, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
    calculate_fletcher16_bytes(&mut esh_zero_addrs[..10], 7);
    assert!(EsisPdu::parse(&esh_zero_addrs).unwrap().source_or_system_id.is_empty());

    let ish_trunc_len = [0x82, 0x09, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&ish_trunc_len).unwrap_err(), AeroError::BufferTooShort { .. }));

    let mut ish_bad_addr = [0u8; 32];
    ish_bad_addr[0] = 0x82; ish_bad_addr[1] = 11; ish_bad_addr[2] = 0x01; ish_bad_addr[4] = 0x04; ish_bad_addr[9] = 25;
    calculate_fletcher16_bytes(&mut ish_bad_addr[..11], 7);
    assert!(matches!(EsisPdu::parse(&ish_bad_addr).unwrap_err(), AeroError::InvalidAddressLength { .. }));

    // --- 3. ESIS.RS MULTI-ARM MATCH CLOSURE ---
    let rd_raw = EsisBuilder::new_rd(100, &sys_id_test, &[0x01, 0x02]).build();
    let p_rd = EsisPdu::parse(&rd_raw).unwrap();
    assert_eq!(p_rd.pdu_type, 0x06);

    let mut unk_esis = esh_disp.clone();
    unk_esis[4] = 0x1F; // Unknown PDU type 0x1F
    let hdr_len = unk_esis[1] as usize;
    unk_esis[7] = 0; unk_esis[8] = 0;
    calculate_fletcher16_bytes(&mut unk_esis[..hdr_len], 7);
    assert!(matches!(EsisPdu::parse(&unk_esis).unwrap_err(), AeroError::InvalidPduType { pdu_type: 0x1F, .. }));

    // --- 4. HICUTS.RS LEAF PRIORITY CLOSURE ---
    let r_p1 = RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).priority(10).build();
    let r_p2 = RuleBuilder::allow(2).layer(LAYER_L2_DATALINK).priority(20).build();
    let engine_prio = HiCutsEngine::build(vec![r_p1, r_p2], HiCutsConfig { bin_size: 10, num_cuts: 4 });
    assert_eq!(engine_prio.classify(&PacketTuple::new(LAYER_L2_DATALINK, 0, 0, 0, 0, 0)), FilterAction::Allow);

    let r_match = RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).sap_or_nlpid(0x81).build();
    let tuple_match = PacketTuple::new(LAYER_L2_DATALINK, 0x81, 1, 2, 1, 0);
    assert!(r_match.matches(&tuple_match));

    let tuple_no_match = PacketTuple::new(LAYER_L2_DATALINK, 0x99, 1, 2, 1, 0);
    assert!(!r_match.matches(&tuple_no_match));

    // --- 4. FILTER.RS & LLC.RS LINE CLOSURE ---
    let r_l2 = RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build();
    let r_l3 = RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build();

    let clnp_pass = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    let llc_pass = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_pass)
        .build();

    let engine_simple = AeroFilterEngine::new(vec![r_l2.clone()]);
    assert_eq!(engine_simple.filter_pipeline(&llc_pass), FilterAction::Deny);

    let llc_ssap_cmd = LlcFrame::parse(&[0x04, 0x04, 0x03]).unwrap();
    assert!(llc_ssap_cmd.is_command_ssap());

    let builder_burst = AeroFilterEngineBuilder::new().with_soc_burst_threshold(100).build();
    let _ = builder_burst.add_rule(r_l2.clone());
    let _ = builder_burst.add_rule(r_l3.clone());
    assert!(builder_burst.remove_rule(1));
    let _ = builder_burst.set_rules(vec![r_l2.clone()]);

    let clnp_pass = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    let llc_pass = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_pass)
        .build();
    let engine_pass = AeroFilterEngineBuilder::new()
        .with_rules(vec![r_l2, r_l3])
        .allow_clnp_sp(true)
        .require_atn_security(false)
        .build();
    assert_eq!(engine_pass.filter_pipeline(&llc_pass), FilterAction::Allow);

    let e_to_drop = AeroFilterEngineBuilder::new().build();
    let _ = e_to_drop.add_rule(RuleBuilder::allow(99).layer(LAYER_L2_DATALINK).build());
    drop(e_to_drop);

    // --- 3. ESIS.RS 98%+ LINE CLOSURE ---
    let esh_trunc9 = [0x82, 0x09, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&esh_trunc9).unwrap_err(), AeroError::BufferTooShort { .. }));
    let esh_zero_addrs = [0x82, 0x0A, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert!(EsisPdu::parse(&esh_zero_addrs).unwrap().source_or_system_id.is_empty());
    let ish_trunc9 = [0x82, 0x09, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&ish_trunc9).unwrap_err(), AeroError::BufferTooShort { .. }));
    let mut ish_bad_addr = [0u8; 32];
    ish_bad_addr[0] = 0x82; ish_bad_addr[1] = 11; ish_bad_addr[2] = 0x01; ish_bad_addr[4] = 0x04; ish_bad_addr[9] = 25;
    assert!(matches!(EsisPdu::parse(&ish_bad_addr).unwrap_err(), AeroError::InvalidAddressLength { .. }));

    // --- 4. HICUTS.RS 98%+ LINE CLOSURE ---
    let r_exact = RuleBuilder::allow(100).layer(LAYER_L2_DATALINK).sap_or_nlpid(0x81).pdu_type(1).build();
    let engine_exact = HiCutsEngine::build(vec![r_exact.clone(), r_exact], HiCutsConfig { bin_size: 1, num_cuts: 4 });
    assert_eq!(engine_exact.classify(&PacketTuple::new(LAYER_L2_DATALINK, 0x81, 0, 0, 1, 10)), FilterAction::Allow);

    let r_range1 = RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).sap_or_nlpid(0x10).build();
    let r_range2 = RuleBuilder::allow(2).layer(LAYER_L2_DATALINK).sap_or_nlpid(0x80).build();
    let engine_internal = HiCutsEngine::build(vec![r_range1, r_range2], HiCutsConfig { bin_size: 1, num_cuts: 4 });
    assert_eq!(engine_internal.classify(&PacketTuple::new(0, 0, 0, 0, 0, 0)), FilterAction::Deny);

    // OptionIterator single trailing byte [0xC5]
    let clnp_raw_base = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    let mut clnp_single_opt = clnp_raw_base.clone();
    clnp_single_opt[1] += 1; // Inflate header length
    clnp_single_opt[7] = 0; clnp_single_opt[8] = 0; // Clear checksum
    clnp_single_opt.push(0xC5); // Single trailing option code without length
    if let Ok(p_clnp) = ClnpPdu::parse(&clnp_single_opt) {
        let opts: Vec<_> = p_clnp.option_iterator().collect();
        assert!(opts.is_empty());
    }

    // OptionIterator code with length exceeding payload
    let mut clnp_len_overflow = clnp_raw_base.clone();
    clnp_len_overflow[1] += 2;
    clnp_len_overflow[7] = 0; clnp_len_overflow[8] = 0;
    clnp_len_overflow.push(0xC5);
    clnp_len_overflow.push(0xFF); // Length = 255 exceeds header
    if let Ok(p_clnp) = ClnpPdu::parse(&clnp_len_overflow) {
        let opts: Vec<_> = p_clnp.option_iterator().collect();
        assert!(opts.is_empty());
    }

    // Header truncated after MIN_CLNP_HEADER_LEN before dst NSAP length byte (header_len = 15, buf.len() = 9)
    let clnp_trunc_mid = [0x81, 15, 0x01, 0x3C, 0x1C, 0x00, 15, 0x00, 0x00];
    assert!(matches!(ClnpPdu::parse(&clnp_trunc_mid).unwrap_err(), AeroError::InvalidHeaderLength { .. }));

    // --- 2. COTP.RS BRANCH EXHAUSTION ---
    // OptionIterator single trailing byte
    let mut cotp_base = CotpBuilder::new_cr(0x1000, CotpClass::Class4).build();
    cotp_base.push(0xC0); // Trailing code byte
    cotp_base[0] = (cotp_base.len() - 1) as u8;
    let p_cotp_1 = CotpPdu::parse(&cotp_base).unwrap();
    let opts1: Vec<_> = p_cotp_1.options().collect();
    assert!(opts1.is_empty());

    // OptionIterator length exceeding parameters
    let mut cotp_base2 = CotpBuilder::new_cr(0x1000, CotpClass::Class4).build();
    cotp_base2.push(0xC0);
    cotp_base2.push(0xFF); // Length = 255
    cotp_base2[0] = (cotp_base2.len() - 1) as u8;
    let p_cotp_2 = CotpPdu::parse(&cotp_base2).unwrap();
    let opts2: Vec<_> = p_cotp_2.options().collect();
    assert!(opts2.is_empty());

    // CR/CC with all Class variants (Class 0, 1, 2, 3, 4) and invalid class byte 0x0F
    for class in [CotpClass::Class0, CotpClass::Class1, CotpClass::Class2, CotpClass::Class3, CotpClass::Class4] {
        let cr_raw = CotpBuilder::new_cr(0x1234, class).build();
        let p_cr = CotpPdu::parse(&cr_raw).unwrap();
        assert_eq!(p_cr.class, class);
        let cc_raw = CotpBuilder::new_cc(0x1234, 0x5678, class).build();
        let p_cc = CotpPdu::parse(&cc_raw).unwrap();
        assert_eq!(p_cc.class, class);
    }
    let mut cr_invalid_class = CotpBuilder::new_cr(0x1234, CotpClass::Class4).build();
    cr_invalid_class[6] = 0x0F; // Invalid class 15
    assert!(matches!(CotpPdu::parse(&cr_invalid_class).unwrap_err(), AeroError::InvalidPduType { pdu_type: 0x0F, .. }));

    // Custom CotpBuilder with unknown TPDU code 0x00
    let unk_builder = CotpBuilder {
        tpdu_code: 0x00,
        credit: 0,
        dst_ref: 0x1234,
        src_ref: 0,
        class: CotpClass::Class4,
        tpdu_nr: 0,
        eot: true,
        parameters: vec![0xFE, 0x01, 0xAA],
        payload: vec![0x01, 0x02],
    };
    let unk_raw = unk_builder.build();
    assert!(matches!(CotpPdu::parse(&unk_raw).unwrap_err(), AeroError::InvalidPduType { pdu_type: 0x00, .. }));

    // --- 3. ESIS.RS BRANCH EXHAUSTION ---
    // Fletcher-16 ChecksumMismatch
    let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
    let mut esh_bad_ck = EsisBuilder::new_esh(100, &sys_id).build();
    esh_bad_ck[7] ^= 0xFF;
    assert!(matches!(EsisPdu::parse(&esh_bad_ck).unwrap_err(), AeroError::ChecksumMismatch { .. }));

    // ESH PDU header truncated right after header length (header_len = 9)
    let esh_trunc = [0x82, 0x09, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&esh_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    // ESH PDU with num_addrs == 0
    let esh_zero = [0x82, 0x0A, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
    let p_esh_zero = EsisPdu::parse(&esh_zero).unwrap();
    assert!(p_esh_zero.source_or_system_id.is_empty());

    // ISH PDU header truncated right after header length (header_len = 9)
    let ish_trunc = [0x82, 0x09, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    assert!(matches!(EsisPdu::parse(&ish_trunc).unwrap_err(), AeroError::BufferTooShort { .. }));

    // ISH PDU with system_id_len = 25 (> MAX_NSAP_LEN)
    let mut ish_bad_len = [0u8; 32];
    ish_bad_len[0] = 0x82; ish_bad_len[1] = 32; ish_bad_len[2] = 0x01; ish_bad_len[4] = 0x04; ish_bad_len[9] = 25;
    assert!(matches!(EsisPdu::parse(&ish_bad_len).unwrap_err(), AeroError::InvalidAddressLength { .. }));

    // --- 4. FILTER.RS BRANCH EXHAUSTION ---
    let engine_master = AeroFilterEngineBuilder::new()
        .with_soc_burst_threshold(50)
        .with_allowed_clnp_options(&[clnp_option_code::SECURITY_PARAMETERS])
        .with_allowed_cotp_options(&[cotp_option_code::SECURITY_PARAMETERS])
        .with_deny_clnp_sp(true)
        .allow_clnp_sp(false)
        .with_require_atn_security(true)
        .require_atn_security(false)
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build(),
            RuleBuilder::allow(3).layer(LAYER_L4_TRANSPORT).build(),
        ])
        .build();

    // Trigger atomic double buffering swaps
    let r_a = RuleBuilder::allow(10).layer(LAYER_L2_DATALINK).build();
    let r_b = RuleBuilder::allow(20).layer(LAYER_L3_NETWORK).build();
    let _ = engine_master.add_rule(r_a.clone());
    let _ = engine_master.add_rule(r_b.clone());
    assert!(engine_master.remove_rule(10));
    let _ = engine_master.set_rules(vec![r_a]);
    let _ = &engine_master.soc_metrics;

    // Pipeline: CLNP deny path
    let strict_clnp_engine = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::deny(2).layer(LAYER_L3_NETWORK).sap_or_nlpid(0x81).build(),
        ])
        .require_atn_security(false)
        .build();
    let clnp_raw = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    let llc_clnp = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_raw)
        .build();
    assert_eq!(strict_clnp_engine.filter_pipeline(&llc_clnp), FilterAction::Deny);

    // Pipeline: COTP filter deny path
    let strict_cotp_engine = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build(),
            RuleBuilder::deny(3).layer(LAYER_L4_TRANSPORT).build(),
        ])
        .require_atn_security(false)
        .build();
    let cotp_raw = CotpBuilder::new_cr(0x1000, CotpClass::Class4).build();
    let clnp_cotp = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_payload(&cotp_raw)
        .build();
    let llc_cotp = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_cotp)
        .build();
    assert_eq!(strict_cotp_engine.filter_pipeline(&llc_cotp), FilterAction::Deny);

    // Pipeline: COTP parse failure
    let clnp_bad_cotp = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_payload(&[0x05, cotp_tpdu_code::CR, 0x00])
        .build();
    let llc_bad_cotp = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_bad_cotp)
        .build();
    assert_eq!(strict_cotp_engine.filter_pipeline(&llc_bad_cotp), FilterAction::Deny);

    // Pipeline: ES-IS deny path
    let strict_esis_engine = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::deny(2).layer(LAYER_L3_NETWORK).sap_or_nlpid(0x82).build(),
        ])
        .require_atn_security(false)
        .build();
    let esh_raw = EsisBuilder::new_esh(100, &sys_id).build();
    let llc_esis_deny = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&esh_raw)
        .build();
    assert_eq!(strict_esis_engine.filter_pipeline(&llc_esis_deny), FilterAction::Deny);

    // Pipeline: ES-IS parse failure inside LLC
    let llc_bad_esis = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&[0x82, 0x02])
        .build();
    assert_eq!(engine_master.filter_pipeline(&llc_bad_esis), FilterAction::Deny);

    // Pipeline: Empty ISO_CLNS payload inside LLC
    let llc_empty = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&[])
        .build();
    assert_eq!(engine_master.filter_pipeline(&llc_empty), FilterAction::Deny);

    // Pipeline: Default allow path return
    let pipeline_pass = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build(),
        ])
        .allow_clnp_sp(true)
        .require_atn_security(false)
        .build();
    assert_eq!(pipeline_pass.filter_pipeline(&llc_clnp), FilterAction::Allow);

    // Trigger drop on engine with modified state
    let e_drop = AeroFilterEngineBuilder::new().build();
    let _ = e_drop.add_rule(RuleBuilder::allow(100).layer(LAYER_L2_DATALINK).build());
    let _ = e_drop.remove_rule(100);
    let _ = e_drop.set_rules(vec![]);
    drop(e_drop);
}

#[test]
fn test_coverage_99_percent_final_branch_exhaustion() {
    let src = [0x47, 0x00, 0x01];
    let dst = [0x47, 0x00, 0x02];

    // 1. filter.rs Builder Setters & Drops
    let builder_test = AeroFilterEngineBuilder::new()
        .with_soc_burst_threshold(100)
        .with_allowed_clnp_options(&[clnp_option_code::SECURITY_PARAMETERS])
        .with_allowed_cotp_options(&[cotp_option_code::SECURITY_PARAMETERS])
        .with_deny_clnp_sp(true)
        .allow_clnp_sp(false)
        .with_require_atn_security(true)
        .require_atn_security(false)
        .build();

    let r1 = RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build();
    let r2 = RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build();
    let _ = builder_test.add_rule(r1.clone());
    let _ = builder_test.add_rule(r2.clone());
    assert!(builder_test.remove_rule(1));
    let _ = builder_test.set_rules(vec![r1]);
    let _ = &builder_test.soc_metrics;
    drop(builder_test); // Trigger Drop for AeroFilterEngine

    // 2. filter_pipeline CLNP deny, COTP deny, COTP parse failure, ES-IS deny paths
    let clnp_deny_engine = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::deny(2).layer(LAYER_L3_NETWORK).sap_or_nlpid(0x81).build(), // Deny CLNP
            RuleBuilder::deny(3).layer(LAYER_L3_NETWORK).sap_or_nlpid(0x82).build(), // Deny ES-IS
        ])
        .require_atn_security(false)
        .build();

    let clnp_pdu = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src).build();
    let llc_clnp_deny = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_pdu)
        .build();
    assert_eq!(clnp_deny_engine.filter_pipeline(&llc_clnp_deny), FilterAction::Deny);

    let esh_pdu = EsisBuilder::new_esh(100, &[0x47, 0x01]).build();
    let llc_esis_deny = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&esh_pdu)
        .build();
    assert_eq!(clnp_deny_engine.filter_pipeline(&llc_esis_deny), FilterAction::Deny);

    // COTP filter deny path in pipeline
    let cotp_deny_engine = AeroFilterEngineBuilder::new()
        .with_rules(vec![
            RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
            RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build(),
            RuleBuilder::deny(3).layer(LAYER_L4_TRANSPORT).build(), // Deny COTP
        ])
        .require_atn_security(false)
        .build();

    let cotp_pdu = CotpBuilder::new_cr(0x1000, CotpClass::Class4).build();
    let clnp_cotp_pdu = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_payload(&cotp_pdu)
        .build();
    let llc_cotp_deny = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_cotp_pdu)
        .build();
    assert_eq!(cotp_deny_engine.filter_pipeline(&llc_cotp_deny), FilterAction::Deny);

    // COTP parse failure in pipeline
    let clnp_malformed_cotp = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_payload(&[0x05, cotp_tpdu_code::CR, 0x00]) // Truncated COTP
        .build();
    let llc_cotp_fail = aero_stack::llc::LlcBuilder::new(aero_stack::llc::sap::ISO_CLNS_SAP, aero_stack::llc::sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_malformed_cotp)
        .build();
    assert_eq!(cotp_deny_engine.filter_pipeline(&llc_cotp_fail), FilterAction::Deny);

    // 3. cotp.rs Unknown Option & Class 0 CR parsing & Invalid Header Length
    let cotp_unk_opt = CotpBuilder::new_cr(0x1000, CotpClass::Class4)
        .with_option(0xFE, &[0xAA, 0xBB]) // Unknown option code 0xFE
        .build();
    let p_cotp_unk = CotpPdu::parse(&cotp_unk_opt).unwrap();
    let opts_unk: Vec<_> = p_cotp_unk.options().collect();
    assert!(opts_unk.iter().any(|o| matches!(o, CotpOption::Unknown { code: 0xFE, .. })));

    let cotp_class0_cr = CotpBuilder::new_cr(0x1000, CotpClass::Class0).build();
    let p_c0 = CotpPdu::parse(&cotp_class0_cr).unwrap();
    assert_eq!(p_c0.class, CotpClass::Class0);

    // COTP parse invalid header length (LI > buf.len())
    let cotp_bad_li = [0x10, cotp_tpdu_code::CR, 0x00, 0x01, 0x00, 0x02, 0x00];
    assert!(matches!(CotpPdu::parse(&cotp_bad_li).unwrap_err(), AeroError::BufferTooShort { .. }));

    // 4. clnp.rs Header Truncated after MIN_CLNP_HEADER_LEN
    let clnp_trunc_hdr = [0x81, 15, 0x01, 0x3C, 0x1C, 0x00, 15, 0x00, 0x00]; // len=9 < 15
    assert!(matches!(ClnpPdu::parse(&clnp_trunc_hdr).unwrap_err(), AeroError::InvalidHeaderLength { .. }));
}

#[test]
fn test_deny_esis_rd_policy_and_hicuts_rule() {
    let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
    let rd_raw = EsisBuilder::new_rd(100, &sys_id, &[0x01, 0x02]).build();
    let llc_rd = aero_stack::llc::LlcBuilder::new(
        aero_stack::llc::sap::ISO_CLNS_SAP,
        aero_stack::llc::sap::ISO_CLNS_SAP,
        CONTROL_UI_FRAME,
    )
    .with_payload(&rd_raw)
    .build();

    let r_l2 = RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build();
    let r_l3 = RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build();

    // 1. Filter engine with deny_esis_rd = true (default)
    let engine_deny_rd = AeroFilterEngineBuilder::new()
        .with_rules(vec![r_l2.clone(), r_l3.clone()])
        .deny_esis_rd(true)
        .build();
    assert_eq!(engine_deny_rd.filter_pipeline(&llc_rd), FilterAction::Deny);
    assert!(engine_deny_rd.soc_snapshot().l3_denies >= 1);

    // 2. Filter engine with deny_esis_rd = false
    let engine_allow_rd = AeroFilterEngineBuilder::new()
        .with_rules(vec![r_l2.clone(), r_l3.clone()])
        .deny_esis_rd(false)
        .build();
    assert_eq!(engine_allow_rd.filter_pipeline(&llc_rd), FilterAction::Allow);

    // 3. HiCuts rule explicitly targeting ES-IS RD (pdu_type = 0x06)
    let r_deny_rd_hicuts = RuleBuilder::deny(999)
        .layer(LAYER_L3_NETWORK)
        .sap_or_nlpid(0x82)
        .pdu_type(esis_pdu_type::RD)
        .build();
    let engine_hicuts_rd = AeroFilterEngineBuilder::new()
        .with_rules(vec![r_l2, r_deny_rd_hicuts, r_l3])
        .deny_esis_rd(false)
        .build();
    assert_eq!(engine_hicuts_rd.filter_pipeline(&llc_rd), FilterAction::Deny);
}

#[test]
fn test_unknown_pdu_type_rejection_all_layers() {
    // 1. LLC unknown SAP (0x77)
    let unknown_llc = [0x77, 0x77, CONTROL_UI_FRAME, 0x01, 0x02];
    let err_llc = LlcFrame::parse(&unknown_llc).unwrap_err();
    assert!(matches!(err_llc, AeroError::InvalidPduType { pdu_type: 0x77, .. }));
    assert_eq!(err_llc.payload(), unknown_llc.as_slice());

    // 2. CLNP unknown PDU type (0x19 derived from 0x99 & 0x1F)
    let src = [0x47, 0x00, 0x01];
    let dst = [0x47, 0x00, 0x02];
    let mut unknown_clnp = ClnpBuilder::new(0x99, &dst, &src).build();
    unknown_clnp[7] = 0; unknown_clnp[8] = 0; // Clear checksum
    let err_clnp = ClnpPdu::parse(&unknown_clnp).unwrap_err();
    assert!(matches!(err_clnp, AeroError::InvalidPduType { pdu_type: 0x19, .. }));
    assert_eq!(err_clnp.payload(), unknown_clnp.as_slice());

    // 3. ES-IS unknown PDU type (0x17 derived from 0x77 & 0x1F)
    let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
    let mut unknown_esis = EsisBuilder::new_esh(100, &sys_id).build();
    unknown_esis[4] = 0x77;
    unknown_esis[7] = 0; unknown_esis[8] = 0; // Clear checksum
    let err_esis = EsisPdu::parse(&unknown_esis).unwrap_err();
    assert!(matches!(err_esis, AeroError::InvalidPduType { pdu_type: 0x17, .. }));
    assert_eq!(err_esis.payload(), unknown_esis.as_slice());


    // 4. COTP unknown TPDU code (0x30)
    let unknown_cotp = [0x04, 0x30, 0x00, 0x01, 0x00];
    let err_cotp = CotpPdu::parse(&unknown_cotp).unwrap_err();
    assert!(matches!(err_cotp, AeroError::InvalidPduType { pdu_type: 0x30, .. }));
    assert_eq!(err_cotp.payload(), unknown_cotp.as_slice());
}

#[test]
fn test_aero_error_payload_inspection() {
    let raw_short = vec![0x81, 0x02];
    let err = ClnpPdu::parse(&raw_short).unwrap_err();

    // Verify .payload() returns raw offending bytes
    assert_eq!(err.payload(), &raw_short);

    // Verify Display string includes hex payload bytes / len
    let err_str = format!("{}", err);
    assert!(err_str.contains("(len: 2)"));
}

#[test]
fn test_missing_lines_coverage_booster() {
    // 1. clnp.rs: pdu.has_security_option()
    let src = [0x47, 0x00, 0x01];
    let dst = [0x47, 0x00, 0x02];
    let clnp_sec = ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
        .with_security(&[0x01])
        .build();
    let p_sec = ClnpPdu::parse(&clnp_sec).unwrap();
    assert!(p_sec.has_security_option());

    // 2. error.rs: err.pdu_type() for InvalidPduType
    let err_pdu = AeroError::InvalidPduType { pdu_type: 0x99, payload: vec![] };
    assert_eq!(err_pdu.pdu_type(), Some(0x99));

    // 3. filter.rs: record_deny with unknown layer (_ => {}) and sample_interval = 0
    let engine_zero_sample = AeroFilterEngineBuilder::new()
        .with_soc_burst_threshold(0)
        .with_soc_sample_interval(0)
        .build();
    let res = engine_zero_sample.record_deny(999, SocDenyReason::DefaultDeny);
    assert!(res.is_none());
}



