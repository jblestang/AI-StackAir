//! Teardrop Attack & Malformed Boundary Counter-Measure Test Suite.
//!
//! Verifies that Teardrop variants (overlapping segment offsets, integer overflow bounds,
//! truncated TLV options, and invalid length indicators) across L2 LLC, L3 CLNP/ES-IS, and L4 COTP
//! are strictly rejected at the parser level and dropped by the firewall engine (`FilterAction::Deny`).

use aero_stack::{
    clnp_pdu_type, AeroError, AeroFilterEngineBuilder, ClnpBuilder, ClnpPdu, CotpBuilder, CotpPdu,
    EsisPdu, FilterAction, LlcBuilder, RuleBuilder, LAYER_L2_DATALINK, LAYER_L3_NETWORK,
    LAYER_L4_TRANSPORT,
};

#[test]
fn test_teardrop_clnp_overlapping_offsets_denied() {
    let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

    // Craft a malformed CLNP PDU with segment_offset (500) > total_length (400)
    let malformed_builder = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_nsap, &src_nsap)
        .with_segmentation(1001, 500, 400)
        .with_payload(&[0xAA; 100]);

    let raw = malformed_builder.build();
    let result = ClnpPdu::parse(&raw);

    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));
}

#[test]
fn test_teardrop_clnp_integer_overflow_boundary_denied() {
    let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

    // Craft a CLNP PDU with segment_offset near u16::MAX (65530) so offset + payload overflows u16
    let mut raw = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_nsap, &src_nsap)
        .with_segmentation(1002, 65530, 60000)
        .with_payload(&[0xBB; 100])
        .build();

    // Manually tweak total_length in raw bytes to 65535 to trigger calculation check
    let header_len = raw[1] as usize;
    let seg_offset_pos = header_len - 4; // duid(2), offset(2)
    raw[seg_offset_pos] = 0xFF;
    raw[seg_offset_pos + 1] = 0xFE; // offset = 65534

    let result = ClnpPdu::parse(&raw);
    assert!(result.is_err());
}

#[test]
fn test_teardrop_clnp_segment_len_smaller_than_header_len_denied() {
    let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

    let mut raw = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_nsap, &src_nsap)
        .with_payload(&[0xCC; 50])
        .build();

    // Set segment_length bytes (offsets 5..7) to 5 bytes (smaller than header_length ~20 bytes)
    raw[5] = 0x00;
    raw[6] = 0x05;
    // Set checksum to 0x0000 (disabled per ISO 8473) so segment length check triggers
    raw[7] = 0x00;
    raw[8] = 0x00;

    let result = ClnpPdu::parse(&raw);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AeroError::InvalidHeaderLength { .. }));
}

#[test]
fn test_teardrop_cotp_length_indicator_overflow_denied() {
    let mut raw = CotpBuilder::new_dt(100, 1, true).with_payload(&[0x11, 0x22]).build();

    // Set Length Indicator byte (0) to 250 (exceeding actual 5 byte buffer size)
    raw[0] = 250;

    let result = CotpPdu::parse(&raw);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AeroError::BufferTooShort { .. }));
}

#[test]
fn test_teardrop_cotp_option_tlv_overflow_denied() {
    // Craft COTP PDU with an Option TLV whose length byte is 200 (exceeding option parameters slice)
    let raw = CotpBuilder::new_cr(100, aero_stack::CotpClass::Class4)
        .with_option(0xC0, &[0x0D])
        .with_option(0xC1, &[0xFF; 200]) // Truncate manually
        .build();

    let mut truncated_raw = raw[..15].to_vec();
    truncated_raw[0] = (truncated_raw.len() - 1) as u8; // Adjust LI

    let parsed = CotpPdu::parse(&truncated_raw).unwrap();
    // Options iterator must safely stop without panic or buffer over-read
    let opts: Vec<_> = parsed.options().collect();
    assert!(opts.is_empty() || opts.len() == 1);
}

#[test]
fn test_teardrop_esis_address_length_overflow_denied() {
    // Craft malformed ES-IS frame with address length 250 (exceeding max NSAP 20 bytes)
    let mut raw = vec![
        0x82, // ES-IS NLPID
        0x10, // Header length (16)
        0x01, // Version
        0x00, // Reserved
        0x02, // PDU Type ESH (0x02)
        0x00, 0x3C, // Holding time
        0x00, 0x00, // Checksum
        0x01, // Num addresses = 1
        250,  // Address len = 250 (OVERFLOW!)
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    ];
    raw[1] = raw.len() as u8;

    let result = EsisPdu::parse(&raw);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AeroError::InvalidAddressLength { .. }));
}

#[test]
fn test_teardrop_full_pipeline_malformed_packets_denied() {
    use aero_stack::{llc::sap, CONTROL_UI_FRAME};

    let allow_l2 = RuleBuilder::allow(100).layer(LAYER_L2_DATALINK).build();
    let allow_l3 = RuleBuilder::allow(200).layer(LAYER_L3_NETWORK).build();
    let allow_l4 = RuleBuilder::allow(300).layer(LAYER_L4_TRANSPORT).build();

    let engine = AeroFilterEngineBuilder::new()
        .with_rules(vec![allow_l2, allow_l3, allow_l4])
        .require_atn_security(false)
        .allow_clnp_sp(true)
        .build();

    // 1. Send Teardrop CLNP packet into pipeline
    let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

    let teardrop_clnp = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_nsap, &src_nsap)
        .with_segmentation(999, 800, 500) // Offset > Total length
        .build();

    let frame = LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&teardrop_clnp)
        .build();

    // Pipeline MUST DENY Teardrop packet automatically
    let action = engine.filter_pipeline(&frame);
    assert_eq!(action, FilterAction::Deny);

    // SOC metrics must reflect parse failure denial
    let snapshot = engine.soc_snapshot();
    assert!(snapshot.total_denies >= 1);
    assert!(snapshot.parse_fail_denies >= 1);
}

#[test]
fn test_rfc1858_first_fragment_min_header_requirement_denied() {
    let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

    // RFC 1858 §3.1: First fragment (offset = 0, MS = 1) with payload < 6 bytes (truncated L4 header)
    let mut builder = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_nsap, &src_nsap)
        .with_segmentation(5001, 0, 1000)
        .with_payload(&[0x11, 0x22]); // Only 2 bytes payload (smuggling attempt!)
    builder.ms = true;

    let raw = builder.build();
    let result = ClnpPdu::parse(&raw);

    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));
}

#[test]
fn test_rfc1858_non_zero_offset_l4_overwrite_prohibited() {
    let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

    // RFC 1858 §3.2: Non-zero offset fragment starting inside L4 header range (0 < offset < 6)
    let builder = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_nsap, &src_nsap)
        .with_segmentation(5002, 4, 1000) // Offset = 4 (overwrite L4 ports/refs!)
        .with_payload(&[0xAA; 50]);

    let raw = builder.build();
    let result = ClnpPdu::parse(&raw);

    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));
}

#[test]
fn test_stateful_reassembly_overlapping_fragments_denied() {
    use aero_stack::ClnpFlowReassembly;

    let mut reassembler = ClnpFlowReassembly::new(7001, 100);

    // 1. Add valid Fragment 1 [0..50]
    let frag1 = vec![0x11; 50];
    let res1 = reassembler.add_fragment(0, &frag1).unwrap();
    assert!(!res1); // Flow incomplete

    // 2. Add Overlapping Fragment 2 [40..90] (overlaps 10 bytes: 40..50)
    let frag2 = vec![0x22; 50];
    let res2 = reassembler.add_fragment(40, &frag2);

    assert!(res2.is_err());
    assert!(matches!(res2.unwrap_err(), AeroError::OverlappingSegmentOffset { .. }));

    // 3. Add Valid Non-Overlapping Fragment 2 [50..100] -> Complete!
    let frag3 = vec![0x33; 50];
    let res3 = reassembler.add_fragment(50, &frag3).unwrap();
    assert!(res3); // Reassembly complete without overlap!
}

