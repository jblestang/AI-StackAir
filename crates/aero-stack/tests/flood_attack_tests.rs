//! 50 Mbps Flood Attack Throughput Verification Suite.
//!
//! Evaluates stack resilience and processing throughput under high-rate flood attacks
//! across Layer 2 (LLC), Layer 3 (CLNP & ES-IS), Layer 4 (COTP), and full pipeline encapsulation.

use aero_stack::{
    clnp::{pdu_type as clnp_pdu_type, ClnpBuilder, ClnpPdu},
    cotp::{CotpBuilder, CotpPdu},
    esis::{EsisBuilder, EsisPdu},
    llc::{sap, LlcBuilder, LlcFrame, CONTROL_UI_FRAME},
    AeroFilterEngineBuilder, FilterAction, RuleBuilder, LAYER_L2_DATALINK, LAYER_L3_NETWORK,
    LAYER_L4_TRANSPORT,
};
use std::time::Instant;

/// Required minimum throughput threshold under flood attack (50.0 Mbps).
pub const TARGET_MIN_THROUGHPUT_MBPS: f64 = 50.0;

/// Test iteration count for flood stress simulation.
pub const FLOOD_ITERATIONS: usize = 100_000;

#[test]
fn test_l2_llc_flood_attack_sustains_50mbps() {
    let rules = vec![
        RuleBuilder::allow(1)
            .layer(LAYER_L2_DATALINK)
            .sap_or_nlpid(((sap::ISO_CLNS_SAP as u64) << 8) | (sap::ISO_CLNS_SAP as u64))
            .build(),
    ];
    let engine = AeroFilterEngineBuilder::new()
        .with_rules(rules)
        .require_atn_security(false)
        .allow_clnp_sp(true)
        .build();

    let payload = [0xAA; 128]; // 128 bytes payload
    let raw_llc = LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&payload)
        .build();

    let total_bytes = raw_llc.len() * FLOOD_ITERATIONS;

    let start = Instant::now();
    for _ in 0..FLOOD_ITERATIONS {
        if let Ok(frame) = LlcFrame::parse(&raw_llc) {
            let _action = engine.filter_llc(&frame);
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let throughput_mbps = (total_bytes as f64 * 8.0) / (1_000_000.0 * elapsed);

    println!(
        "[L2 LLC Flood Performance] Processed {} bytes in {:.4}s -> {:.2} Mbps",
        total_bytes, elapsed, throughput_mbps
    );

    assert!(
        throughput_mbps >= TARGET_MIN_THROUGHPUT_MBPS,
        "L2 LLC flood throughput ({:.2} Mbps) below target threshold ({:.2} Mbps)",
        throughput_mbps,
        TARGET_MIN_THROUGHPUT_MBPS
    );
}

#[test]
fn test_l3_clnp_flood_attack_sustains_50mbps() {
    let rules = vec![
        RuleBuilder::allow(1)
            .layer(LAYER_L3_NETWORK)
            .pdu_type(clnp_pdu_type::DATA)
            .src_nsap(&[0x47, 0x00, 0x01])
            .build(),
    ];
    let engine = AeroFilterEngineBuilder::new()
        .with_rules(rules)
        .require_atn_security(false)
        .allow_clnp_sp(true)
        .build();

    let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];
    let payload = [0xBB; 256];

    let raw_clnp = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_nsap, &src_nsap)
        .with_payload(&payload)
        .build();

    let total_bytes = raw_clnp.len() * FLOOD_ITERATIONS;

    let start = Instant::now();
    for _ in 0..FLOOD_ITERATIONS {
        if let Ok(pdu) = ClnpPdu::parse(&raw_clnp) {
            let _action = engine.filter_clnp(&pdu);
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let throughput_mbps = (total_bytes as f64 * 8.0) / (1_000_000.0 * elapsed);

    println!(
        "[L3 CLNP Flood Performance] Processed {} bytes in {:.4}s -> {:.2} Mbps",
        total_bytes, elapsed, throughput_mbps
    );

    assert!(
        throughput_mbps >= TARGET_MIN_THROUGHPUT_MBPS,
        "L3 CLNP flood throughput ({:.2} Mbps) below target threshold ({:.2} Mbps)",
        throughput_mbps,
        TARGET_MIN_THROUGHPUT_MBPS
    );
}

#[test]
fn test_l3_esis_flood_attack_sustains_50mbps() {
    let rules = vec![
        RuleBuilder::allow(1)
            .layer(LAYER_L3_NETWORK)
            .pdu_type(aero_stack::esis::pdu_type::ESH)
            .build(),
    ];
    let engine = AeroFilterEngineBuilder::new()
        .with_rules(rules)
        .require_atn_security(false)
        .allow_clnp_sp(true)
        .build();

    let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
    let raw_esis = EsisBuilder::new_esh(300, &sys_id).build();

    let total_bytes = raw_esis.len() * FLOOD_ITERATIONS;

    let start = Instant::now();
    for _ in 0..FLOOD_ITERATIONS {
        if let Ok(pdu) = EsisPdu::parse(&raw_esis) {
            let _action = engine.filter_esis(&pdu);
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let throughput_mbps = (total_bytes as f64 * 8.0) / (1_000_000.0 * elapsed);

    println!(
        "[L3 ES-IS Flood Performance] Processed {} bytes in {:.4}s -> {:.2} Mbps",
        total_bytes, elapsed, throughput_mbps
    );

    assert!(
        throughput_mbps >= TARGET_MIN_THROUGHPUT_MBPS,
        "L3 ES-IS flood throughput ({:.2} Mbps) below target threshold ({:.2} Mbps)",
        throughput_mbps,
        TARGET_MIN_THROUGHPUT_MBPS
    );
}

#[test]
fn test_l4_cotp_flood_attack_sustains_50mbps() {
    let rules = vec![
        RuleBuilder::allow(1)
            .layer(LAYER_L4_TRANSPORT)
            .pdu_type(aero_stack::cotp::tpdu_code::DT)
            .build(),
    ];
    let engine = AeroFilterEngineBuilder::new()
        .with_rules(rules)
        .require_atn_security(false)
        .allow_clnp_sp(true)
        .build();

    let payload = [0xCC; 512];
    let raw_cotp = CotpBuilder::new_dt(100, 1, true)
        .with_payload(&payload)
        .build();

    let total_bytes = raw_cotp.len() * FLOOD_ITERATIONS;

    let start = Instant::now();
    for _ in 0..FLOOD_ITERATIONS {
        if let Ok(pdu) = CotpPdu::parse(&raw_cotp) {
            let _action = engine.filter_cotp(&pdu);
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let throughput_mbps = (total_bytes as f64 * 8.0) / (1_000_000.0 * elapsed);

    println!(
        "[L4 COTP Flood Performance] Processed {} bytes in {:.4}s -> {:.2} Mbps",
        total_bytes, elapsed, throughput_mbps
    );

    assert!(
        throughput_mbps >= TARGET_MIN_THROUGHPUT_MBPS,
        "L4 COTP flood throughput ({:.2} Mbps) below target threshold ({:.2} Mbps)",
        throughput_mbps,
        TARGET_MIN_THROUGHPUT_MBPS
    );
}

#[test]
fn test_full_pipeline_encapsulated_flood_attack_sustains_50mbps() {
    let rules = vec![
        RuleBuilder::allow(1)
            .layer(LAYER_L2_DATALINK)
            .sap_or_nlpid(((sap::ISO_CLNS_SAP as u64) << 8) | (sap::ISO_CLNS_SAP as u64))
            .build(),
        RuleBuilder::allow(2)
            .layer(LAYER_L3_NETWORK)
            .pdu_type(clnp_pdu_type::DATA)
            .src_nsap(&[0x47, 0x00, 0x01, 0x02, 0x03, 0x04])
            .build(),
        RuleBuilder::allow(3)
            .layer(LAYER_L4_TRANSPORT)
            .pdu_type(aero_stack::cotp::tpdu_code::DT)
            .build(),
    ];
    let engine = AeroFilterEngineBuilder::new()
        .with_rules(rules)
        .require_atn_security(false)
        .allow_clnp_sp(true)
        .build();

    // Construct COTP payload inside CLNP payload inside LLC frame
    let cotp_raw = CotpBuilder::new_dt(0x1234, 1, true)
        .with_payload(&[0x41, 0x54, 0x4E, 0x20, 0x44, 0x41, 0x54, 0x41])
        .build();

    let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];
    let clnp_raw = ClnpBuilder::new(clnp_pdu_type::DATA, &dst_nsap, &src_nsap)
        .with_payload(&cotp_raw)
        .build();

    let raw_pipeline_frame = LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
        .with_payload(&clnp_raw)
        .build();

    let total_bytes = raw_pipeline_frame.len() * FLOOD_ITERATIONS;

    let start = Instant::now();
    for _ in 0..FLOOD_ITERATIONS {
        let action = engine.filter_pipeline(&raw_pipeline_frame);
        assert_eq!(action, FilterAction::Allow);
    }
    let elapsed = start.elapsed().as_secs_f64();
    let throughput_mbps = (total_bytes as f64 * 8.0) / (1_000_000.0 * elapsed);

    println!(
        "[Full Stack Pipeline Flood Performance] Processed {} bytes in {:.4}s -> {:.2} Mbps",
        total_bytes, elapsed, throughput_mbps
    );

    assert!(
        throughput_mbps >= TARGET_MIN_THROUGHPUT_MBPS,
        "Full Stack Pipeline flood throughput ({:.2} Mbps) below target threshold ({:.2} Mbps)",
        throughput_mbps,
        TARGET_MIN_THROUGHPUT_MBPS
    );
}
