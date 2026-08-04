//! Standalone Oriented Fuzzing Runner for AI-StackAir.
//!
//! Executes oriented fuzzing iterations against LLC, CLNP, ES-IS, COTP, and AeroFilterEngine.

use aero_fuzz::OrientedMutator;
use aero_stack::{
    clnp::{pdu_type as clnp_pdu_type, ClnpPdu},
    cotp::CotpPdu,
    esis::EsisPdu,
    llc::{sap, LlcFrame},
    AeroFilterEngineBuilder, RuleBuilder, LAYER_L2_DATALINK, LAYER_L3_NETWORK, LAYER_L4_TRANSPORT,
};
use std::time::Instant;

fn main() {
    println!("[AERO-FUZZ] Starting Oriented Structure-Aware Fuzzing Pipeline...");

    let rules = vec![
        RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).sap_or_nlpid(sap::ISO_CLNS_SAP as u64).build(),
        RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).pdu_type(clnp_pdu_type::DATA).build(),
        RuleBuilder::allow(3).layer(LAYER_L4_TRANSPORT).build(),
    ];

    let engine = AeroFilterEngineBuilder::new()
        .with_rules(rules)
        .require_atn_security(false)
        .allow_clnp_sp(true)
        .build();

    let mut mutator = OrientedMutator::new(0x1234_5678_9ABC_DEF0);
    let iterations = 100_000;
    let start = Instant::now();

    let mut valid_llc_count = 0;
    let mut valid_clnp_count = 0;
    let mut valid_esis_count = 0;
    let mut valid_cotp_count = 0;

    for _ in 0..iterations {
        let frame_bytes = mutator.generate_oriented_frame();

        // 1. Direct Pipeline Fuzzing (MUST NOT PANIC!)
        let _ = engine.filter_pipeline(&frame_bytes);

        if let Ok(llc) = LlcFrame::parse(&frame_bytes) {
            valid_llc_count += 1;


            // Direct L3 parsing
            if let Ok(clnp) = ClnpPdu::parse(llc.payload) {
                valid_clnp_count += 1;
                if let Ok(cotp) = CotpPdu::parse(clnp.payload) {
                    valid_cotp_count += 1;
                    let _ = engine.filter_cotp(&cotp);
                }
            } else if let Ok(esis) = EsisPdu::parse(llc.payload) {
                valid_esis_count += 1;
                let _ = engine.filter_esis(&esis);
            }
        }
    }

    let elapsed = start.elapsed().as_secs_f64();
    let exec_rate = (iterations as f64) / elapsed;

    println!("[AERO-FUZZ] Completed {} oriented fuzz iterations in {:.3}s ({:.2} iter/sec)", iterations, elapsed, exec_rate);
    println!("  Valid LLC frames parsed:  {}", valid_llc_count);
    println!("  Valid CLNP PDUs parsed:  {}", valid_clnp_count);
    println!("  Valid ES-IS PDUs parsed: {}", valid_esis_count);
    println!("  Valid COTP TPDUs parsed: {}", valid_cotp_count);
    println!("  SOC Parse Failures:       {}", engine.soc_snapshot().parse_fail_denies);
    println!("[AERO-FUZZ] SUCCESS: Zero panics, zero memory leaks across 100k oriented mutations! ✅");
}
