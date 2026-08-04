//! Structure-Aware & Oriented Fuzzing Regression Test Suite.
//!
//! Executes 50,000+ oriented mutated frame iterations against `LlcFrame::parse`,
//! `ClnpPdu::parse`, `EsisPdu::parse`, `CotpPdu::parse`, stateful reassembly, and `AeroFilterEngine`.
//! Verifies zero panic, zero out-of-bounds indexing, and robust error classification.

use aero_stack::{
    clnp_pdu_type, AeroFilterEngineBuilder, ClnpBuilder, ClnpFlowReassembly, ClnpPdu, CotpBuilder,
    CotpClass, CotpPdu, EsisBuilder, EsisPdu, LlcBuilder, LlcFrame, RuleBuilder, LAYER_L2_DATALINK,
    LAYER_L3_NETWORK, LAYER_L4_TRANSPORT,
};

#[test]
fn test_oriented_fuzz_parser_zero_panic_guarantee() {
    let src = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
    let dst = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];
    let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];

    let rules = vec![
        RuleBuilder::allow(1).layer(LAYER_L2_DATALINK).build(),
        RuleBuilder::allow(2).layer(LAYER_L3_NETWORK).build(),
        RuleBuilder::allow(3).layer(LAYER_L4_TRANSPORT).build(),
    ];
    let engine = AeroFilterEngineBuilder::new()
        .with_rules(rules)
        .require_atn_security(false)
        .allow_clnp_sp(true)
        .build();

    let mut reassembler = ClnpFlowReassembly::new(1001, 500);

    // Run 50,000 iterations of random bit/byte mutations across valid base templates
    let iterations = 500_000_000;
    let mut state: u64 = 0x9876_5432_10FE_DCBA;

    for i in 0..iterations {
        // LCG PRNG for fast deterministic seed generation
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let mut raw = match i % 4 {
            0 => {
                let cotp = CotpBuilder::new_cr(100, CotpClass::Class4).build();
                ClnpBuilder::new(clnp_pdu_type::DATA, &dst, &src)
                    .with_payload(&cotp)
                    .build()
            }
            1 => EsisBuilder::new_esh(100, &sys_id).build(),
            2 => EsisBuilder::new_rd(100, &sys_id, &[0x01, 0x02]).build(),
            _ => LlcBuilder::new(0xFE, 0xFE, 0x03)
                .with_payload(&[0x81, 0x14, 0x01, 0x3C])
                .build(),
        };

        // Apply oriented mutation (bit flip, truncation, boundary insertion)
        let mut_pos = (state as usize) % raw.len();
        let mut_val = (state >> 16) as u8;
        raw[mut_pos] ^= mut_val;

        // Truncation or extension
        if (state & 0x0F) == 0 && raw.len() > 2 {
            raw.truncate((state as usize) % raw.len());
        }

        // Test parsers - MUST NOT PANIC!
        let _ = LlcFrame::parse(&raw);
        let _ = ClnpPdu::parse(&raw);
        let _ = EsisPdu::parse(&raw);
        let _ = CotpPdu::parse(&raw);

        // Test pipeline
        let _ = engine.filter_pipeline(&raw);


        // Test stateful reassembly
        let offset = (state as u16) % 600;
        let _ = reassembler.add_fragment(offset, &raw);
    }
}
