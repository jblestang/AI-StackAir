//! Structure-Aware & Oriented Fuzzing Engine for AI-StackAir.
//!
//! Provides grammar-guided seed generators, oriented bit-flip / boundary mutators,
//! and fuzzer harnesses targeting LLC, CLNP, ES-IS, COTP, reassembly, and HiCuts pipeline.

use aero_stack::{
    clnp::{pdu_type as clnp_pdu, ClnpBuilder},
    cotp::{CotpBuilder, CotpClass},
    esis::EsisBuilder,
    llc::{sap, LlcBuilder, CONTROL_UI_FRAME},
};

use rand::rngs::SmallRng;
use rand::{Rng, RngCore, SeedableRng};


/// Oriented mutator that applies boundary-aware mutations to packet byte slices.
#[derive(Debug)]
pub struct OrientedMutator {
    rng: SmallRng,
}

impl OrientedMutator {
    /// Creates a new `OrientedMutator` with a specified PRNG seed.
    pub fn new(seed: u64) -> Self {
        Self {
            rng: SmallRng::seed_from_u64(seed),
        }
    }

    /// Mutates raw bytes by randomly flipping bits, modifying lengths, swapping bytes, or injecting boundary values.
    pub fn mutate_bytes(&mut self, data: &mut Vec<u8>) {
        if data.is_empty() {
            data.push(self.rng.gen());
            return;
        }

        let strategy = self.rng.gen_range(0..6);
        match strategy {
            0 => {
                // Bit flip
                let idx = self.rng.gen_range(0..data.len());
                let bit = 1 << self.rng.gen_range(0..8);
                data[idx] ^= bit;
            }
            1 => {
                // Byte replace with boundary value
                let idx = self.rng.gen_range(0..data.len());
                let boundaries = [0x00, 0x01, 0x02, 0x04, 0x06, 0x1C, 0x1E, 0x1F, 0x77, 0x80, 0x81, 0x82, 0xAA, 0xC5, 0xE0, 0xF0, 0xFE, 0xFF];
                data[idx] = boundaries[self.rng.gen_range(0..boundaries.len())];
            }
            2 => {
                // Truncate payload slice
                let new_len = self.rng.gen_range(0..data.len());
                data.truncate(new_len);
            }
            3 => {
                // Extend with random bytes
                let ext_len = self.rng.gen_range(1..=16);
                for _ in 0..ext_len {
                    let b = self.rng.gen();
                    data.push(b);
                }
            }
            4 => {
                // Swap adjacent bytes
                if data.len() >= 2 {
                    let idx = self.rng.gen_range(0..data.len() - 1);
                    data.swap(idx, idx + 1);
                }
            }
            _ => {
                // Header length indicator corruption
                if data.len() > 1 {
                    data[1] = self.rng.gen();
                }
            }
        }
    }

    /// Generates a valid structure-guided CLNP packet and mutates it with oriented boundary rules.
    pub fn generate_oriented_clnp(&mut self) -> Vec<u8> {
        let pdu_types = [clnp_pdu::DATA, clnp_pdu::ERROR_REPORT, clnp_pdu::ECHO_REQUEST, clnp_pdu::ECHO_RESPONSE, 0x99];
        let chosen_pdu = pdu_types[self.rng.gen_range(0..pdu_types.len())];

        let src = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
        let dst = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

        let mut builder = ClnpBuilder::new(chosen_pdu, &dst, &src);

        if self.rng.gen_bool(0.5) {
            let duid = self.rng.gen();
            let offset = if self.rng.gen_bool(0.2) { 5 } else { self.rng.gen_range(0..200) };
            let total = self.rng.gen_range(50..500);
            builder = builder.with_segmentation(duid, offset, total);
        }

        if self.rng.gen_bool(0.5) {
            builder = builder.with_security(&[0x01, 0x02, 0x03]);
        }
        if self.rng.gen_bool(0.3) {
            builder = builder.with_priority(self.rng.gen());
        }

        let payload_len = self.rng.gen_range(0..128);
        let mut payload = vec![0u8; payload_len];
        self.rng.fill_bytes(&mut payload);
        builder = builder.with_payload(&payload);

        let mut raw = builder.build();
        if self.rng.gen_bool(0.4) {
            self.mutate_bytes(&mut raw);
        }
        raw
    }

    /// Generates a valid structure-guided COTP packet and mutates it.
    pub fn generate_oriented_cotp(&mut self) -> Vec<u8> {
        let classes = [CotpClass::Class0, CotpClass::Class1, CotpClass::Class2, CotpClass::Class3, CotpClass::Class4];
        let chosen_class = classes[self.rng.gen_range(0..classes.len())];

        let pdu_type = self.rng.gen_range(0..5);
        let mut raw = match pdu_type {
            0 => CotpBuilder::new_cr(self.rng.gen(), chosen_class).build(),
            1 => CotpBuilder::new_cc(self.rng.gen(), self.rng.gen(), chosen_class).build(),
            2 => CotpBuilder::new_dr(self.rng.gen(), self.rng.gen()).build(),
            3 => CotpBuilder::new_dc(self.rng.gen(), self.rng.gen()).build(),
            _ => CotpBuilder::new_dt(self.rng.gen(), self.rng.gen(), self.rng.gen_bool(0.5)).build(),
        };

        if self.rng.gen_bool(0.4) {
            self.mutate_bytes(&mut raw);
        }
        raw
    }

    /// Generates a complete encapsulated LLC -> CLNP/ES-IS -> COTP frame with oriented mutations.
    pub fn generate_oriented_frame(&mut self) -> Vec<u8> {
        let inner_l3 = if self.rng.gen_bool(0.8) {
            let cotp = self.generate_oriented_cotp();
            let src = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
            let dst = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];
            ClnpBuilder::new(clnp_pdu::DATA, &dst, &src)
                .with_payload(&cotp)
                .build()
        } else {
            let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
            EsisBuilder::new_esh(100, &sys_id).build()
        };

        let mut frame = LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
            .with_payload(&inner_l3)
            .build();

        if self.rng.gen_bool(0.3) {
            self.mutate_bytes(&mut frame);
        }
        frame
    }
}
