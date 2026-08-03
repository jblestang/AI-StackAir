#![no_std]

//! Frame Injector and Fuzzer Engine for LLC, CLNP, ES-IS, and COTP Aeronautical Protocols (`no_std` + `alloc`).

extern crate alloc;

use alloc::vec::Vec;
use aero_stack::{
    clnp::{pdu_type as clnp_type, ClnpBuilder},
    cotp::{CotpBuilder, CotpClass},
    esis::EsisBuilder,
    llc::{sap, LlcBuilder},
};

/// Target layer for injection & fuzzing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetLayer {
    Llc,
    Clnp,
    Esis,
    Cotp,
}

/// Legitimate Frame Generator.
pub struct LegitFrameGenerator;

impl LegitFrameGenerator {
    /// Generates a valid LLC frame.
    pub fn generate_llc() -> Vec<u8> {
        LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, 0x03)
            .with_payload(&[0x81, 0x14, 0x01])
            .build()
    }

    /// Generates a valid CLNP PDU.
    pub fn generate_clnp() -> Vec<u8> {
        let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
        let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];
        ClnpBuilder::new(clnp_type::DATA, &dst_nsap, &src_nsap)
            .with_payload(&[0xDE, 0xAD, 0xBE, 0xEF])
            .build()
    }

    /// Generates a valid ES-IS ESH PDU.
    pub fn generate_esis() -> Vec<u8> {
        let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
        EsisBuilder::new_esh(300, &sys_id).build()
    }

    /// Generates a valid COTP Connection Request (CR) TPDU.
    pub fn generate_cotp() -> Vec<u8> {
        CotpBuilder::new_cr(0x1234, CotpClass::Class4)
            .with_payload(&[0x01, 0x02, 0x03])
            .build()
    }
}

/// Cyber Fuzzer for generating illegitimate and mutated frames.
pub struct CyberFuzzer;

impl CyberFuzzer {
    /// Generates illegitimate frame variants for a given layer.
    pub fn generate_illegitimate(layer: TargetLayer, variant: u8) -> Vec<u8> {
        match layer {
            TargetLayer::Llc => match variant % 4 {
                0 => Vec::from([0xAA, 0xAA, 0x03, 0x00]), // Truncated SNAP header
                1 => Vec::from([0x00]),                   // Buffer underflow
                2 => Vec::from([0xFF, 0xFF, 0xFF, 0xFF]), // Invalid SAP controls
                _ => Vec::from([0xFE, 0xFE, 0x99]),       // Unsupported frame type
            },
            TargetLayer::Clnp => match variant % 4 {
                0 => {
                    let mut frame = LegitFrameGenerator::generate_clnp();
                    frame[0] = 0x99; // Corrupt NLPID magic byte
                    frame
                }
                1 => {
                    let mut frame = LegitFrameGenerator::generate_clnp();
                    frame[7] ^= 0xFF; // Corrupt Fletcher-16 checksum
                    frame
                }
                2 => {
                    let mut frame = LegitFrameGenerator::generate_clnp();
                    frame[1] = 0xFF; // Corrupt header length indicator (overflow)
                    frame
                }
                _ => Vec::from([0x81, 0x14, 0x01, 0x00, 0x1C, 0x00, 0x10, 0x00, 0x00, 0x25]), // Invalid NSAP length (37 bytes > 20)
            },
            TargetLayer::Esis => match variant % 4 {
                0 => {
                    let mut frame = LegitFrameGenerator::generate_esis();
                    frame[0] = 0x77; // Corrupt ES-IS NLPID
                    frame
                }
                1 => {
                    let mut frame = LegitFrameGenerator::generate_esis();
                    frame[7] ^= 0xFF; // Corrupt checksum
                    frame
                }
                2 => Vec::from([0x82, 0x09, 0x01, 0x00, 0x1F, 0x00, 0x0A, 0x00, 0x00]), // Invalid PDU type (0x1F)
                _ => Vec::from([0x82, 0x09]),                                          // Truncated header
            },
            TargetLayer::Cotp => match variant % 4 {
                0 => Vec::from([0x00]), // Empty LI byte
                1 => Vec::from([0x0A, 0x30, 0x00, 0x01]), // Undefined TPDU code (0x30)
                2 => Vec::from([0x05, 0xE0, 0x00, 0x01, 0x00, 0x01, 0x90]), // Invalid Class (Class 9)
                _ => Vec::from([0x04, 0xF0]), // Truncated DT header
            },
        }
    }
}
