#![no_std]
#![warn(missing_docs)]

//! Production & Cyber Ready Aeronautical Protocol Stack.
//!
//! Provides zero-copy parsing, frame building, Fletcher-16 checksum computation,
//! OSI layer (L2, L3, L4) HiCuts dynamic decision tree filtering, and SOC security audit logging with anti-overload rate limiting.

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod checksum;
pub mod clnp;
pub mod cotp;
pub mod error;
pub mod esis;
pub mod filter;
pub mod hicuts;
pub mod llc;

pub use checksum::{calculate_fletcher16_bytes, fletcher16, verify_fletcher16};
pub use clnp::{
    option_code as clnp_option_code, pdu_type as clnp_pdu_type, ClnpBuilder, ClnpFlowReassembly,
    ClnpOption, ClnpOptionIterator, ClnpPdu, NsapAddress, CLNP_NLPID, CLNP_VERSION,
    DEFAULT_CLNP_LIFETIME, MAX_NSAP_LEN, MIN_CLNP_HEADER_LEN,
};
pub use cotp::{
    option_code as cotp_option_code, tpdu_code as cotp_tpdu_code, CotpBuilder, CotpClass,
    CotpOption, CotpOptionIterator, CotpPdu, CREDIT_MASK, EOT_BITMASK, TPDU_CODE_MASK, TPDU_NR_MASK,
};
pub use error::AeroError;
pub use esis::{EsisBuilder, EsisPdu, DEFAULT_HOLDING_TIME, ESIS_NLPID, ESIS_VERSION, MIN_ESIS_HEADER_LEN};
pub use filter::{
    AeroFilterEngine, AeroFilterEngineBuilder, RuleBuilder, SocAuditMetrics, SocDenyReason,
    SocLogEntry, SocMetricsSnapshot, DEFAULT_RULE_PRIORITY, DEFAULT_SOC_BURST_THRESHOLD,
    DEFAULT_SOC_LOG_SAMPLE_INTERVAL, HIGH_RULE_PRIORITY,
};
pub use hicuts::{
    FilterAction, HiCutsConfig, HiCutsEngine, PacketTuple, Range, Rule, DEFAULT_BIN_SIZE,
    DEFAULT_NUM_CUTS, LAYER_L2_DATALINK, LAYER_L3_NETWORK, LAYER_L4_TRANSPORT, NUM_DIMENSIONS,
};
pub use llc::{
    LlcBuilder, LlcFrame, LlcFrameType, SnapHeader, CONTROL_I_FRAME_MASK, CONTROL_PF_BITMASK,
    CONTROL_S_FRAME_MASK, CONTROL_UI_FRAME, MIN_LLC_HEADER_LEN, SNAP_HEADER_LEN,
};
