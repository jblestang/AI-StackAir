//! OSI / ATN Layer-Specific Cyber Filtering Engines (L2 DataLink LLC, L3 Network CLNP/ES-IS, L4 Transport COTP).
//!
//! Enforces strict Deny-All-By-Default security posture across OSI stack layers (L2, L3, L4),
//! supporting per-layer protocol-specific HiCuts decision tree configurations, SOC Security Operations Center audit logging,
//! and lock-free **Atomic Double-Buffering (Flip-Flop)** dynamic rule updates.

use crate::clnp::{ClnpPdu, CLNP_NLPID};
use crate::cotp::CotpPdu;
use crate::error::AeroError;
use crate::esis::{EsisPdu, ESIS_NLPID};
use crate::hicuts::{
    dim, FilterAction, HiCutsConfig, HiCutsEngine, PacketTuple, Range, Rule, LAYER_L2_DATALINK,
    LAYER_L3_NETWORK, LAYER_L4_TRANSPORT,
};
use crate::llc::{sap, LlcFrame};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

/// Default rule priority assigned when building matching rules.
pub const DEFAULT_RULE_PRIORITY: u32 = 10;

/// High rule priority override value.
pub const HIGH_RULE_PRIORITY: u32 = 100;

/// Default log sampling interval for SOC overload protection (emit log alert every N denies).
pub const DEFAULT_SOC_LOG_SAMPLE_INTERVAL: u64 = 100;

/// Initial un-throttled log burst count (first N denies logged immediately).
pub const DEFAULT_SOC_BURST_THRESHOLD: u64 = 10;

/// Reason for a packet denial event logged for SOC audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocDenyReason {
    /// Zero-copy protocol parser failure or corrupted buffer
    ParseFailure(AeroError),
    /// No matching rule found in HiCuts decision tree (Default-Deny)
    DefaultDeny,
    /// Packet matched an explicit DENY rule with ID
    RuleDeny(u32),
}


/// A structured Security Operations Center (SOC) Log Event Entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocLogEntry {
    /// Target OSI Layer ID (2=L2 DataLink, 3=L3 Network, 4=L4 Transport)
    pub layer: u64,
    /// Reason for denial
    pub reason: SocDenyReason,
    /// Total cumulative denies recorded across all layers
    pub total_denies: u64,
    /// Number of suppressed duplicate logs since last emitted alert
    pub suppressed_logs: u64,
}

/// Lock-free atomic metrics counter suite for SOC security auditing.
#[derive(Debug)]
pub struct SocAuditMetrics {
    /// Total cumulative denies recorded across the entire stack
    pub total_denies: AtomicU64,
    /// Layer 2 Data Link cumulative denies
    pub l2_denies: AtomicU64,
    /// Layer 3 Network cumulative denies
    pub l3_denies: AtomicU64,
    /// Layer 4 Transport cumulative denies
    pub l4_denies: AtomicU64,
    /// Parser failure / corruption denies
    pub parse_fail_denies: AtomicU64,
    /// Total suppressed log alerts due to anti-overload rate limiting
    pub suppressed_logs: AtomicU64,
    /// Sampling interval for log alert emission
    pub sample_interval: u64,
    /// Initial burst limit for un-throttled logging
    pub burst_threshold: u64,
}

impl Default for SocAuditMetrics {
    fn default() -> Self {
        Self {
            total_denies: AtomicU64::new(0),
            l2_denies: AtomicU64::new(0),
            l3_denies: AtomicU64::new(0),
            l4_denies: AtomicU64::new(0),
            parse_fail_denies: AtomicU64::new(0),
            suppressed_logs: AtomicU64::new(0),
            sample_interval: DEFAULT_SOC_LOG_SAMPLE_INTERVAL,
            burst_threshold: DEFAULT_SOC_BURST_THRESHOLD,
        }
    }
}

/// Point-in-time immutable snapshot of SOC security metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocMetricsSnapshot {
    /// Total cumulative denies recorded across all layers
    pub total_denies: u64,
    /// Layer 2 cumulative denies
    pub l2_denies: u64,
    /// Layer 3 cumulative denies
    pub l3_denies: u64,
    /// Layer 4 cumulative denies
    pub l4_denies: u64,
    /// Parser failure denies
    pub parse_fail_denies: u64,
    /// Total suppressed log alerts
    pub suppressed_logs: u64,
}

/// Internal immutable snapshot of per-layer HiCuts classifiers and rules for double-buffering.
#[derive(Debug)]
pub struct EngineState {
    /// Layer 2 (Data Link) LLC HiCuts classifier
    pub l2_hicuts: HiCutsEngine,
    /// Layer 3 (Network Layer) CLNP/ES-IS HiCuts classifier
    pub l3_hicuts: HiCutsEngine,
    /// Layer 4 (Transport Layer) COTP HiCuts classifier
    pub l4_hicuts: HiCutsEngine,
    /// Active rule set
    pub rules: Vec<Rule>,
    /// Buffer identifier (0 for Buffer A, 1 for Buffer B)
    pub buffer_id: u32,
}

/// High-level Lock-Free Atomic Aeronautical Filter Engine supporting Dynamic Rule Updates & Flip/Flop Double Buffering.
#[derive(Debug)]
pub struct AeroFilterEngine {
    /// Atomic raw pointer to active `EngineState` (Double-Buffering Flip/Flop)
    active_ptr: AtomicPtr<EngineState>,
    /// Per-layer HiCuts L2 configuration template
    pub l2_config: HiCutsConfig,
    /// Per-layer HiCuts L3 configuration template
    pub l3_config: HiCutsConfig,
    /// Per-layer HiCuts L4 configuration template
    pub l4_config: HiCutsConfig,
    /// Optional whitelist of authorized CLNP parameter option codes
    pub allowed_clnp_options: Option<Vec<u8>>,
    /// Optional whitelist of authorized COTP parameter option codes
    pub allowed_cotp_options: Option<Vec<u8>>,
    /// Flag indicating whether CLNP Segmentation Permitted (SP=1) is denied by default
    pub deny_clnp_sp: bool,
    /// Flag indicating whether ATN Security parameter option (0xC5) is required by default
    pub require_atn_security: bool,
    /// Flag indicating whether ES-IS Redirect (RD) PDU type (0x06) is denied by default
    pub deny_esis_rd: bool,
    /// Thread-safe lock-free SOC metrics controller
    pub soc_metrics: Arc<SocAuditMetrics>,
}


impl AeroFilterEngine {
    /// Creates a new `AeroFilterEngine` with initial rules and per-layer HiCuts configurations.
    pub fn new(rules: Vec<Rule>) -> Self {
        AeroFilterEngineBuilder::new().with_rules(rules).build()
    }

    /// Helper to build an `EngineState` from a rule vector and buffer ID.
    fn build_state(rules: Vec<Rule>, l2_config: HiCutsConfig, l3_config: HiCutsConfig, l4_config: HiCutsConfig, buffer_id: u32) -> Box<EngineState> {
        let l2_rules: Vec<Rule> = rules.iter().filter(|r| r.ranges[dim::LAYER].intersects(&Range::exact(LAYER_L2_DATALINK))).cloned().collect();
        let l3_rules: Vec<Rule> = rules.iter().filter(|r| r.ranges[dim::LAYER].intersects(&Range::exact(LAYER_L3_NETWORK))).cloned().collect();
        let l4_rules: Vec<Rule> = rules.iter().filter(|r| r.ranges[dim::LAYER].intersects(&Range::exact(LAYER_L4_TRANSPORT))).cloned().collect();

        Box::new(EngineState {
            l2_hicuts: HiCutsEngine::build(l2_rules, l2_config),
            l3_hicuts: HiCutsEngine::build(l3_rules, l3_config),
            l4_hicuts: HiCutsEngine::build(l4_rules, l4_config),
            rules,
            buffer_id,
        })
    }

    /// Accesses the active `EngineState` snapshot for lock-free read operations.
    #[inline]
    fn state(&self) -> &EngineState {
        let ptr = self.active_ptr.load(Ordering::Acquire);
        unsafe { &*ptr }
    }

    /// Returns the currently active buffer ID (0 for Buffer A, 1 for Buffer B).
    pub fn active_buffer_id(&self) -> u32 {
        self.state().buffer_id
    }

    /// Returns a copy of the active rule vector.
    pub fn get_rules(&self) -> Vec<Rule> {
        self.state().rules.clone()
    }

    /// Dynamically adds a new rule, builds a new HiCuts state in the staging buffer, and performs an ATOMIC FLIP/FLOP pointer swap.
    ///
    /// Returns the new total rule count and the new active buffer ID.
    pub fn add_rule(&self, rule: Rule) -> (usize, u32) {
        let current_state = self.state();
        let mut new_rules = current_state.rules.clone();
        new_rules.retain(|r| r.id != rule.id); // Replace if ID exists
        new_rules.push(rule);

        let next_buffer_id = if current_state.buffer_id == 0 { 1 } else { 0 };
        let new_state = Self::build_state(new_rules, self.l2_config, self.l3_config, self.l4_config, next_buffer_id);
        
        let new_raw = Box::into_raw(new_state);
        let old_raw = self.active_ptr.swap(new_raw, Ordering::AcqRel);

        let active_state = unsafe { &*new_raw };
        let total_count = active_state.rules.len();
        let active_buf = active_state.buffer_id;

        if !old_raw.is_null() {
            unsafe { drop(Box::from_raw(old_raw)); }
        }

        (total_count, active_buf)
    }

    /// Dynamically removes a rule by ID, rebuilds HiCuts decision trees in staging, and ATOMICALLY FLIP/FLOPS buffers.
    ///
    /// Returns `true` if a rule was removed, `false` otherwise.
    pub fn remove_rule(&self, rule_id: u32) -> bool {
        let current_state = self.state();
        if !current_state.rules.iter().any(|r| r.id == rule_id) {
            return false;
        }

        let mut new_rules = current_state.rules.clone();
        new_rules.retain(|r| r.id != rule_id);

        let next_buffer_id = if current_state.buffer_id == 0 { 1 } else { 0 };
        let new_state = Self::build_state(new_rules, self.l2_config, self.l3_config, self.l4_config, next_buffer_id);

        let new_raw = Box::into_raw(new_state);
        let old_raw = self.active_ptr.swap(new_raw, Ordering::AcqRel);

        if !old_raw.is_null() {
            unsafe { drop(Box::from_raw(old_raw)); }
        }

        true
    }

    /// Atomically replaces the entire rule set with new rules and performs an ATOMIC FLIP/FLOP swap.
    pub fn set_rules(&self, rules: Vec<Rule>) -> u32 {
        let current_state = self.state();
        let next_buffer_id = if current_state.buffer_id == 0 { 1 } else { 0 };
        let new_state = Self::build_state(rules, self.l2_config, self.l3_config, self.l4_config, next_buffer_id);

        let new_raw = Box::into_raw(new_state);
        let old_raw = self.active_ptr.swap(new_raw, Ordering::AcqRel);

        let active_buf = unsafe { (*new_raw).buffer_id };

        if !old_raw.is_null() {
            unsafe { drop(Box::from_raw(old_raw)); }
        }

        active_buf
    }

    /// Forces a manual atomic buffer Flip/Flop swap of the active rules.
    pub fn flip_flop(&self) -> u32 {
        let current_rules = self.get_rules();
        self.set_rules(current_rules)
    }

    /// Returns a point-in-time snapshot of SOC security audit counters.
    pub fn soc_snapshot(&self) -> SocMetricsSnapshot {
        SocMetricsSnapshot {
            total_denies: self.soc_metrics.total_denies.load(Ordering::Relaxed),
            l2_denies: self.soc_metrics.l2_denies.load(Ordering::Relaxed),
            l3_denies: self.soc_metrics.l3_denies.load(Ordering::Relaxed),
            l4_denies: self.soc_metrics.l4_denies.load(Ordering::Relaxed),
            parse_fail_denies: self.soc_metrics.parse_fail_denies.load(Ordering::Relaxed),
            suppressed_logs: self.soc_metrics.suppressed_logs.load(Ordering::Relaxed),
        }
    }


    /// Records a security deny event with rate-limited SOC audit logging.
    pub fn record_deny(&self, layer: u64, reason: SocDenyReason) -> Option<SocMetricsSnapshot> {

        let total = self.soc_metrics.total_denies.fetch_add(1, Ordering::Relaxed) + 1;

        match layer {
            LAYER_L2_DATALINK => { self.soc_metrics.l2_denies.fetch_add(1, Ordering::Relaxed); }
            LAYER_L3_NETWORK => { self.soc_metrics.l3_denies.fetch_add(1, Ordering::Relaxed); }
            LAYER_L4_TRANSPORT => { self.soc_metrics.l4_denies.fetch_add(1, Ordering::Relaxed); }
            _ => {}
        }

        if matches!(reason, SocDenyReason::ParseFailure(_)) {
            self.soc_metrics.parse_fail_denies.fetch_add(1, Ordering::Relaxed);
        }

        let should_log = if total <= self.soc_metrics.burst_threshold {
            true
        } else if self.soc_metrics.sample_interval > 0 {
            total % self.soc_metrics.sample_interval == 0
        } else {
            false
        };

        if should_log {
            let snap = SocMetricsSnapshot {
                total_denies: total,
                l2_denies: self.soc_metrics.l2_denies.load(Ordering::Relaxed),
                l3_denies: self.soc_metrics.l3_denies.load(Ordering::Relaxed),
                l4_denies: self.soc_metrics.l4_denies.load(Ordering::Relaxed),
                parse_fail_denies: self.soc_metrics.parse_fail_denies.load(Ordering::Relaxed),
                suppressed_logs: self.soc_metrics.suppressed_logs.load(Ordering::Relaxed),
            };

            #[cfg(feature = "std")]
            {
                extern crate std;
                std::eprintln!("[SOC AUDIT ALERT] Deny Event! Layer: {} | Reason: {:?} | Metrics: {:?}", layer, reason, snap);
            }



            Some(snap)
        } else {
            self.soc_metrics.suppressed_logs.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// Evaluates a Layer 2 LLC Frame against the active L2 Data Link HiCuts engine.
    pub fn filter_llc(&self, frame: &LlcFrame<'_>) -> FilterAction {
        let tuple = PacketTuple::new(
            LAYER_L2_DATALINK,
            frame.dsap as u64,
            frame.ssap as u64,
            0,
            0,
            0,
        );
        let action = self.state().l2_hicuts.classify(&tuple);
        if action == FilterAction::Deny {
            let _ = self.record_deny(LAYER_L2_DATALINK, SocDenyReason::DefaultDeny);
        }
        action
    }

    /// Evaluates a Layer 3 CLNP PDU against the active L3 Network HiCuts engine and option whitelist policies.
    pub fn filter_clnp(&self, pdu: &ClnpPdu<'_>) -> FilterAction {
        // Policy Check: Deny CLNP Segmentation Permitted (SP=1) packets by default
        if self.deny_clnp_sp && pdu.is_segmentation_permitted() {
            let _ = self.record_deny(LAYER_L3_NETWORK, SocDenyReason::RuleDeny(9997));
            return FilterAction::Deny;
        }

        if let Some(allowed_options) = &self.allowed_clnp_options {
            if pdu.has_unauthorized_options(allowed_options) {
                let _ = self.record_deny(LAYER_L3_NETWORK, SocDenyReason::RuleDeny(9998));
                return FilterAction::Deny;
            }
        }

        let src_u64 = bytes_to_u64(pdu.src_nsap.as_bytes());
        let dst_u64 = bytes_to_u64(pdu.dst_nsap.as_bytes());

        let tuple = PacketTuple::new(
            LAYER_L3_NETWORK,
            CLNP_NLPID as u64,
            src_u64,
            dst_u64,
            pdu.pdu_type as u64,
            0,
        );
        let action = self.state().l3_hicuts.classify(&tuple);
        if action == FilterAction::Deny {
            let _ = self.record_deny(LAYER_L3_NETWORK, SocDenyReason::DefaultDeny);
        }
        action
    }

    /// Evaluates a Layer 3 ES-IS PDU against the active L3 Network HiCuts engine.
    pub fn filter_esis(&self, pdu: &EsisPdu<'_>) -> FilterAction {
        if self.deny_esis_rd && pdu.pdu_type == crate::esis::pdu_type::RD {
            let _ = self.record_deny(LAYER_L3_NETWORK, SocDenyReason::RuleDeny(9995));
            return FilterAction::Deny;
        }

        let src_u64 = bytes_to_u64(pdu.source_or_system_id);

        let tuple = PacketTuple::new(
            LAYER_L3_NETWORK,
            ESIS_NLPID as u64,
            src_u64,
            0,
            pdu.pdu_type as u64,
            0,
        );
        let action = self.state().l3_hicuts.classify(&tuple);
        if action == FilterAction::Deny {
            let _ = self.record_deny(LAYER_L3_NETWORK, SocDenyReason::DefaultDeny);
        }
        action
    }

    /// Evaluates a Layer 4 COTP PDU against the active L4 Transport HiCuts engine and option authorization whitelist.
    pub fn filter_cotp(&self, pdu: &CotpPdu<'_>) -> FilterAction {
        // Policy Check: Require ATN Security Parameter (0xC5) by default
        if self.require_atn_security && !pdu.has_security_option() {
            let _ = self.record_deny(LAYER_L4_TRANSPORT, SocDenyReason::RuleDeny(9996));
            return FilterAction::Deny;
        }

        if let Some(allowed_options) = &self.allowed_cotp_options {
            if pdu.has_unauthorized_options(allowed_options) {
                let _ = self.record_deny(LAYER_L4_TRANSPORT, SocDenyReason::RuleDeny(9999));
                return FilterAction::Deny;
            }
        }

        let ref_val = ((pdu.dst_ref as u64) << 16) | (pdu.src_ref as u64);

        let tuple = PacketTuple::new(
            LAYER_L4_TRANSPORT,
            0,
            0,
            0,
            pdu.tpdu_code as u64,
            ref_val,
        );
        let action = self.state().l4_hicuts.classify(&tuple);
        if action == FilterAction::Deny {
            let _ = self.record_deny(LAYER_L4_TRANSPORT, SocDenyReason::DefaultDeny);
        }
        action
    }

    /// Complete OSI Stack Pipeline Inspection: L2 LLC -> L3 Network (CLNP/ESIS) -> L4 Transport (COTP).
    pub fn filter_pipeline(&self, raw_buffer: &[u8]) -> FilterAction {
        let llc_frame = match LlcFrame::parse(raw_buffer) {
            Ok(f) => f,
            Err(e) => {
                let _ = self.record_deny(LAYER_L2_DATALINK, SocDenyReason::ParseFailure(e));
                return FilterAction::Deny;
            }
        };

        if self.filter_llc(&llc_frame) == FilterAction::Deny {
            return FilterAction::Deny;
        }

        // Check if LLC carries ISO Network layer payload
        if llc_frame.dsap == sap::ISO_CLNS_SAP || llc_frame.ssap == sap::ISO_CLNS_SAP {
            if llc_frame.payload.is_empty() {
                let _ = self.record_deny(
                    LAYER_L3_NETWORK,
                    SocDenyReason::ParseFailure(AeroError::BufferTooShort { payload: raw_buffer.to_vec() }),
                );
                return FilterAction::Deny;
            }

            let nlpid = llc_frame.payload[0];
            match nlpid {
                CLNP_NLPID => {
                    let clnp_pdu = match ClnpPdu::parse(llc_frame.payload) {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = self.record_deny(LAYER_L3_NETWORK, SocDenyReason::ParseFailure(e));
                            return FilterAction::Deny;
                        }
                    };

                    if self.filter_clnp(&clnp_pdu) == FilterAction::Deny {
                        return FilterAction::Deny;
                    }

                    // If CLNP payload contains COTP Transport PDU, inspect L4
                    if !clnp_pdu.payload.is_empty() {
                        match CotpPdu::parse(clnp_pdu.payload) {
                            Ok(cotp_pdu) => {
                                if self.filter_cotp(&cotp_pdu) == FilterAction::Deny {
                                    return FilterAction::Deny;
                                }
                            }
                            Err(e) => {
                                let _ = self.record_deny(LAYER_L4_TRANSPORT, SocDenyReason::ParseFailure(e));
                                return FilterAction::Deny;
                            }
                        }
                    }
                }
                ESIS_NLPID => {
                    let esis_pdu = match EsisPdu::parse(llc_frame.payload) {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = self.record_deny(LAYER_L3_NETWORK, SocDenyReason::ParseFailure(e));
                            return FilterAction::Deny;
                        }
                    };

                    if self.filter_esis(&esis_pdu) == FilterAction::Deny {
                        return FilterAction::Deny;
                    }
                }
                _ => {
                    let _ = self.record_deny(
                        LAYER_L3_NETWORK,
                        SocDenyReason::ParseFailure(AeroError::InvalidProtocolId {
                            id: nlpid,
                            payload: llc_frame.payload.to_vec(),
                        }),
                    );
                    return FilterAction::Deny;
                }
            }
        }

        FilterAction::Allow
    }
}

impl Drop for AeroFilterEngine {
    fn drop(&mut self) {
        let ptr = self.active_ptr.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !ptr.is_null() {
            unsafe { drop(Box::from_raw(ptr)); }
        }
    }
}

/// Builder for constructing an `AeroFilterEngine` with per-layer (L2, L3, L4) HiCuts configurations and security policies.
#[derive(Debug, Clone)]
pub struct AeroFilterEngineBuilder {
    l2_config: HiCutsConfig,
    l3_config: HiCutsConfig,
    l4_config: HiCutsConfig,
    rules: Vec<Rule>,
    allowed_clnp_options: Option<Vec<u8>>,
    allowed_cotp_options: Option<Vec<u8>>,
    deny_clnp_sp: bool,
    require_atn_security: bool,
    deny_esis_rd: bool,
    sample_interval: u64,
    burst_threshold: u64,
}

impl Default for AeroFilterEngineBuilder {
    fn default() -> Self {
        Self {
            l2_config: HiCutsConfig::default(),
            l3_config: HiCutsConfig::default(),
            l4_config: HiCutsConfig::default(),
            rules: Vec::new(),
            allowed_clnp_options: None,
            allowed_cotp_options: None,
            deny_clnp_sp: true, // DENIED BY DEFAULT
            require_atn_security: true, // REQUIRED BY DEFAULT
            deny_esis_rd: false, // ALLOWED BY DEFAULT UNLESS EXPLICITLY DENIED
            sample_interval: DEFAULT_SOC_LOG_SAMPLE_INTERVAL,
            burst_threshold: DEFAULT_SOC_BURST_THRESHOLD,
        }
    }
}

impl AeroFilterEngineBuilder {
    /// Creates a new builder with default per-layer HiCuts configurations, SOC settings, and default security policies.
    pub fn new() -> Self {
        Self::default()
    }

    /// Customizes Layer 2 (Data Link LLC) HiCuts configuration.
    pub fn with_l2_config(mut self, config: HiCutsConfig) -> Self {
        self.l2_config = config;
        self
    }

    /// Customizes Layer 3 (Network CLNP/ES-IS) HiCuts configuration.
    pub fn with_l3_config(mut self, config: HiCutsConfig) -> Self {
        self.l3_config = config;
        self
    }

    /// Customizes Layer 4 (Transport COTP) HiCuts configuration.
    pub fn with_l4_config(mut self, config: HiCutsConfig) -> Self {
        self.l4_config = config;
        self
    }

    /// Sets the active firewall rules for all layers.
    pub fn with_rules(mut self, rules: Vec<Rule>) -> Self {
        self.rules = rules;
        self
    }

    /// Appends an iterator or collection of rules (e.g. from `pdu_types`) to the firewall rule set.
    pub fn with_rule_set<I: IntoIterator<Item = Rule>>(mut self, rules: I) -> Self {
        self.rules.extend(rules);
        self
    }

    /// Configures a whitelist of authorized CLNP parameter option codes (e.g. `clnp_option_code::PRIORITY`, `SECURITY_PARAMETERS`).
    pub fn with_allowed_clnp_options(mut self, options: &[u8]) -> Self {
        self.allowed_clnp_options = Some(options.to_vec());
        self
    }

    /// Configures a whitelist of authorized COTP parameter option codes (e.g. `option_code::MAX_TPDU_SIZE`, `CALLING_TSAP`).
    pub fn with_allowed_cotp_options(mut self, options: &[u8]) -> Self {
        self.allowed_cotp_options = Some(options.to_vec());
        self
    }

    /// Toggles CLNP Segmentation Permitted (SP=1) Denial Policy (default is true: SP denied).
    pub fn with_deny_clnp_sp(mut self, deny: bool) -> Self {
        self.deny_clnp_sp = deny;
        self
    }

    /// Allows or denies CLNP Segmentation Permitted (SP=1) packets (convenience method).
    pub fn allow_clnp_sp(mut self, allow: bool) -> Self {
        self.deny_clnp_sp = !allow;
        self
    }

    /// Toggles ES-IS Redirect (RD) PDU Type Denial Policy (default is false: RD allowed unless denied by rule or flag).
    pub fn with_deny_esis_rd(mut self, deny: bool) -> Self {
        self.deny_esis_rd = deny;
        self
    }

    /// Explicitly denies or allows ES-IS Redirect (RD) PDU type (convenience method).
    pub fn deny_esis_rd(mut self, deny: bool) -> Self {
        self.deny_esis_rd = deny;
        self
    }

    /// Toggles Mandatory ATN Security Parameter Option (0xC5) enforcement (default is true: ATN Security required).
    pub fn with_require_atn_security(mut self, required: bool) -> Self {
        self.require_atn_security = required;
        self
    }

    /// Explicitly requires or waives ATN Security parameter requirement (convenience method).
    pub fn require_atn_security(mut self, required: bool) -> Self {
        self.require_atn_security = required;
        self
    }

    /// Customizes the SOC logging sampling interval for anti-overload rate limiting.
    pub fn with_soc_sample_interval(mut self, interval: u64) -> Self {
        self.sample_interval = interval;
        self
    }

    /// Customizes the SOC initial un-throttled burst threshold.
    pub fn with_soc_burst_threshold(mut self, threshold: u64) -> Self {
        self.burst_threshold = threshold;
        self
    }

    /// Builds the `AeroFilterEngine` with atomic double buffering and per-layer HiCuts decision trees.
    pub fn build(self) -> AeroFilterEngine {
        let soc_metrics = Arc::new(SocAuditMetrics {
            total_denies: AtomicU64::new(0),
            l2_denies: AtomicU64::new(0),
            l3_denies: AtomicU64::new(0),
            l4_denies: AtomicU64::new(0),
            parse_fail_denies: AtomicU64::new(0),
            suppressed_logs: AtomicU64::new(0),
            sample_interval: self.sample_interval,
            burst_threshold: self.burst_threshold,
        });

        let initial_state = AeroFilterEngine::build_state(
            self.rules,
            self.l2_config,
            self.l3_config,
            self.l4_config,
            0, // Initial Buffer A (ID = 0)
        );

        AeroFilterEngine {
            active_ptr: AtomicPtr::new(Box::into_raw(initial_state)),
            l2_config: self.l2_config,
            l3_config: self.l3_config,
            l4_config: self.l4_config,
            allowed_clnp_options: self.allowed_clnp_options,
            allowed_cotp_options: self.allowed_cotp_options,
            deny_clnp_sp: self.deny_clnp_sp,
            require_atn_security: self.require_atn_security,
            deny_esis_rd: self.deny_esis_rd,
            soc_metrics,
        }
    }
}

/// Helper function to convert first 8 bytes of NSAP or System ID into u64.

fn bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let len = core::cmp::min(bytes.len(), 8);
    buf[..len].copy_from_slice(&bytes[..len]);
    u64::from_be_bytes(buf)
}

/// Helper builder to generate common security rules.
#[derive(Debug, Clone)]
pub struct RuleBuilder {
    id: u32,
    ranges: [Range; 6],
    action: FilterAction,
    priority: u32,
}

impl RuleBuilder {
    /// Creates an ALLOW rule builder.
    pub fn allow(id: u32) -> Self {
        Self {
            id,
            ranges: [Range::wildcard(); 6],
            action: FilterAction::Allow,
            priority: DEFAULT_RULE_PRIORITY,
        }
    }

    /// Creates a DENY rule builder.
    pub fn deny(id: u32) -> Self {
        Self {
            id,
            ranges: [Range::wildcard(); 6],
            action: FilterAction::Deny,
            priority: DEFAULT_RULE_PRIORITY,
        }
    }

    /// Constrains rule to a target OSI layer ID (2=L2 DataLink, 3=L3 Network, 4=L4 Transport).
    pub fn layer(mut self, l: u64) -> Self {
        self.ranges[dim::LAYER] = Range::exact(l);
        self
    }

    /// Constrains rule to specific DSAP and SSAP values at L2 or NLPID at L3.
    pub fn sap_or_nlpid(mut self, val: u64) -> Self {
        self.ranges[dim::SAP_NLPID] = Range::exact(val);
        self
    }

    /// Constrains rule to source NSAP prefix at L3.
    pub fn src_nsap(mut self, nsap: &[u8]) -> Self {
        let val = bytes_to_u64(nsap);
        self.ranges[dim::SRC_NSAP] = Range::exact(val);
        self
    }

    /// Constrains rule to destination NSAP prefix at L3.
    pub fn dst_nsap(mut self, nsap: &[u8]) -> Self {
        let val = bytes_to_u64(nsap);
        self.ranges[dim::DST_NSAP] = Range::exact(val);
        self
    }

    /// Constrains rule to specific PDU type code.
    pub fn pdu_type(mut self, t: u8) -> Self {
        self.ranges[dim::PDU_TYPE] = Range::exact(t as u64);
        self
    }

    /// Constrains rule to a closed range of PDU type codes [min, max].
    pub fn pdu_type_range(mut self, min: u8, max: u8) -> Self {
        self.ranges[dim::PDU_TYPE] = Range::new(min as u64, max as u64);
        self
    }

    /// Generates a vector of distinct rules for multiple allowed PDU types sharing all other filter criteria.
    pub fn pdu_types(self, types: &[u8]) -> Vec<Rule> {
        types
            .iter()
            .enumerate()
            .map(|(idx, &t)| {
                let mut r = Rule {
                    id: self.id + idx as u32,
                    ranges: self.ranges,
                    action: self.action,
                    priority: self.priority,
                };
                r.ranges[dim::PDU_TYPE] = Range::exact(t as u64);
                r
            })
            .collect()
    }

    /// Sets rule priority.
    pub fn priority(mut self, p: u32) -> Self {
        self.priority = p;
        self
    }

    /// Constructs the final `Rule`.
    pub fn build(self) -> Rule {
        Rule {
            id: self.id,
            ranges: self.ranges,
            action: self.action,
            priority: self.priority,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_atomic_flip_flop_double_buffering() {
        let engine = AeroFilterEngineBuilder::new().build();
        assert_eq!(engine.active_buffer_id(), 0);
        assert_eq!(engine.get_rules().len(), 0);

        // Add Rule 1 -> should atomically swap pointer to Buffer 1 (Buffer B)
        let rule1 = RuleBuilder::allow(100).layer(LAYER_L2_DATALINK).build();
        let (count, buf_id) = engine.add_rule(rule1);
        assert_eq!(count, 1);
        assert_eq!(buf_id, 1);
        assert_eq!(engine.active_buffer_id(), 1);

        // Add Rule 2 -> should atomically swap pointer back to Buffer 0 (Buffer A)
        let rule2 = RuleBuilder::allow(200).layer(LAYER_L3_NETWORK).build();
        let (count2, buf_id2) = engine.add_rule(rule2);
        assert_eq!(count2, 2);
        assert_eq!(buf_id2, 0);

        // Remove Rule 1 -> should atomically flip pointer to Buffer 1
        let removed = engine.remove_rule(100);
        assert!(removed);
        assert_eq!(engine.active_buffer_id(), 1);
        assert_eq!(engine.get_rules().len(), 1);
        assert_eq!(engine.get_rules()[0].id, 200);

        // Manual Flip/Flop
        let flipped_buf = engine.flip_flop();
        assert_eq!(flipped_buf, 0);
    }

    #[test]
    fn test_soc_logging_and_rate_limiting() {
        let engine = AeroFilterEngineBuilder::new()
            .with_soc_burst_threshold(3)
            .with_soc_sample_interval(5)
            .build();

        // First 3 denies should emit SOC log entries (burst threshold = 3)
        let log1 = engine.record_deny(LAYER_L2_DATALINK, SocDenyReason::ParseFailure(AeroError::BufferTooShort { payload: Vec::new() }));
        assert!(log1.is_some());
        assert_eq!(log1.unwrap().total_denies, 1);

        let log2 = engine.record_deny(LAYER_L2_DATALINK, SocDenyReason::ParseFailure(AeroError::BufferTooShort { payload: Vec::new() }));
        assert!(log2.is_some());
        assert_eq!(log2.unwrap().total_denies, 2);

        let log3 = engine.record_deny(LAYER_L2_DATALINK, SocDenyReason::ParseFailure(AeroError::BufferTooShort { payload: Vec::new() }));
        assert!(log3.is_some());
        assert_eq!(log3.unwrap().total_denies, 3);


        // Deny #4 is suppressed (total 4 % 5 != 0)
        let log4 = engine.record_deny(LAYER_L2_DATALINK, SocDenyReason::DefaultDeny);
        assert!(log4.is_none());

        // Deny #5 is logged because 5 % 5 == 0
        let log5 = engine.record_deny(LAYER_L2_DATALINK, SocDenyReason::DefaultDeny);
        assert!(log5.is_some());
        assert_eq!(log5.unwrap().total_denies, 5);

        // Denies #6..#9 are suppressed
        for _ in 6..=9 {
            assert!(engine.record_deny(LAYER_L2_DATALINK, SocDenyReason::DefaultDeny).is_none());
        }

        // Deny #10 is logged because 10 % 5 == 0
        let log10 = engine.record_deny(LAYER_L2_DATALINK, SocDenyReason::DefaultDeny);
        assert!(log10.is_some());
        let entry = log10.unwrap();
        assert_eq!(entry.total_denies, 10);
    }


    #[test]
    fn test_multiple_allowed_pdu_types_configuration() {
        use crate::cotp::tpdu_code;

        // Configure multiple allowed COTP PDU types at once: CR (0xE0), CC (0xD0), and DT (0xF0)
        let cotp_rules = RuleBuilder::allow(300)
            .layer(LAYER_L4_TRANSPORT)
            .pdu_types(&[tpdu_code::CR, tpdu_code::CC, tpdu_code::DT]);

        assert_eq!(cotp_rules.len(), 3);

        let engine = AeroFilterEngineBuilder::new()
            .with_rule_set(cotp_rules)
            .require_atn_security(false)
            .build();

        assert_eq!(engine.get_rules().len(), 3);

        // Verify CR (0xE0) is allowed
        let cr_pdu = crate::cotp::CotpBuilder::new_cr(100, crate::cotp::CotpClass::Class4).build();
        let parsed_cr = crate::cotp::CotpPdu::parse(&cr_pdu).unwrap();
        assert_eq!(engine.filter_cotp(&parsed_cr), FilterAction::Allow);

        // Verify CC (0xD0) is allowed
        let cc_pdu = crate::cotp::CotpBuilder::new_cc(100, 200, crate::cotp::CotpClass::Class4).build();
        let parsed_cc = crate::cotp::CotpPdu::parse(&cc_pdu).unwrap();
        assert_eq!(engine.filter_cotp(&parsed_cc), FilterAction::Allow);

        // Verify Disconnect Request DR (0x80) is DENIED (not in allowed types list)
        let mut dr_builder = crate::cotp::CotpBuilder::new_cr(100, crate::cotp::CotpClass::Class4);
        dr_builder.tpdu_code = tpdu_code::DR;
        let dr_pdu = dr_builder.build();
        let parsed_dr = crate::cotp::CotpPdu::parse(&dr_pdu).unwrap();
        assert_eq!(engine.filter_cotp(&parsed_dr), FilterAction::Deny);
    }

    #[test]
    fn test_cotp_option_authorization_filtering() {
        use crate::cotp::{option_code, tpdu_code, CotpBuilder, CotpClass, CotpPdu};

        let allow_cr_rule = RuleBuilder::allow(100)
            .layer(LAYER_L4_TRANSPORT)
            .pdu_type(tpdu_code::CR)
            .build();

        // Whitelist ONLY Max TPDU Size (0xC0) and Calling TSAP (0xC1)
        let engine = AeroFilterEngineBuilder::new()
            .with_rules(alloc::vec![allow_cr_rule])
            .with_allowed_cotp_options(&[option_code::MAX_TPDU_SIZE, option_code::CALLING_TSAP])
            .require_atn_security(false)
            .build();

        // Authorized CR TPDU carrying only Max TPDU Size and Calling TSAP -> ALLOW
        let valid_cr = CotpBuilder::new_cr(100, CotpClass::Class4)
            .with_max_tpdu_size(0x0D)
            .with_calling_tsap(&[0x41, 0x54, 0x4E])
            .build();
        let parsed_valid = CotpPdu::parse(&valid_cr).unwrap();
        assert_eq!(engine.filter_cotp(&parsed_valid), FilterAction::Allow);

        // Unauthorized CR TPDU carrying Security Parameters (0xC5) -> DENY
        let unauthorized_cr = CotpBuilder::new_cr(100, CotpClass::Class4)
            .with_max_tpdu_size(0x0D)
            .with_security_parameters(&[0xDE, 0xAD, 0xBE, 0xEF])
            .build();
        let parsed_unauthorized = CotpPdu::parse(&unauthorized_cr).unwrap();
        assert_eq!(engine.filter_cotp(&parsed_unauthorized), FilterAction::Deny);
    }

    #[test]
    fn test_clnp_option_authorization_filtering() {
        use crate::clnp::{option_code as clnp_opt, pdu_type as clnp_pdu, ClnpBuilder, ClnpPdu};

        let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
        let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

        let allow_clnp_rule = RuleBuilder::allow(200)
            .layer(LAYER_L3_NETWORK)
            .pdu_type(clnp_pdu::DATA)
            .build();

        // Whitelist ONLY Priority (0xCB)
        let engine = AeroFilterEngineBuilder::new()
            .with_rules(alloc::vec![allow_clnp_rule])
            .with_allowed_clnp_options(&[clnp_opt::PRIORITY])
            .require_atn_security(false)
            .allow_clnp_sp(true)
            .build();

        // Authorized CLNP PDU carrying only Priority -> ALLOW
        let valid_clnp = ClnpBuilder::new(clnp_pdu::DATA, &dst_nsap, &src_nsap)
            .with_priority(10)
            .build();
        let parsed_valid = ClnpPdu::parse(&valid_clnp).unwrap();
        assert_eq!(engine.filter_clnp(&parsed_valid), FilterAction::Allow);

        // Unauthorized CLNP PDU carrying Security Parameters (0xC5) -> DENY
        let unauthorized_clnp = ClnpBuilder::new(clnp_pdu::DATA, &dst_nsap, &src_nsap)
            .with_priority(10)
            .with_security(&[0xDE, 0xAD])
            .build();
        let parsed_unauthorized = ClnpPdu::parse(&unauthorized_clnp).unwrap();
        assert_eq!(engine.filter_clnp(&parsed_unauthorized), FilterAction::Deny);
    }

    #[test]
    fn test_default_deny_clnp_sp_policy() {
        use crate::clnp::{pdu_type as clnp_pdu, ClnpBuilder, ClnpPdu};

        let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
        let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];

        let allow_clnp_rule = RuleBuilder::allow(200)
            .layer(LAYER_L3_NETWORK)
            .pdu_type(clnp_pdu::DATA)
            .build();

        // 1. Engine with Default Security Policy (SP Denied = true, ATN Security Required = false)
        let default_engine = AeroFilterEngineBuilder::new()
            .with_rules(alloc::vec![allow_clnp_rule.clone()])
            .require_atn_security(false)
            .build();

        // CLNP PDU with SP=1 (Segmentation Permitted) -> DENIED BY DEFAULT!
        let segmented_clnp = ClnpBuilder::new(clnp_pdu::DATA, &dst_nsap, &src_nsap)
            .with_segmentation(1001, 0, 500)
            .build();
        let parsed_seg = ClnpPdu::parse(&segmented_clnp).unwrap();
        assert_eq!(default_engine.filter_clnp(&parsed_seg), FilterAction::Deny);

        // 2. Engine with Explicitly Allowed SP
        let allowed_sp_engine = AeroFilterEngineBuilder::new()
            .with_rules(alloc::vec![allow_clnp_rule])
            .allow_clnp_sp(true)
            .require_atn_security(false)
            .build();

        assert_eq!(allowed_sp_engine.filter_clnp(&parsed_seg), FilterAction::Allow);
    }

    #[test]
    fn test_default_require_atn_security_policy() {
        use crate::cotp::{CotpBuilder, CotpClass, CotpPdu};

        let allow_cotp_rule = RuleBuilder::allow(300)

            .layer(LAYER_L4_TRANSPORT)
            .build();

        // Engine with Default Security Policy (ATN Security Required = true by default)
        let strict_engine = AeroFilterEngineBuilder::new()
            .with_rules(alloc::vec![allow_cotp_rule])
            .require_atn_security(true)
            .build();

        // COTP PDU WITHOUT ATN Security (0xC5) -> DENIED BY DEFAULT!
        let plain_cotp = CotpBuilder::new_cr(0x1234, CotpClass::Class4).build();
        let parsed_plain = CotpPdu::parse(&plain_cotp).unwrap();
        assert_eq!(strict_engine.filter_cotp(&parsed_plain), FilterAction::Deny);

        // COTP PDU WITH ATN Security (0xC5) -> ALLOWED!
        let secure_cotp = CotpBuilder::new_cr(0x1234, CotpClass::Class4)
            .with_option(crate::cotp::option_code::SECURITY_PARAMETERS, &[0x01, 0x02, 0x03])
            .build();
        let parsed_secure = CotpPdu::parse(&secure_cotp).unwrap();
        assert_eq!(strict_engine.filter_cotp(&parsed_secure), FilterAction::Allow);
    }


    #[test]
    fn test_dynamic_add_remove_set_rules_and_builder_configs() {
        let rule1 = RuleBuilder::allow(100).layer(LAYER_L2_DATALINK).build();
        let rule2 = RuleBuilder::allow(200).layer(LAYER_L3_NETWORK).build();

        let engine = AeroFilterEngineBuilder::new()
            .with_l2_config(HiCutsConfig::default())
            .with_l3_config(HiCutsConfig::default())
            .with_l4_config(HiCutsConfig::default())
            .with_soc_sample_interval(10)
            .with_soc_burst_threshold(5)
            .with_rules(alloc::vec![rule1.clone()])
            .build();

        assert_eq!(engine.get_rules().len(), 1);

        // Add Rule
        let (count, buf_id) = engine.add_rule(rule2.clone());
        assert_eq!(count, 2);
        assert_eq!(engine.get_rules().len(), 2);

        // Flip Flop
        let new_buf = engine.flip_flop();
        assert_ne!(buf_id, new_buf);

        // Remove Rule
        assert!(engine.remove_rule(200));
        assert_eq!(engine.get_rules().len(), 1);
        assert!(!engine.remove_rule(9999)); // Non-existent rule ID

        // Set Rules
        let _ = engine.set_rules(alloc::vec![rule1, rule2]);
        assert_eq!(engine.get_rules().len(), 2);
    }
}
