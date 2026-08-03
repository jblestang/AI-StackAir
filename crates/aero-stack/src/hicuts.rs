//! HiCuts (Hierarchical Intelligent Cutting) Multi-Field Packet Classification Engine.
//!
//! Provides dynamic decision tree building and fast multi-dimensional packet filtering
//! for aeronautical OSI protocol layers (`no_std` + `alloc`).

use alloc::vec::Vec;
use core::cmp::{max, min};

/// Default maximum rules per leaf node before performing a cut.
pub const DEFAULT_BIN_SIZE: usize = 8;

/// Default number of equal sub-interval cuts per internal node split.
pub const DEFAULT_NUM_CUTS: usize = 4;

/// Number of dimensions in the multi-field rule tuple.
pub const NUM_DIMENSIONS: usize = 6;

/// OSI Layer 2: Data Link Layer (IEEE 802.2 LLC)
pub const LAYER_L2_DATALINK: u64 = 2;
/// OSI Layer 3: Network Layer (ISO 8473 CLNP & ISO 9542 ES-IS)
pub const LAYER_L3_NETWORK: u64 = 3;
/// OSI Layer 4: Transport Layer (ISO 8073 COTP)
pub const LAYER_L4_TRANSPORT: u64 = 4;

/// Dimension indices for multi-field packet classification.
pub mod dim {
    /// OSI Protocol Layer Identifier (2=L2 DataLink LLC, 3=L3 Network CLNP/ESIS, 4=L4 Transport COTP)
    pub const LAYER: usize = 0;
    /// Composite SAP (DSAP in upper 8 bits, SSAP in lower 8 bits) or Protocol/NLPID ID
    pub const SAP_NLPID: usize = 1;
    /// First 8 bytes of Source NSAP / NET / System ID mapped to u64
    pub const SRC_NSAP: usize = 2;
    /// First 8 bytes of Destination NSAP / NET mapped to u64
    pub const DST_NSAP: usize = 3;
    /// Protocol-specific PDU Type / TPDU Code / Frame Type
    pub const PDU_TYPE: usize = 4;
    /// Transport Source/Destination Reference or Port Pair
    pub const REF_PORT: usize = 5;
}

/// Configuration parameters for per-layer HiCuts decision tree classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HiCutsConfig {
    /// Maximum number of rules stored in a leaf node before splitting.
    pub bin_size: usize,
    /// Number of equal sub-interval cuts per internal node split.
    pub num_cuts: usize,
}

impl Default for HiCutsConfig {
    fn default() -> Self {
        Self {
            bin_size: DEFAULT_BIN_SIZE,
            num_cuts: DEFAULT_NUM_CUTS,
        }
    }
}

/// Action returned by filter evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    /// Permit packet transmission/processing
    Allow,
    /// Drop/Deny packet transmission/processing (Default posture)
    Deny,
}

/// Closed interval [min, max] for a dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// Minimum bounded value (inclusive)
    pub min: u64,
    /// Maximum bounded value (inclusive)
    pub max: u64,
}

impl Range {
    /// Creates a new closed interval range [min, max].
    pub const fn new(min: u64, max: u64) -> Self {
        Self { min, max }
    }

    /// Creates an exact point range [val, val].
    pub const fn exact(val: u64) -> Self {
        Self { min: val, max: val }
    }

    /// Creates a wildcard range covering [0, u64::MAX].
    pub const fn wildcard() -> Self {
        Self {
            min: 0,
            max: u64::MAX,
        }
    }

    /// Checks if a value falls within this inclusive closed range [min, max].
    pub fn contains(&self, val: u64) -> bool {
        val >= self.min && val <= self.max
    }

    /// Checks if this range is a full wildcard range [0, u64::MAX].
    pub fn is_wildcard(&self) -> bool {
        self.min == 0 && self.max == u64::MAX
    }

    /// Checks if this range intersects another range.
    pub fn intersects(&self, other: &Self) -> bool {
        self.min <= other.max && self.max >= other.min
    }
}

/// Packet header classification tuple across 6 dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketTuple {
    /// Tuple field values per dimension index
    pub fields: [u64; NUM_DIMENSIONS],
}

impl PacketTuple {
    /// Constructs a new packet classification tuple.
    pub fn new(layer: u64, sap_nlpid: u64, src_nsap: u64, dst_nsap: u64, pdu_type: u64, ref_port: u64) -> Self {
        Self {
            fields: [layer, sap_nlpid, src_nsap, dst_nsap, pdu_type, ref_port],
        }
    }
}

/// A multi-field filtering rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Rule unique identifier
    pub id: u32,
    /// Bounded ranges for each classification dimension
    pub ranges: [Range; NUM_DIMENSIONS],
    /// Action to take on match (Allow or Deny)
    pub action: FilterAction,
    /// Rule priority (higher value takes precedence)
    pub priority: u32,
}

impl Rule {
    /// Checks if a packet tuple matches all dimensional ranges of this rule.
    pub fn matches(&self, packet: &PacketTuple) -> bool {
        for d in 0..NUM_DIMENSIONS {
            let p_val = match packet.fields.get(d) {
                Some(&v) => v,
                None => return false,
            };
            let r_range = match self.ranges.get(d) {
                Some(r) => r,
                None => return false,
            };
            if !r_range.contains(p_val) {
                return false;
            }
        }
        true
    }
}

/// HiCuts Decision Tree Node.
#[derive(Debug, Clone)]
pub enum CutNode {
    /// Leaf node containing a small list of rules (<= bin_size)
    Leaf {
        /// Rules stored in this leaf node
        rules: Vec<Rule>,
    },
    /// Internal node splitting along dimension `cut_dim` into sub-ranges
    Internal {
        /// Dimension index used for partitioning
        cut_dim: usize,
        /// Minimum value bound of this internal split
        min_val: u64,
        /// Maximum value bound of this internal split
        max_val: u64,
        /// Interval step size between cuts
        step: u64,
        /// Child nodes corresponding to sub-range cuts
        children: Vec<CutNode>,
    },
}

/// HiCuts Engine Classifier.
#[derive(Debug, Clone)]
pub struct HiCutsEngine {
    /// Root node of the HiCuts decision tree
    pub root: CutNode,
    /// Per-engine HiCuts configuration
    pub config: HiCutsConfig,
}

impl HiCutsEngine {
    /// Builds a HiCuts decision tree from a list of rules using specified configuration.
    pub fn build(rules: Vec<Rule>, config: HiCutsConfig) -> Self {
        let root_range = [Range::wildcard(); NUM_DIMENSIONS];
        let root = Self::build_node(rules, &root_range, config);
        Self { root, config }
    }

    fn build_node(rules: Vec<Rule>, current_ranges: &[Range; NUM_DIMENSIONS], config: HiCutsConfig) -> CutNode {
        if rules.len() <= config.bin_size {
            return CutNode::Leaf { rules };
        }

        // Find dimension with largest span / cut potential
        let mut best_dim = 0;
        let mut max_span = 0u64;

        for d in 0..NUM_DIMENSIONS {
            let span = current_ranges[d].max.saturating_sub(current_ranges[d].min);
            if span > max_span {
                max_span = span;
                best_dim = d;
            }
        }

        if max_span == 0 {
            // Cannot cut further
            return CutNode::Leaf { rules };
        }

        let num_cuts = config.num_cuts;
        let min_val = current_ranges[best_dim].min;
        let max_val = current_ranges[best_dim].max;
        let span = max_val.saturating_sub(min_val);
        let step = max(1, span / num_cuts as u64);

        let mut children = Vec::with_capacity(num_cuts);

        for i in 0..num_cuts {
            let child_min = min_val.saturating_add((i as u64).saturating_mul(step));
            let child_max = if i == num_cuts - 1 {
                max_val
            } else {
                child_min.saturating_add(step).saturating_sub(1).min(max_val)
            };

            let child_range_dim = Range::new(child_min, child_max);
            let mut child_ranges = *current_ranges;
            child_ranges[best_dim] = child_range_dim;

            // Filter rules intersecting child range
            let child_rules: Vec<Rule> = rules
                .iter()
                .filter(|r| r.ranges[best_dim].intersects(&child_range_dim))
                .cloned()
                .collect();

            if child_rules.len() == rules.len() && num_cuts > 1 {
                // If cutting doesn't reduce rule count, stop recursion to prevent infinite loops
                children.push(CutNode::Leaf { rules: child_rules });
            } else {
                children.push(Self::build_node(child_rules, &child_ranges, config));
            }
        }

        CutNode::Internal {
            cut_dim: best_dim,
            min_val,
            max_val,
            step,
            children,
        }
    }

    /// Evaluates a packet tuple against the HiCuts decision tree.
    ///
    /// Evaluates rules in priority order. If no rule matches, returns `FilterAction::Deny` (Deny-All default).
    pub fn classify(&self, packet: &PacketTuple) -> FilterAction {
        Self::classify_node(&self.root, packet)
    }

    fn classify_node(node: &CutNode, packet: &PacketTuple) -> FilterAction {
        match node {
            CutNode::Leaf { rules } => {
                let mut best_match: Option<&Rule> = None;
                for rule in rules {
                    if rule.matches(packet) {
                        match best_match {
                            None => best_match = Some(rule),
                            Some(prev) => {
                                if rule.priority > prev.priority {
                                    best_match = Some(rule);
                                }
                            }
                        }
                    }
                }
                match best_match {
                    Some(r) => r.action,
                    None => FilterAction::Deny, // Default Deny
                }
            }
            CutNode::Internal {
                cut_dim,
                min_val,
                step,
                children,
                ..
            } => {
                let val = match packet.fields.get(*cut_dim) {
                    Some(&v) => v,
                    None => return FilterAction::Deny,
                };
                if val < *min_val || *step == 0 || children.is_empty() {
                    return FilterAction::Deny;
                }
                let index = min(
                    children.len().saturating_sub(1),
                    ((val - *min_val) / *step) as usize,
                );
                if let Some(child) = children.get(index) {
                    Self::classify_node(child, packet)
                } else {
                    FilterAction::Deny
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hicuts_default_deny() {
        let engine = HiCutsEngine::build(Vec::new(), HiCutsConfig::default());
        let pkt = PacketTuple::new(LAYER_L2_DATALINK, 0xFEFE, 0, 0, 28, 0);
        assert_eq!(engine.classify(&pkt), FilterAction::Deny);
    }

    #[test]
    fn test_hicuts_allow_rule() {
        let rule = Rule {
            id: 1,
            ranges: [
                Range::exact(LAYER_L2_DATALINK),
                Range::exact(0xFEFE),
                Range::wildcard(),
                Range::wildcard(),
                Range::exact(28),
                Range::wildcard(),
            ],
            action: FilterAction::Allow,
            priority: 100,
        };

        let engine = HiCutsEngine::build(alloc::vec![rule], HiCutsConfig::default());
        let pkt_allowed = PacketTuple::new(LAYER_L2_DATALINK, 0xFEFE, 100, 200, 28, 0);
        let pkt_denied = PacketTuple::new(LAYER_L2_DATALINK, 0x0000, 100, 200, 28, 0);

        assert_eq!(engine.classify(&pkt_allowed), FilterAction::Allow);
        assert_eq!(engine.classify(&pkt_denied), FilterAction::Deny);
    }

    #[test]
    fn test_hicuts_range_methods_and_deep_tree_split() {
        let wildcard = Range::wildcard();
        assert!(wildcard.is_wildcard());
        assert!(wildcard.contains(12345));

        let exact = Range::exact(100);
        assert!(!exact.is_wildcard());
        assert!(exact.contains(100));
        assert!(!exact.contains(101));

        let r1 = Range::new(10, 50);
        let r2 = Range::new(40, 80);
        let r3 = Range::new(60, 90);
        assert!(r1.intersects(&r2));
        assert!(!r1.intersects(&r3));

        // Build a set of rules exceeding bin_size (8) with range dimensions to force HiCuts internal node split
        let mut rules = Vec::new();
        for i in 0..20 {
            rules.push(Rule {
                id: i as u32,
                ranges: [
                    Range::new(0, 10),
                    Range::new((i * 100) as u64, (i * 100 + 50) as u64),
                    Range::wildcard(),
                    Range::wildcard(),
                    Range::wildcard(),
                    Range::wildcard(),
                ],
                action: FilterAction::Allow,
                priority: i as u32,
            });
        }

        let config = HiCutsConfig { bin_size: 4, num_cuts: 4 };
        let engine = HiCutsEngine::build(rules, config);

        // Verify leaf or internal classification works
        let pkt1 = PacketTuple::new(5, 520, 0, 0, 0, 0); // Matches rule 5
        assert_eq!(engine.classify(&pkt1), FilterAction::Allow);

        let pkt_none = PacketTuple::new(5, 99999, 0, 0, 0, 0);
        assert_eq!(engine.classify(&pkt_none), FilterAction::Deny);
    }
}
