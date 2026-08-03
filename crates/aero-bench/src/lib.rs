#![no_std]

//! Performance Evaluation and Linear vs. HiCuts Benchmark Core (`no_std` + `alloc`).

extern crate alloc;

use alloc::vec::Vec;
use aero_stack::filter::DEFAULT_RULE_PRIORITY;
use aero_stack::hicuts::{FilterAction, PacketTuple, Range, Rule};

/// Linear Filter Classifier (Baseline comparison for benchmarks).
pub struct LinearFilterEngine {
    pub rules: Vec<Rule>,
}

impl LinearFilterEngine {
    /// Creates a linear scan filter engine.
    pub fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    /// Evaluates rules sequentially (linear scan O(N)).
    pub fn classify(&self, packet: &PacketTuple) -> FilterAction {
        let mut best_match: Option<&Rule> = None;
        for rule in &self.rules {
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
            None => FilterAction::Deny,
        }
    }
}

/// Generates a test suite of N multi-field rules across 6 dimensions.
pub fn generate_rule_set(count: usize) -> Vec<Rule> {
    let mut rules = Vec::with_capacity(count);

    for i in 0..count {
        let layer_val = (i % 4 + 1) as u64;
        let sap_min = (i * 10) as u64;
        let sap_max = sap_min + 5;
        let src_min = (i * 1000) as u64;
        let src_max = src_min + 500;

        rules.push(Rule {
            id: i as u32,
            ranges: [
                Range::exact(layer_val),
                Range::new(sap_min, sap_max),
                Range::new(src_min, src_max),
                Range::wildcard(),
                Range::wildcard(),
                Range::wildcard(),
            ],
            action: if i % 2 == 0 { FilterAction::Allow } else { FilterAction::Deny },
            priority: DEFAULT_RULE_PRIORITY + i as u32,
        });
    }

    rules
}
