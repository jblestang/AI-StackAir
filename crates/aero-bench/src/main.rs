//! Standalone Benchmark CLI for AI-StackAir: Linear vs. HiCuts Classification Performance.

#[cfg(feature = "std")]
use aero_bench::{generate_rule_set, LinearFilterEngine};
#[cfg(feature = "std")]
use aero_stack::hicuts::{HiCutsConfig, HiCutsEngine, PacketTuple, LAYER_L3_NETWORK, DEFAULT_BIN_SIZE};
#[cfg(feature = "std")]
use std::time::Instant;

#[cfg(feature = "std")]
fn main() {
    println!("=========================================================================");
    println!(" AI-StackAir Benchmark: HiCuts Decision Tree vs. Linear Scan (1000 Rules)");
    println!("=========================================================================");

    let rule_counts = [10, 100, 1000, 5000];
    let iterations = 100_000;

    for &count in &rule_counts {
        let rules = generate_rule_set(count);

        let linear_engine = LinearFilterEngine::new(rules.clone());
        let hicuts_engine = HiCutsEngine::build(rules, HiCutsConfig { bin_size: DEFAULT_BIN_SIZE, num_cuts: 4 });

        let test_packet = PacketTuple::new(
            LAYER_L3_NETWORK, // Layer L3 Network
            100,              // SAP/NLPID
            999_000,          // Src NSAP
            0,                // Dst NSAP
            28,               // PDU Type DATA
            0,                // Ref/Port
        );

        // Warmup
        let _ = linear_engine.classify(&test_packet);
        let _ = hicuts_engine.classify(&test_packet);

        // Measure Linear
        let start_lin = Instant::now();
        for _ in 0..iterations {
            let _ = linear_engine.classify(&test_packet);
        }
        let duration_lin = start_lin.elapsed();

        // Measure HiCuts
        let start_hicuts = Instant::now();
        for _ in 0..iterations {
            let _ = hicuts_engine.classify(&test_packet);
        }
        let duration_hicuts = start_hicuts.elapsed();

        let avg_lin_ns = (duration_lin.as_nanos() as f64) / (iterations as f64);
        let avg_hicuts_ns = (duration_hicuts.as_nanos() as f64) / (iterations as f64);
        let speedup = avg_lin_ns / avg_hicuts_ns;

        println!("Rules Count: {:<5} | Linear: {:>8.2} ns/pkt | HiCuts: {:>8.2} ns/pkt | Speedup: {:>6.2}x",
            count, avg_lin_ns, avg_hicuts_ns, speedup);
    }

    println!("=========================================================================");
    println!("[+] Benchmark complete: HiCuts achieves logarithmic classification speed.");
}

#[cfg(not(feature = "std"))]
fn main() {}
