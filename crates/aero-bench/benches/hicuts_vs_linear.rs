use aero_bench::{generate_rule_set, LinearFilterEngine};
use aero_stack::hicuts::{HiCutsConfig, HiCutsEngine, PacketTuple, LAYER_L3_NETWORK};
use criterion::{black_box, criterion_group, criterion_main, Criterion};

fn criterion_benchmark(c: &mut Criterion) {
    let rules_1000 = generate_rule_set(1000);
    let linear_engine = LinearFilterEngine::new(rules_1000.clone());
    let hicuts_engine = HiCutsEngine::build(rules_1000, HiCutsConfig::default());

    let test_packet = PacketTuple::new(LAYER_L3_NETWORK, 100, 999_000, 0, 28, 0);

    let mut group = c.benchmark_group("Classification 1000 Rules");

    group.bench_function("Linear Scan", |b| {
        b.iter(|| linear_engine.classify(black_box(&test_packet)))
    });

    group.bench_function("HiCuts Decision Tree", |b| {
        b.iter(|| hicuts_engine.classify(black_box(&test_packet)))
    });

    group.finish();
}

criterion_group!(benches, criterion_benchmark);
criterion_main!(benches);
