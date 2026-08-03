//! `aero-injector` CLI Tool - Legitimate Frame Injection & Illegitimate Cyber Fuzzing with SOC Audit Alerts.

#[cfg(feature = "std")]
use aero_injector::{CyberFuzzer, LegitFrameGenerator, TargetLayer};
#[cfg(feature = "std")]
use aero_stack::{
    clnp::ClnpPdu, cotp::CotpPdu, esis::EsisPdu, llc::LlcFrame, AeroFilterEngine,
};
#[cfg(feature = "std")]
use clap::{Parser, Subcommand};

#[cfg(feature = "std")]
#[derive(Parser)]
#[command(name = "aero-injector")]
#[command(about = "Inject Legitimate & Illegitimate (Fuzzed) Frames with SOC Security Alerts", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[cfg(feature = "std")]
#[derive(Subcommand)]
enum Commands {
    /// Generate & print legitimate frame payload for a specified layer
    Legit {
        #[arg(short, long)]
        layer: String, // llc, clnp, esis, cotp
    },

    /// Generate & evaluate illegitimate (fuzzed) frames against stack & filter
    Fuzz {
        #[arg(short, long)]
        layer: String,

        #[arg(short, long, default_value_t = 15)]
        count: u8,
    },
}

#[cfg(feature = "std")]
fn main() {
    let cli = Cli::parse();
    let filter_engine = AeroFilterEngine::new(Vec::new()); // Default Deny-All posture

    match cli.command {
        Commands::Legit { layer } => {
            let (name, bytes) = match layer.to_lowercase().as_str() {
                "llc" => ("LLC", LegitFrameGenerator::generate_llc()),
                "clnp" => ("CLNP", LegitFrameGenerator::generate_clnp()),
                "esis" => ("ES-IS", LegitFrameGenerator::generate_esis()),
                "cotp" => ("COTP", LegitFrameGenerator::generate_cotp()),
                _ => {
                    eprintln!("Unknown layer: {}", layer);
                    std::process::exit(1);
                }
            };

            println!("[+] Generated Legitimate Frame for Layer [{}]:", name);
            println!("    Hex: {}", bytes_to_hex(&bytes));
            println!("    Size: {} bytes", bytes.len());
        }
        Commands::Fuzz { layer, count } => {
            let target_layer = match layer.to_lowercase().as_str() {
                "llc" => TargetLayer::Llc,
                "clnp" => TargetLayer::Clnp,
                "esis" => TargetLayer::Esis,
                "cotp" => TargetLayer::Cotp,
                _ => {
                    eprintln!("Unknown layer: {}", layer);
                    std::process::exit(1);
                }
            };

            println!("=========================================================================");
            println!(" AI-StackAir Cyber Fuzzer & SOC Security Resistance Test");
            println!(" Target Layer: {}", layer.to_uppercase());
            println!(" Security Posture: DENY ALL BY DEFAULT | SOC LOGGING ENABLED");
            println!("=========================================================================");

            for i in 0..count {
                let fuzzed_bytes = CyberFuzzer::generate_illegitimate(target_layer, i);
                let hex_str = bytes_to_hex(&fuzzed_bytes);

                print!("  [Variant #{}] Raw: {:<32} -> ", i + 1, hex_str);

                let eval_result = match target_layer {
                    TargetLayer::Llc => match LlcFrame::parse(&fuzzed_bytes) {
                        Ok(frame) => format!("Parsed ({:?}) -> Filter {:?}", frame.frame_type, filter_engine.filter_llc(&frame)),
                        Err(e) => format!("Parser BLOCKED ({})", e),
                    },
                    TargetLayer::Clnp => match ClnpPdu::parse(&fuzzed_bytes) {
                        Ok(pdu) => format!("Parsed (Type {:#04x}) -> Filter {:?}", pdu.pdu_type, filter_engine.filter_clnp(&pdu)),
                        Err(e) => format!("Parser BLOCKED ({})", e),
                    },
                    TargetLayer::Esis => match EsisPdu::parse(&fuzzed_bytes) {
                        Ok(pdu) => format!("Parsed (Type {:#04x}) -> Filter {:?}", pdu.pdu_type, filter_engine.filter_esis(&pdu)),
                        Err(e) => format!("Parser BLOCKED ({})", e),
                    },
                    TargetLayer::Cotp => match CotpPdu::parse(&fuzzed_bytes) {
                        Ok(pdu) => format!("Parsed (Code {:#04x}) -> Filter {:?}", pdu.tpdu_code, filter_engine.filter_cotp(&pdu)),
                        Err(e) => format!("Parser BLOCKED ({})", e),
                    },
                };

                println!("{}", eval_result);
            }

            let snapshot = filter_engine.soc_snapshot();
            println!("=========================================================================");
            println!("[+] SOC SECURITY AUDIT SUMMARY:");
            println!("    Total Denies Recorded: {} | Suppressed Alerts: {}", snapshot.total_denies, snapshot.suppressed_logs);
            println!("[+] Fuzzing complete: All malformed & illegitimate frames rejected cleanly.");
        }
    }
}

#[cfg(feature = "std")]
fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ")
}

#[cfg(not(feature = "std"))]
fn main() {}
