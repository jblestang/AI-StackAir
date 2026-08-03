//! `aero-tables` CLI Tool - Aeronautical Firewall Daemon & Dynamic Rule Manager over Unix Socket IPC.

#[cfg(feature = "std")]
use aero_stack::{
    clnp::{pdu_type, ClnpPdu},
    cotp::CotpPdu,
    esis::EsisPdu,
    hicuts::{FilterAction, Range, Rule},
    llc::LlcFrame,
    AeroFilterEngine, AeroFilterEngineBuilder, RuleBuilder, LAYER_L2_DATALINK, LAYER_L3_NETWORK,
    LAYER_L4_TRANSPORT,
};
#[cfg(feature = "std")]
use clap::{Parser, Subcommand};
#[cfg(feature = "std")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "std")]
use std::io::{BufRead, BufReader, Write};
#[cfg(feature = "std")]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(feature = "std")]
use std::path::Path;
#[cfg(feature = "std")]
use std::sync::Arc;

/// Default Unix Domain Socket path for aero-tables daemon IPC.
#[cfg(feature = "std")]
pub const DEFAULT_SOCKET_PATH: &str = "/tmp/aero_filter.sock";

#[cfg(feature = "std")]
#[derive(Parser)]
#[command(name = "aero-tables")]
#[command(about = "Aeronautical Cyber Firewall Daemon & IPC Manager (LLC, CLNP, ES-IS, COTP)", long_about = None)]
struct Cli {
    #[arg(short, long, default_value = DEFAULT_SOCKET_PATH)]
    socket: String,

    #[command(subcommand)]
    command: Commands,
}

#[cfg(feature = "std")]
#[derive(Subcommand)]
enum Commands {
    /// Start the Unix Socket Daemon Server managing active firewall rules & atomic flip/flop updates
    Daemon,

    /// Query active rules from daemon over Unix socket
    GetRules,

    /// Append an ALLOW or DENY rule dynamically via Unix socket (triggers atomic flip/flop)
    AddRule {
        #[arg(short, long)]
        layer: String, // llc (l2), clnp (l3), esis (l3), cotp (l4)

        #[arg(short, long, default_value_t = 100)]
        priority: u32,

        #[arg(long, default_value = "allow")]
        action: String, // allow, deny

        #[arg(long)]
        rule_id: Option<u32>,

        #[arg(long)]
        dsap: Option<u8>,

        #[arg(long)]
        ssap: Option<u8>,

        #[arg(long)]
        src_nsap: Option<String>,

        #[arg(long)]
        dst_nsap: Option<String>,

        #[arg(long)]
        pdu_type: Option<u8>,
    },

    /// Remove a rule by ID over Unix socket (triggers atomic flip/flop)
    RemoveRule {
        #[arg(short, long)]
        id: u32,
    },

    /// Force a manual Atomic Flip/Flop buffer swap on the active engine
    FlipFlop,

    /// Check raw packet hex payload against daemon filter engine
    Check {
        #[arg(short, long)]
        layer: String,

        #[arg(short, long)]
        hex: String,
    },

    /// Query security posture, per-layer HiCuts status, active buffer ID, and SOC denial metrics
    Status,
}

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct IpcRequest {
    pub cmd: String,
    pub rule: Option<RuleSerializable>,
    pub rule_id: Option<u32>,
    pub rules: Option<Vec<RuleSerializable>>,
}

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RuleSerializable {
    pub id: u32,
    pub layer: u64,
    pub sap_or_nlpid: Option<u64>,
    pub src_nsap: Option<u64>,
    pub dst_nsap: Option<u64>,
    pub pdu_type: Option<u64>,
    pub action: String,
    pub priority: u32,
}

impl RuleSerializable {
    pub fn to_rule(&self) -> Rule {
        let mut ranges = [Range::wildcard(); 6];
        ranges[0] = Range::exact(self.layer);
        if let Some(s) = self.sap_or_nlpid {
            ranges[1] = Range::exact(s);
        }
        if let Some(src) = self.src_nsap {
            ranges[2] = Range::exact(src);
        }
        if let Some(dst) = self.dst_nsap {
            ranges[3] = Range::exact(dst);
        }
        if let Some(pt) = self.pdu_type {
            ranges[4] = Range::exact(pt);
        }

        Rule {
            id: self.id,
            ranges,
            action: if self.action.to_lowercase() == "allow" { FilterAction::Allow } else { FilterAction::Deny },
            priority: self.priority,
        }
    }
}

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct IpcResponse {
    pub status: String,
    pub message: String,
    pub active_buffer_id: u32,
    pub total_rules: usize,
    pub total_denies: u64,
    pub l2_denies: u64,
    pub l3_denies: u64,
    pub l4_denies: u64,
    pub parse_fail_denies: u64,
    pub suppressed_logs: u64,
    pub rules: Vec<RuleSerializable>,
}

#[cfg(feature = "std")]
fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Daemon => run_daemon(&cli.socket),
        Commands::GetRules => send_ipc(&cli.socket, &IpcRequest { cmd: "get_rules".into(), rule: None, rule_id: None, rules: None }),
        Commands::AddRule { layer, priority, action, rule_id, dsap, ssap, src_nsap, dst_nsap, pdu_type } => {
            let layer_val = match layer.to_lowercase().as_str() {
                "llc" | "l2" => LAYER_L2_DATALINK,
                "clnp" | "esis" | "l3" => LAYER_L3_NETWORK,
                "cotp" | "l4" => LAYER_L4_TRANSPORT,
                _ => {
                    eprintln!("Unknown layer: {}", layer);
                    std::process::exit(1);
                }
            };

            let sap_val = if let (Some(d), Some(s)) = (dsap, ssap) {
                Some(((d as u64) << 8) | (s as u64))
            } else if layer_val == LAYER_L3_NETWORK && layer.to_lowercase() == "clnp" {
                Some(0x81)
            } else if layer_val == LAYER_L3_NETWORK && layer.to_lowercase() == "esis" {
                Some(0x82)
            } else {
                None
            };

            let id = rule_id.unwrap_or_else(|| rand_id());
            let rule_ser = RuleSerializable {
                id,
                layer: layer_val,
                sap_or_nlpid: sap_val,
                src_nsap: src_nsap.map(|s| hex_to_u64(&s)),
                dst_nsap: dst_nsap.map(|s| hex_to_u64(&s)),
                pdu_type: pdu_type.map(|p| p as u64),
                action,
                priority,
            };

            send_ipc(&cli.socket, &IpcRequest { cmd: "add_rule".into(), rule: Some(rule_ser), rule_id: None, rules: None });
        }
        Commands::RemoveRule { id } => {
            send_ipc(&cli.socket, &IpcRequest { cmd: "remove_rule".into(), rule: None, rule_id: Some(id), rules: None });
        }
        Commands::FlipFlop => {
            send_ipc(&cli.socket, &IpcRequest { cmd: "flip_flop".into(), rule: None, rule_id: None, rules: None });
        }
        Commands::Check { layer, hex } => {
            let bytes = match hex_to_bytes(&hex) {
                Some(b) => b,
                None => {
                    eprintln!("Error: Invalid hex string");
                    std::process::exit(1);
                }
            };

            // Connect to daemon socket to run check, or run locally
            let default_rules = vec![
                RuleBuilder::allow(1)
                    .layer(LAYER_L3_NETWORK)
                    .pdu_type(pdu_type::DATA)
                    .priority(100)
                    .build(),
            ];
            let engine = AeroFilterEngine::new(default_rules);
            let action = match layer.to_lowercase().as_str() {
                "llc" | "l2" => match LlcFrame::parse(&bytes) {
                    Ok(frame) => engine.filter_llc(&frame),
                    Err(e) => {
                        println!("Failed to parse LLC: {}", e);
                        FilterAction::Deny
                    }
                },
                "clnp" => match ClnpPdu::parse(&bytes) {
                    Ok(pdu) => engine.filter_clnp(&pdu),
                    Err(e) => {
                        println!("Failed to parse CLNP: {}", e);
                        FilterAction::Deny
                    }
                },
                "esis" => match EsisPdu::parse(&bytes) {
                    Ok(pdu) => engine.filter_esis(&pdu),
                    Err(e) => {
                        println!("Failed to parse ES-IS: {}", e);
                        FilterAction::Deny
                    }
                },
                "cotp" | "l4" => match CotpPdu::parse(&bytes) {
                    Ok(pdu) => engine.filter_cotp(&pdu),
                    Err(e) => {
                        println!("Failed to parse COTP: {}", e);
                        FilterAction::Deny
                    }
                },
                "pipeline" => engine.filter_pipeline(&bytes),
                _ => {
                    eprintln!("Unknown layer: {}", layer);
                    std::process::exit(1);
                }
            };

            println!("Evaluation Result for Layer/Pipeline [{}]: {:?}", layer.to_uppercase(), action);
        }
        Commands::Status => send_ipc(&cli.socket, &IpcRequest { cmd: "status".into(), rule: None, rule_id: None, rules: None }),
    }
}

#[cfg(feature = "std")]
fn run_daemon(socket_path: &str) {
    if Path::new(socket_path).exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path).unwrap_or_else(|e| {
        eprintln!("Failed to bind Unix socket at {}: {}", socket_path, e);
        std::process::exit(1);
    });

    println!("=========================================================================");
    println!(" AI-StackAir Cyber Firewall IPC Daemon Running");
    println!(" Socket Path: {}", socket_path);
    println!(" Security Posture: DENY ALL BY DEFAULT | ATOMIC FLIP/FLOP DOUBLE BUFFERING");
    println!("=========================================================================");

    let initial_rules = vec![
        RuleBuilder::allow(1)
            .layer(LAYER_L3_NETWORK)
            .pdu_type(pdu_type::DATA)
            .priority(100)
            .build(),
    ];

    let engine = Arc::new(AeroFilterEngineBuilder::new().with_rules(initial_rules).build());

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let eng = Arc::clone(&engine);
                std::thread::spawn(move || handle_ipc_client(stream, eng));
            }
            Err(e) => eprintln!("Daemon accept error: {}", e),
        }
    }
}

#[cfg(feature = "std")]
fn handle_ipc_client(mut stream: UnixStream, engine: Arc<AeroFilterEngine>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_ok() {
        if let Ok(req) = serde_json::from_str::<IpcRequest>(&line) {
            let resp = match req.cmd.as_str() {
                "get_rules" => {
                    let rules_ser: Vec<RuleSerializable> = engine.get_rules().into_iter().map(|r| rule_to_ser(&r)).collect();
                    let snap = engine.soc_snapshot();
                    IpcResponse {
                        status: "ok".into(),
                        message: "Fetched active rules".into(),
                        active_buffer_id: engine.active_buffer_id(),
                        total_rules: rules_ser.len(),
                        total_denies: snap.total_denies,
                        l2_denies: snap.l2_denies,
                        l3_denies: snap.l3_denies,
                        l4_denies: snap.l4_denies,
                        parse_fail_denies: snap.parse_fail_denies,
                        suppressed_logs: snap.suppressed_logs,
                        rules: rules_ser,
                    }
                }
                "add_rule" => {
                    if let Some(r_ser) = req.rule {
                        let rule = r_ser.to_rule();
                        let (count, new_buf) = engine.add_rule(rule);
                        let snap = engine.soc_snapshot();
                        IpcResponse {
                            status: "ok".into(),
                            message: format!("Rule #{} added cleanly. Atomically flipped to Buffer {}", r_ser.id, new_buf),
                            active_buffer_id: new_buf,
                            total_rules: count,
                            total_denies: snap.total_denies,
                            l2_denies: snap.l2_denies,
                            l3_denies: snap.l3_denies,
                            l4_denies: snap.l4_denies,
                            parse_fail_denies: snap.parse_fail_denies,
                            suppressed_logs: snap.suppressed_logs,
                            rules: Vec::new(),
                        }
                    } else {
                        IpcResponse::error("Missing rule definition")
                    }
                }
                "remove_rule" => {
                    if let Some(id) = req.rule_id {
                        let removed = engine.remove_rule(id);
                        let snap = engine.soc_snapshot();
                        let active_rules = engine.get_rules();
                        IpcResponse {
                            status: if removed { "ok".into() } else { "not_found".into() },
                            message: if removed { format!("Rule #{} removed. Atomically flipped buffer", id) } else { format!("Rule #{} not found", id) },
                            active_buffer_id: engine.active_buffer_id(),
                            total_rules: active_rules.len(),
                            total_denies: snap.total_denies,
                            l2_denies: snap.l2_denies,
                            l3_denies: snap.l3_denies,
                            l4_denies: snap.l4_denies,
                            parse_fail_denies: snap.parse_fail_denies,
                            suppressed_logs: snap.suppressed_logs,
                            rules: Vec::new(),
                        }
                    } else {
                        IpcResponse::error("Missing rule_id")
                    }
                }
                "flip_flop" => {
                    let new_buf = engine.flip_flop();
                    let snap = engine.soc_snapshot();
                    let active_rules = engine.get_rules();
                    IpcResponse {
                        status: "ok".into(),
                        message: format!("Manual Atomic Flip/Flop performed. Swapped to Buffer {}", new_buf),
                        active_buffer_id: new_buf,
                        total_rules: active_rules.len(),
                        total_denies: snap.total_denies,
                        l2_denies: snap.l2_denies,
                        l3_denies: snap.l3_denies,
                        l4_denies: snap.l4_denies,
                        parse_fail_denies: snap.parse_fail_denies,
                        suppressed_logs: snap.suppressed_logs,
                        rules: Vec::new(),
                    }
                }
                "status" => {
                    let snap = engine.soc_snapshot();
                    let active_rules = engine.get_rules();
                    let rules_ser: Vec<RuleSerializable> = active_rules.into_iter().map(|r| rule_to_ser(&r)).collect();
                    IpcResponse {
                        status: "ok".into(),
                        message: "AeroFilterEngine Daemon Status".into(),
                        active_buffer_id: engine.active_buffer_id(),
                        total_rules: rules_ser.len(),
                        total_denies: snap.total_denies,
                        l2_denies: snap.l2_denies,
                        l3_denies: snap.l3_denies,
                        l4_denies: snap.l4_denies,
                        parse_fail_denies: snap.parse_fail_denies,
                        suppressed_logs: snap.suppressed_logs,
                        rules: rules_ser,
                    }
                }
                _ => IpcResponse::error("Unknown command"),
            };

            let resp_bytes = serde_json::to_vec(&resp).unwrap();
            let _ = stream.write_all(&resp_bytes);
            let _ = stream.write_all(b"\n");
        }
    }
}

#[cfg(feature = "std")]
impl IpcResponse {
    pub fn error(msg: &str) -> Self {
        Self {
            status: "error".into(),
            message: msg.into(),
            active_buffer_id: 0,
            total_rules: 0,
            total_denies: 0,
            l2_denies: 0,
            l3_denies: 0,
            l4_denies: 0,
            parse_fail_denies: 0,
            suppressed_logs: 0,
            rules: Vec::new(),
        }
    }
}

#[cfg(feature = "std")]
fn rule_to_ser(rule: &Rule) -> RuleSerializable {
    RuleSerializable {
        id: rule.id,
        layer: rule.ranges[0].min,
        sap_or_nlpid: if rule.ranges[1].is_wildcard() { None } else { Some(rule.ranges[1].min) },
        src_nsap: if rule.ranges[2].is_wildcard() { None } else { Some(rule.ranges[2].min) },
        dst_nsap: if rule.ranges[3].is_wildcard() { None } else { Some(rule.ranges[3].min) },
        pdu_type: if rule.ranges[4].is_wildcard() { None } else { Some(rule.ranges[4].min) },
        action: if rule.action == FilterAction::Allow { "ALLOW".into() } else { "DENY".into() },
        priority: rule.priority,
    }
}

#[cfg(feature = "std")]
fn send_ipc(socket_path: &str, req: &IpcRequest) {
    let mut stream = match UnixStream::connect(socket_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error: Cannot connect to daemon Unix socket at {}: {}", socket_path, e);
            eprintln!("Tip: Make sure the daemon is running (`aero-tables daemon --socket {})`", socket_path);
            std::process::exit(1);
        }
    };

    let req_json = serde_json::to_string(req).unwrap();
    stream.write_all(req_json.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    if reader.read_line(&mut resp_line).is_ok() {
        if let Ok(resp) = serde_json::from_str::<IpcResponse>(&resp_line) {
            println!("=========================================================================");
            println!(" IPC Response Status: {}", resp.status.to_uppercase());
            println!(" Message:            {}", resp.message);
            println!(" Active Buffer ID:   Buffer {} (Atomic Flip/Flop Double-Buffering)", resp.active_buffer_id);
            println!(" Total Active Rules: {}", resp.total_rules);
            println!(" SOC Deny Metrics:   Total: {} (L2: {}, L3: {}, L4: {}, ParseFail: {})",
                resp.total_denies, resp.l2_denies, resp.l3_denies, resp.l4_denies, resp.parse_fail_denies);
            if !resp.rules.is_empty() {
                println!("--- Active Firewall Rules ---");
                for r in &resp.rules {
                    println!("  [Rule #{}] Layer {} | Action: {:<5} | Priority: {}", r.id, r.layer, r.action, r.priority);
                }
            }
            println!("=========================================================================");
        }
    }
}

#[cfg(feature = "std")]
fn hex_to_u64(s: &str) -> u64 {
    let clean = s.trim_start_matches("0x").replace(" ", "");
    let mut buf = [0u8; 8];
    if let Some(bytes) = hex_to_bytes(&clean) {
        let len = std::cmp::min(bytes.len(), 8);
        buf[..len].copy_from_slice(&bytes[..len]);
    }
    u64::from_be_bytes(buf)
}

#[cfg(feature = "std")]
fn rand_id() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    (SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() % 900_000 + 100_000) as u32
}

#[cfg(feature = "std")]
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let clean = s.trim_start_matches("0x").replace(" ", "");
    if clean.len() % 2 != 0 {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

#[cfg(not(feature = "std"))]
fn main() {}
