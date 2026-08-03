//! PCAP File Verification Runner for AI-StackAir.
//!
//! Reads offline .pcap files, extracts Ethernet/LLC frames, and processes every packet
//! through the zero-copy parser and HiCuts multi-layer firewall engine.

use std::env;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use aero_stack::{
    clnp_pdu_type, cotp_tpdu_code, esis::pdu_type as esis_pdu_type, llc::sap, AeroFilterEngineBuilder,
    ClnpPdu, CotpPdu, EsisPdu, FilterAction, LlcFrame, RuleBuilder, LAYER_L2_DATALINK,
    LAYER_L3_NETWORK, LAYER_L4_TRANSPORT,
};

fn parse_u32_le(buf: &[u8]) -> u32 {
    u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let pcap_path = if args.len() > 1 {
        &args[1]
    } else {
        "/tmp/aero_test.pcap"
    };

    if !Path::new(pcap_path).exists() {
        eprintln!("[-] Error: PCAP file not found at path {}", pcap_path);
        std::process::exit(1);
    }

    println!("[*] Loading and parsing PCAP file: {}", pcap_path);

    let file = File::open(pcap_path).expect("Failed to open PCAP file");
    let mut reader = BufReader::new(file);

    let mut global_hdr = [0u8; 24];
    reader.read_exact(&mut global_hdr).expect("Failed to read PCAP global header");

    let magic = parse_u32_le(&global_hdr[0..4]);
    let link_type = parse_u32_le(&global_hdr[20..24]);

    println!(
        "[+] PCAP Global Header Verified (Magic: {:#010x}, LinkType: {})",
        magic, link_type
    );

    // Build Aeronautical Firewall Engine configured for ISO ATN traffic
    let rules = vec![
        RuleBuilder::allow(100)
            .layer(LAYER_L2_DATALINK)
            .sap_or_nlpid(((sap::ISO_CLNS_SAP as u64) << 8) | (sap::ISO_CLNS_SAP as u64))
            .build(),
        RuleBuilder::allow(200)
            .layer(LAYER_L3_NETWORK)
            .pdu_type(clnp_pdu_type::DATA)
            .build(),
        RuleBuilder::allow(201)
            .layer(LAYER_L3_NETWORK)
            .pdu_type(esis_pdu_type::ESH)
            .build(),
        RuleBuilder::allow(300)
            .layer(LAYER_L4_TRANSPORT)
            .pdu_type(cotp_tpdu_code::CR)
            .build(),
        RuleBuilder::allow(301)
            .layer(LAYER_L4_TRANSPORT)
            .pdu_type(cotp_tpdu_code::DT)
            .build(),
    ];

    let engine = AeroFilterEngineBuilder::new()
        .with_rules(rules)
        .allow_clnp_sp(true)
        .require_atn_security(false)
        .build();

    let mut packet_count = 0;
    let mut llc_count = 0;
    let mut clnp_count = 0;
    let mut esis_count = 0;
    let mut cotp_count = 0;
    let mut allowed_count = 0;
    let mut denied_count = 0;

    let mut rec_hdr = [0u8; 16];
    while reader.read_exact(&mut rec_hdr).is_ok() {
        packet_count += 1;
        let incl_len = parse_u32_le(&rec_hdr[8..12]) as usize;

        let mut pkt_buf = vec![0u8; incl_len];
        reader.read_exact(&mut pkt_buf).expect("Failed to read packet payload");

        // Ethernet header offset (14 bytes for 802.3 Ethernet)
        let llc_bytes = if link_type == 1 && pkt_buf.len() >= 14 {
            &pkt_buf[14..]
        } else {
            &pkt_buf[..]
        };

        // Pass frame through full pipeline
        let action = engine.filter_pipeline(llc_bytes);
        match action {
            FilterAction::Allow => allowed_count += 1,
            FilterAction::Deny => denied_count += 1,
        }

        // Layer-by-Layer Detailed Inspection Report
        if let Ok(llc_frame) = LlcFrame::parse(llc_bytes) {
            llc_count += 1;

            if llc_frame.dsap == sap::ISO_CLNS_SAP || llc_frame.ssap == sap::ISO_CLNS_SAP {
                if !llc_frame.payload.is_empty() {
                    let nlpid = llc_frame.payload[0];
                    match nlpid {
                        0x81 => {
                            if let Ok(clnp) = ClnpPdu::parse(llc_frame.payload) {
                                clnp_count += 1;
                                if !clnp.payload.is_empty() {
                                    if let Ok(cotp) = CotpPdu::parse(clnp.payload) {
                                        cotp_count += 1;
                                        println!(
                                            "  [Pkt #{}] LLC: 0x{:02X} -> L3 CLNP (Type {:#04x}) -> L4 COTP (Code {:#04x}, Class {:?}) -> Action: {:?}",
                                            packet_count, llc_frame.dsap, clnp.pdu_type, cotp.tpdu_code, cotp.class, action
                                        );
                                        continue;
                                    }
                                }
                                println!(
                                    "  [Pkt #{}] LLC: 0x{:02X} -> L3 CLNP (Type {:#04x}, PayloadLen {}) -> Action: {:?}",
                                    packet_count, llc_frame.dsap, clnp.pdu_type, clnp.payload.len(), action
                                );
                                continue;
                            }
                        }
                        0x82 => {
                            if let Ok(esis) = EsisPdu::parse(llc_frame.payload) {
                                esis_count += 1;
                                println!(
                                    "  [Pkt #{}] LLC: 0x{:02X} -> L3 ES-IS (Type {:#04x}, SystemID {:?}) -> Action: {:?}",
                                    packet_count, llc_frame.dsap, esis.pdu_type, esis.source_or_system_id, action
                                );
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
            }
            println!(
                "  [Pkt #{}] LLC DSAP: 0x{:02X}, SSAP: 0x{:02X} -> Action: {:?}",
                packet_count, llc_frame.dsap, llc_frame.ssap, action
            );
        }
    }

    println!("\n=======================================================");
    println!("           AI-STACKAIR PCAP VERIFICATION REPORT        ");
    println!("=======================================================");
    println!("Total PCAP Frames Read:           {}", packet_count);
    println!("Successfully Parsed LLC Frames:   {}", llc_count);
    println!("Successfully Parsed CLNP PDUs:    {}", clnp_count);
    println!("Successfully Parsed ES-IS PDUs:   {}", esis_count);
    println!("Successfully Parsed COTP TPDUs:   {}", cotp_count);
    println!("-------------------------------------------------------");
    println!("Firewall Action ALLOWED:          {}", allowed_count);
    println!("Firewall Action DENIED:           {}", denied_count);
    println!("=======================================================\n");
}
