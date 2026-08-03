use std::fs::File;
use std::io::Write;
use std::process::Command;
use aero_stack::{
    clnp::{pdu_type as clnp_type, ClnpBuilder},
    cotp::{CotpBuilder, CotpClass},
    esis::EsisBuilder,
    llc::{sap, LlcBuilder},
};

fn create_pcap_header() -> Vec<u8> {
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&0xa1b2c3d4u32.to_ne_bytes()); // Magic
    pcap.extend_from_slice(&2u16.to_ne_bytes());          // Major
    pcap.extend_from_slice(&4u16.to_ne_bytes());          // Minor
    pcap.extend_from_slice(&0i32.to_ne_bytes());          // Gmt offset
    pcap.extend_from_slice(&0u32.to_ne_bytes());          // Accuracy
    pcap.extend_from_slice(&65535u32.to_ne_bytes());      // Snaplen
    pcap.extend_from_slice(&1u32.to_ne_bytes());          // LinkType Ethernet = 1
    pcap
}

fn add_pcap_packet(pcap: &mut Vec<u8>, frame: &[u8]) {
    // Construct 802.3 Ethernet Frame header (14 bytes)
    let mut eth = Vec::new();
    eth.extend_from_slice(&[0x01, 0x80, 0xC2, 0x00, 0x00, 0x00]); // Destination MAC (OSI Multicast)
    eth.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // Source MAC
    eth.extend_from_slice(&(frame.len() as u16).to_be_bytes());   // Length field for 802.3 Ethernet
    eth.extend_from_slice(frame);

    let len = eth.len() as u32;
    pcap.extend_from_slice(&0u32.to_ne_bytes()); // ts_sec
    pcap.extend_from_slice(&0u32.to_ne_bytes()); // ts_usec
    pcap.extend_from_slice(&len.to_ne_bytes());  // incl_len
    pcap.extend_from_slice(&len.to_ne_bytes());  // orig_len
    pcap.extend_from_slice(&eth);
}

fn main() {
    let mut pcap = create_pcap_header();

    // 1. LLC Frame carrying CLNP
    let clnp_payload = ClnpBuilder::new(
        clnp_type::DATA,
        &[0x47, 0x00, 0x01, 0x02, 0x03, 0x05], // Dst NSAP
        &[0x47, 0x00, 0x01, 0x02, 0x03, 0x04], // Src NSAP
    )
    .with_payload(&[0x01, 0x02, 0x03, 0x04])
    .build();

    let llc_clnp = LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, 0x03)
        .with_payload(&clnp_payload)
        .build();
    add_pcap_packet(&mut pcap, &llc_clnp);

    // 2. LLC Frame carrying ES-IS ESH
    let esis_payload = EsisBuilder::new_esh(300, &[0x47, 0x00, 0x01, 0x00, 0x00, 0x01]).build();
    let llc_esis = LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, 0x03)
        .with_payload(&esis_payload)
        .build();
    add_pcap_packet(&mut pcap, &llc_esis);

    // 3. LLC + CLNP + COTP CR (Connection Request)
    let cotp_payload = CotpBuilder::new_cr(0x1234, CotpClass::Class4)
        .with_payload(&[0x41, 0x54, 0x4E]) // "ATN" payload
        .build();

    let clnp_cotp = ClnpBuilder::new(
        clnp_type::DATA,
        &[0x47, 0x00, 0x01, 0x02, 0x03, 0x09],
        &[0x47, 0x00, 0x01, 0x02, 0x03, 0x08],
    )
    .with_payload(&cotp_payload)
    .build();

    let llc_cotp = LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, 0x03)
        .with_payload(&clnp_cotp)
        .build();
    add_pcap_packet(&mut pcap, &llc_cotp);

    let pcap_path = "/tmp/aero_test.pcap";
    let mut file = File::create(pcap_path).expect("Failed to create pcap file");
    file.write_all(&pcap).expect("Failed to write pcap");

    println!("[+] Created PCAP file at {}", pcap_path);

    // Run tshark dissect
    let output = Command::new("/opt/homebrew/bin/tshark")
        .args(["-r", pcap_path, "-V"])
        .output()
        .expect("Failed to run tshark");

    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("=== WIRESHARK DISSECTION OUTPUT ===");
    println!("{}", stdout);
}
