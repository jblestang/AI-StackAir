# System Subsystem Specification (SSS) - AI-StackAir

## 1. System Identification
- **System Name**: Production & Cyber Ready Aeronautical Protocol Stack (AI-StackAir)
- **Target OS Environment**: `#![no_std]` + `alloc` Bare-Metal / RTOS (with optional `std` CLI entry points)
- **Protocol Scope**: IEEE 802.2 / ISO 8802-2 LLC, ISO 8473-1 CLNP, ISO 9542 ES-IS, ISO 8073 COTP (Class 0 & 4)

## 2. Subsystem Architecture
The system is decomposed into four modular crates:
1. `aero-stack`: Core zero-copy protocol parsers, builders, Fletcher-16 checksum verification, and HiCuts dynamic decision tree filtering engine (`no_std` + `alloc`).
2. `aero-cli`: `aero-tables` command-line firewall rule manager.
3. `aero-injector`: Legitimate frame generator and illegitimate cyber fuzzer.
4. `aero-bench`: Performance evaluation suite comparing HiCuts logarithmic filtering against linear classification.

## 3. Subsystem Interfaces
- **Link Layer Interface (LLC)**: Receives raw Ethernet/802.3 MAC frames, validates DSAP/SSAP/Control and SNAP header extensions.
- **Network Layer Interface (CLNP & ES-IS)**: Receives LLC payload. Validates NLPID (0x81 for CLNP, 0x82 for ES-IS), header length indicators, source/destination NSAP addresses, and Fletcher-16 checksums.
- **Transport Layer Interface (COTP)**: Receives CLNP payload. Validates TPDU codes (CR, CC, DR, DC, DT, ED, EA, RJ), class parameters (Class 0 & Class 4), sequence numbers, and EOT flags.
- **Filtering Interface (HiCuts)**: Intercepts frames at every layer, extracting multi-field tuples `[Layer, SAP, Src NSAP, Dst NSAP, PDU Type, Ref/Port]` and matching against HiCuts decision tree.

## 4. Cyber Security Posture
- **Default-Deny Posture**: Unconfigured frames or non-matching rules are strictly blocked (`FilterAction::Deny`).
- **Zero-Copy Memory Model**: Immutable slice views (`&'a [u8]`) prevent buffer copying, heap churn, and buffer overflow vulnerabilities.
