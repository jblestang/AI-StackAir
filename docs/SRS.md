# System Requirement Specification (SRS) - AI-StackAir

## 1. Functional Requirements

### 1.1 Protocol Standard Compliance
- **SRS-FUNC-01**: Complete compliance with IEEE 802.2 / ISO 8802-2 Logical Link Control (LLC) including I-frame, S-frame, U-frame, and SNAP extension.
- **SRS-FUNC-02**: Complete compliance with ISO/IEC 8473-1 Connectionless Network Protocol (CLNP) including NLPID 0x81, header length, lifetime, flags, segmentation header, NSAP addressing (up to 20 bytes), and options.
- **SRS-FUNC-03**: Complete compliance with ISO 9542 End System to Intermediate System (ES-IS) including NLPID 0x82, ESH, ISH, RD PDUs, holding time, and NETs.
- **SRS-FUNC-04**: Complete compliance with ISO 8073 Connection-Oriented Transport Protocol (COTP) supporting Class 0 and Class 4 TPDUs (CR, CC, DR, DC, DT, ED, EA, RJ, ER).

### 1.2 Cyber Filtering & Security
- **SRS-SEC-01 (Deny-All Baseline)**: The filter engine MUST enforce a default-deny security policy. Unless explicitly allowed by an active rule, every packet at every layer MUST yield `FilterAction::Deny`.
- **SRS-SEC-02 (HiCuts Optimization)**: Packet filtering MUST utilize a dynamic multi-field HiCuts decision tree classification algorithm across 6 dimensions (`[Layer, SAP, Src NSAP, Dst NSAP, PDU Type, Ref/Port]`).
- **SRS-SEC-03 (Zero-Copy Safety)**: All header parsers MUST operate zero-copy on byte slices (`&'a [u8]`) without memory allocation or slice duplication during parsing.

### 1.3 Tooling & Verification
- **SRS-TOOL-01 (CLI Firewall)**: The system MUST provide an `aero-tables` CLI for managing rules, inspecting security status, and testing raw frame hex strings.
- **SRS-TOOL-02 (Fuzzer & Injector)**: The system MUST provide an `aero-injector` tool to emit valid frames and fuzzed/illegitimate frame mutations across all layers.
- **SRS-PERF-01 (Benchmarks)**: The system MUST include an `aero-bench` suite evaluating zero-copy parsing throughput and HiCuts classification speed vs. linear scan.

## 2. Non-Functional & Embedded Requirements
- **SRS-NF-01 (`no_std` Target)**: Core stack (`aero-stack`) MUST compile under `#![no_std]` using `alloc` for memory allocation.
