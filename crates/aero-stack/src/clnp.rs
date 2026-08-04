//! ISO 8473-1 Connectionless Network Protocol (CLNP) Implementation.
//!
//! Provides zero-copy parsing (`ClnpPdu<'a>`), field extraction, Fletcher-16 verification, full TLV options parsing (`ClnpOption<'a>`),
//! option authorization checks, and PDU building.

use crate::checksum::{calculate_fletcher16_bytes, verify_fletcher16};
use crate::error::AeroError;
use core::fmt;

/// ISO 8473 Network Layer Protocol Identifier (0x81).
pub const CLNP_NLPID: u8 = 0x81;

/// Standard CLNP Protocol Version / Extension Identifier (0x01).
pub const CLNP_VERSION: u8 = 0x01;

/// Minimum fixed header length for a CLNP PDU in bytes (Fixed part through Checksum).
pub const MIN_CLNP_HEADER_LEN: usize = 9;

/// Maximum allowed length of a Destination or Source NSAP Address in bytes per ISO 8473.
pub const MAX_NSAP_LEN: usize = 20;

/// Default PDU lifetime in 500 ms units (64 units = 32 seconds).
pub const DEFAULT_CLNP_LIFETIME: u8 = 64;

/// Byte offset of NLPID in CLNP header (0).
pub const OFFSET_NLPID: usize = 0;

/// Byte offset of Header Length Indicator in CLNP header (1).
pub const OFFSET_HEADER_LEN: usize = 1;

/// Byte offset of Version in CLNP header (2).
pub const OFFSET_VERSION: usize = 2;

/// Byte offset of Lifetime in CLNP header (3).
pub const OFFSET_LIFETIME: usize = 4;

/// Byte offset of Flags & PDU Type byte in CLNP header (4).
pub const OFFSET_FLAGS: usize = 4;

/// Byte offset of Segment Length in CLNP header (5).
pub const OFFSET_SEGMENT_LEN: usize = 5;

/// Byte offset of Checksum in CLNP header (7).
pub const OFFSET_CHECKSUM: usize = 7;

/// Bitmask for Segmentation Permitted (SP) flag in header byte 4 (0x80).
pub const FLAG_SP_MASK: u8 = 0x80;

/// Bitmask for More Segments (MS) flag in header byte 4 (0x40).
pub const FLAG_MS_MASK: u8 = 0x40;

/// Bitmask for Error Report (ER) flag in header byte 4 (0x20).
pub const FLAG_ER_MASK: u8 = 0x20;

/// Bitmask for extracting PDU Type Code from header byte 4 (0x1F).
pub const PDU_TYPE_MASK: u8 = 0x1F;


/// Fixed byte length of the CLNP segmentation header part (DUID, Offset, Total Length).
pub const SEGMENTATION_HEADER_LEN: usize = 6;

/// Standard CLNP PDU Types.
pub mod pdu_type {
    /// Data PDU Type Code (28 / 0x1C).
    pub const DATA: u8 = 0x1C;
    /// Error Report PDU Type Code (1 / 0x01).
    pub const ERROR_REPORT: u8 = 0x01;
    /// Echo Request PDU Type Code (30 / 0x1E).
    pub const ECHO_REQUEST: u8 = 0x1E;
    /// Echo Response PDU Type Code (31 / 0x1F).
    pub const ECHO_RESPONSE: u8 = 0x1F;
}


/// Standard ISO 8473 CLNP Parameter Option Codes.
pub mod option_code {
    /// Security Parameters option code (0xC5).
    pub const SECURITY_PARAMETERS: u8 = 0xC5;
    /// Source Routing option code (0xC8).
    pub const SOURCE_ROUTING: u8 = 0xC8;
    /// Recording of Route option code (0xC9).
    pub const RECORDING_OF_ROUTE: u8 = 0xC9;
    /// Quality of Service Maintenance option code (0xCA).
    pub const QUALITY_OF_SERVICE: u8 = 0xCA;
    /// Priority option code (0xCB).
    pub const PRIORITY: u8 = 0xCB;
    /// Scope option code (0xCC).
    pub const SCOPE: u8 = 0xCC;
    /// Padding option code (0xCD).
    pub const PADDING: u8 = 0xCD;
}

/// NSAP (Network Service Access Point) Address View.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NsapAddress<'a>(pub &'a [u8]);

impl<'a> NsapAddress<'a> {
    /// Returns the length of this NSAP address in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Checks if this NSAP address is empty (0 bytes).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the underlying byte slice reference.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl fmt::Display for NsapAddress<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NSAP:0x")?;
        for b in self.0 {
            write!(f, "{:02X}", b)?;
        }
        Ok(())
    }
}

/// Optional Segmentation Header in CLNP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClnpSegmentationHeader {
    /// Data Unit Identifier (DUID)
    pub duid: u16,
    /// Segment Offset in bytes
    pub segment_offset: u16,
    /// Total PDU Length in bytes
    pub total_length: u16,
}

/// Zero-copy representation of an ISO 8473 CLNP Parameter Option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClnpOption<'a> {
    /// Security Parameters (0xC5) - ATN Security label
    Security(&'a [u8]),
    /// Source Routing option (0xC8)
    SourceRouting(&'a [u8]),
    /// Recording of Route option (0xC9)
    RecordingOfRoute(&'a [u8]),
    /// Quality of Service Maintenance option (0xCA)
    QualityOfService(&'a [u8]),
    /// Priority level 0..14 (0xCB)
    Priority(u8),
    /// Scope parameter (0xCC)
    Scope(u8),
    /// Padding octets (0xCD)
    Padding(&'a [u8]),
    /// Unrecognized or vendor-specific parameter option
    Unknown {
        /// Parameter code byte
        code: u8,
        /// Raw parameter value slice
        value: &'a [u8],
    },
}

impl<'a> ClnpOption<'a> {
    /// Returns the raw parameter code byte for this option.
    pub fn code(&self) -> u8 {
        match self {
            Self::Security(_) => option_code::SECURITY_PARAMETERS,
            Self::SourceRouting(_) => option_code::SOURCE_ROUTING,
            Self::RecordingOfRoute(_) => option_code::RECORDING_OF_ROUTE,
            Self::QualityOfService(_) => option_code::QUALITY_OF_SERVICE,
            Self::Priority(_) => option_code::PRIORITY,
            Self::Scope(_) => option_code::SCOPE,
            Self::Padding(_) => option_code::PADDING,
            Self::Unknown { code, .. } => *code,
        }
    }
}

/// Zero-copy Iterator over ISO 8473 TLV Parameter Options.
#[derive(Debug, Clone)]
pub struct ClnpOptionIterator<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for ClnpOptionIterator<'a> {
    type Item = ClnpOption<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.data.len() {
            return None;
        }
        if self.offset + 2 > self.data.len() {
            self.offset = self.data.len();
            return None;
        }

        let code = self.data[self.offset];
        let len = self.data[self.offset + 1] as usize;
        let start = self.offset + 2;
        let end = match start.checked_add(len) {
            Some(e) if e <= self.data.len() => e,
            _ => {
                self.offset = self.data.len();
                return None;
            }
        };

        let val_bytes = &self.data[start..end];
        self.offset = end;

        let opt = match code {
            option_code::SECURITY_PARAMETERS => ClnpOption::Security(val_bytes),
            option_code::SOURCE_ROUTING => ClnpOption::SourceRouting(val_bytes),
            option_code::RECORDING_OF_ROUTE => ClnpOption::RecordingOfRoute(val_bytes),
            option_code::QUALITY_OF_SERVICE => ClnpOption::QualityOfService(val_bytes),
            option_code::PRIORITY if !val_bytes.is_empty() => ClnpOption::Priority(val_bytes[0]),
            option_code::SCOPE if !val_bytes.is_empty() => ClnpOption::Scope(val_bytes[0]),
            option_code::PADDING => ClnpOption::Padding(val_bytes),
            _ => ClnpOption::Unknown { code, value: val_bytes },
        };

        Some(opt)
    }
}

/// Zero-copy CLNP PDU Representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClnpPdu<'a> {
    /// Network Layer Protocol Identifier (0x81)
    pub nlpid: u8,
    /// Total header length indicator in bytes
    pub header_length: u8,
    /// Protocol version (0x01)
    pub version: u8,
    /// Remaining lifetime in 500 ms units
    pub lifetime: u8,
    /// Header flags byte (SP, MS, ER, PDU Type)
    pub flags: u8,
    /// Extracted PDU Type code
    pub pdu_type: u8,
    /// Total segment length in bytes
    pub segment_length: u16,
    /// 16-bit Fletcher-16 checksum
    pub checksum: u16,
    /// Destination NSAP Address
    pub dst_nsap: NsapAddress<'a>,
    /// Source NSAP Address
    pub src_nsap: NsapAddress<'a>,
    /// Optional Segmentation Part header
    pub segmentation: Option<ClnpSegmentationHeader>,
    /// Raw unparsed options slice
    pub options: &'a [u8],
    /// Payload byte slice
    pub payload: &'a [u8],
}

impl<'a> ClnpPdu<'a> {
    /// Parses a CLNP PDU zero-copy from a raw slice.
    pub fn parse(buf: &'a [u8]) -> Result<Self, AeroError> {
        if buf.len() < MIN_CLNP_HEADER_LEN {
            return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
        }

        let nlpid = buf[OFFSET_NLPID];
        if nlpid != CLNP_NLPID {
            return Err(AeroError::InvalidProtocolId { id: nlpid, payload: buf.to_vec() });
        }

        let header_length = buf[OFFSET_HEADER_LEN];
        if (header_length as usize) < MIN_CLNP_HEADER_LEN || (header_length as usize) > buf.len() {
            return Err(AeroError::InvalidHeaderLength { payload: buf.to_vec() });
        }

        let version = buf[OFFSET_VERSION];
        if version != CLNP_VERSION {
            return Err(AeroError::InvalidProtocolId { id: version, payload: buf.to_vec() });
        }

        let lifetime = buf[3];
        let flags_byte = buf[OFFSET_FLAGS];
        let pdu_type = flags_byte & PDU_TYPE_MASK;

        let is_valid_pdu_type = matches!(
            pdu_type,
            pdu_type::DATA | pdu_type::ERROR_REPORT | pdu_type::ECHO_REQUEST | pdu_type::ECHO_RESPONSE
        );
        if !is_valid_pdu_type {
            return Err(AeroError::InvalidPduType { pdu_type, payload: buf.to_vec() });
        }

        let segment_length = u16::from_be_bytes([buf[OFFSET_SEGMENT_LEN], buf[OFFSET_SEGMENT_LEN + 1]]);
        let checksum = u16::from_be_bytes([buf[OFFSET_CHECKSUM], buf[OFFSET_CHECKSUM + 1]]);

        let header_bytes = &buf[..header_length as usize];

        // Verify checksum if not 0x0000
        if checksum != 0 && !verify_fletcher16(header_bytes) {
            return Err(AeroError::ChecksumMismatch { payload: buf.to_vec() });
        }

        let mut offset = MIN_CLNP_HEADER_LEN;

        // Destination NSAP
        if offset >= header_bytes.len() {
            return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
        }
        let dst_len = header_bytes[offset] as usize;
        offset += 1;
        if dst_len > MAX_NSAP_LEN || offset + dst_len > header_bytes.len() {
            return Err(AeroError::InvalidAddressLength { payload: buf.to_vec() });
        }
        let dst_nsap = NsapAddress(&header_bytes[offset..offset + dst_len]);
        offset += dst_len;

        // Source NSAP
        if offset >= header_bytes.len() {
            return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
        }
        let src_len = header_bytes[offset] as usize;
        offset += 1;
        if src_len > MAX_NSAP_LEN || offset + src_len > header_bytes.len() {
            return Err(AeroError::InvalidAddressLength { payload: buf.to_vec() });
        }
        let src_nsap = NsapAddress(&header_bytes[offset..offset + src_len]);
        offset += src_len;

        // Teardrop Counter-Measure: Segment length must be at least as large as header length
        if (segment_length as usize) < (header_length as usize) {
            return Err(AeroError::InvalidHeaderLength { payload: buf.to_vec() });
        }

        // Segmentation Part
        let sp_flag = (flags_byte & FLAG_SP_MASK) != 0;
        let segmentation = if sp_flag {
            if offset + SEGMENTATION_HEADER_LEN > header_bytes.len() {
                return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
            }
            let duid = u16::from_be_bytes([header_bytes[offset], header_bytes[offset + 1]]);
            let segment_offset = u16::from_be_bytes([header_bytes[offset + 2], header_bytes[offset + 3]]);
            let total_length = u16::from_be_bytes([header_bytes[offset + 4], header_bytes[offset + 5]]);
            offset += SEGMENTATION_HEADER_LEN;

            // Teardrop Counter-Measure 1: Segment offset must not exceed total_length
            if segment_offset >= total_length && total_length > 0 {
                return Err(AeroError::OverlappingSegmentOffset { payload: buf.to_vec() });
            }

            // Teardrop Counter-Measure 2: Segment offset + payload_len must not overflow or exceed total_length
            let payload_in_segment = segment_length.saturating_sub(header_length as u16);
            if let Some(end_offset) = segment_offset.checked_add(payload_in_segment) {
                if end_offset > total_length && total_length > 0 {
                    return Err(AeroError::OverlappingSegmentOffset { payload: buf.to_vec() });
                }
            } else {
                return Err(AeroError::IntegerOverflowBoundary { payload: buf.to_vec() });
            }

            // RFC 1858 §3.1 / RFC 3128 §2.1 Counter-Measure: First Fragment (offset == 0) must contain minimum L4 Transport Header (6 bytes)
            if segment_offset == 0 && (flags_byte & FLAG_MS_MASK) != 0 && payload_in_segment < 6 {
                return Err(AeroError::OverlappingSegmentOffset { payload: buf.to_vec() });
            }

            // RFC 1858 §3.2 Counter-Measure: Non-zero offset fragment (0 < offset < 6) attempting transport header overwrite
            if segment_offset > 0 && segment_offset < 6 {
                return Err(AeroError::OverlappingSegmentOffset { payload: buf.to_vec() });
            }

            Some(ClnpSegmentationHeader {
                duid,
                segment_offset,
                total_length,
            })
        } else {
            None
        };


        // Options Part
        let options = &header_bytes[offset..];
        let payload = &buf[header_length as usize..];

        Ok(ClnpPdu {
            nlpid,
            header_length,
            version,
            lifetime,
            flags: flags_byte,
            pdu_type,
            segment_length,
            checksum,
            dst_nsap,
            src_nsap,
            segmentation,
            options,
            payload,
        })
    }

    /// Returns a zero-copy iterator over all TLV parameter options present in this CLNP PDU.
    pub fn option_iterator(&self) -> ClnpOptionIterator<'a> {
        ClnpOptionIterator {
            data: self.options,
            offset: 0,
        }
    }

    /// Checks if this CLNP PDU carries the ATN Security parameter option (0xC5).
    pub fn has_security_option(&self) -> bool {
        self.option_iterator().any(|opt| opt.code() == option_code::SECURITY_PARAMETERS)
    }

    /// Checks whether this CLNP PDU contains any parameter option code NOT present in `allowed_codes`.
    ///
    /// Returns `true` if an unauthorized or illegal option code is detected.
    pub fn has_unauthorized_options(&self, allowed_codes: &[u8]) -> bool {
        for opt in self.option_iterator() {
            let code = opt.code();
            if !allowed_codes.contains(&code) {
                return true;
            }
        }
        false
    }

    /// Checks if Segmentation Permitted (SP) flag is set.
    pub fn is_segmentation_permitted(&self) -> bool {
        (self.flags & FLAG_SP_MASK) != 0
    }

    /// Checks if More Segments (MS) flag is set.
    pub fn is_more_segments(&self) -> bool {
        (self.flags & FLAG_MS_MASK) != 0
    }

    /// Checks if Error Report (ER) flag is set.
    pub fn is_error_report_requested(&self) -> bool {
        (self.flags & FLAG_ER_MASK) != 0
    }
}

/// Helper struct for constructing CLNP PDUs.
#[derive(Debug, Clone)]
pub struct ClnpBuilder {
    /// Lifetime value
    pub lifetime: u8,
    /// PDU Type code
    pub pdu_type: u8,
    /// Segmentation Permitted flag
    pub sp: bool,
    /// More Segments flag
    pub ms: bool,
    /// Error Report flag
    pub er: bool,
    /// Destination NSAP byte vector
    pub dst_nsap: alloc::vec::Vec<u8>,
    /// Source NSAP byte vector
    pub src_nsap: alloc::vec::Vec<u8>,
    /// Optional segmentation parameter
    pub segmentation: Option<ClnpSegmentationHeader>,
    /// Options byte vector
    pub options: alloc::vec::Vec<u8>,
    /// Payload byte vector
    pub payload: alloc::vec::Vec<u8>,
}

impl ClnpBuilder {
    /// Creates a new CLNP builder with default lifetime, destination and source NSAPs.
    pub fn new(pdu_type: u8, dst_nsap: &[u8], src_nsap: &[u8]) -> Self {
        Self {
            lifetime: DEFAULT_CLNP_LIFETIME,
            pdu_type,
            sp: false,
            ms: false,
            er: true,
            dst_nsap: dst_nsap.to_vec(),
            src_nsap: src_nsap.to_vec(),
            segmentation: None,
            options: alloc::vec::Vec::new(),
            payload: alloc::vec::Vec::new(),
        }
    }

    /// Sets CLNP PDU lifetime field.
    pub fn with_lifetime(mut self, lifetime: u8) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Configures segmentation parameter on this CLNP builder.
    pub fn with_segmentation(mut self, duid: u16, segment_offset: u16, total_length: u16) -> Self {
        self.sp = true;
        self.segmentation = Some(ClnpSegmentationHeader {
            duid,
            segment_offset,
            total_length,
        });
        self
    }

    /// Appends a raw TLV parameter option to this CLNP PDU.
    pub fn with_option(mut self, code: u8, value: &[u8]) -> Self {
        self.options.push(code);
        self.options.push(value.len() as u8);
        self.options.extend_from_slice(value);
        self
    }

    /// Appends Security Parameters option (0xC5).
    pub fn with_security(self, sec: &[u8]) -> Self {
        self.with_option(option_code::SECURITY_PARAMETERS, sec)
    }

    /// Appends Priority option (0xCB).
    pub fn with_priority(self, priority: u8) -> Self {
        self.with_option(option_code::PRIORITY, &[priority])
    }

    /// Appends Quality of Service option (0xCA).
    pub fn with_qos(self, qos: &[u8]) -> Self {
        self.with_option(option_code::QUALITY_OF_SERVICE, qos)
    }

    /// Appends payload bytes to this CLNP builder.
    pub fn with_payload(mut self, payload: &[u8]) -> Self {
        self.payload.extend_from_slice(payload);
        self
    }

    /// Builds and serializes the complete CLNP PDU into a byte vector with calculated Fletcher-16 checksum.
    pub fn build(self) -> alloc::vec::Vec<u8> {
        let seg_len = if self.sp { SEGMENTATION_HEADER_LEN } else { 0 };
        let header_len = MIN_CLNP_HEADER_LEN + 1 + self.dst_nsap.len() + 1 + self.src_nsap.len() + seg_len + self.options.len();
        let total_pdu_len = header_len + self.payload.len();

        let mut buf = alloc::vec::Vec::with_capacity(total_pdu_len);

        buf.push(CLNP_NLPID);
        buf.push(header_len as u8);
        buf.push(CLNP_VERSION);
        buf.push(self.lifetime);

        let mut flags = self.pdu_type & PDU_TYPE_MASK;
        if self.sp {
            flags |= FLAG_SP_MASK;
        }
        if self.ms {
            flags |= FLAG_MS_MASK;
        }
        if self.er {
            flags |= FLAG_ER_MASK;
        }
        buf.push(flags);

        buf.extend_from_slice(&(total_pdu_len as u16).to_be_bytes());
        buf.extend_from_slice(&[0, 0]); // Checksum placeholder

        // Dst NSAP
        buf.push(self.dst_nsap.len() as u8);
        buf.extend_from_slice(&self.dst_nsap);

        // Src NSAP
        buf.push(self.src_nsap.len() as u8);
        buf.extend_from_slice(&self.src_nsap);

        if let Some(seg) = self.segmentation {
            buf.extend_from_slice(&seg.duid.to_be_bytes());
            buf.extend_from_slice(&seg.segment_offset.to_be_bytes());
            buf.extend_from_slice(&seg.total_length.to_be_bytes());
        }

        buf.extend_from_slice(&self.options);

        // Compute Fletcher-16 checksum over header
        calculate_fletcher16_bytes(&mut buf[..header_len], OFFSET_CHECKSUM);

        buf.extend_from_slice(&self.payload);
        buf
    }
}

/// Active state for reassembling CLNP fragments for a single flow (DUID + Src NSAP + Dst NSAP).
#[derive(Debug, Clone)]
pub struct ClnpFlowReassembly {
    /// Data Unit Identifier
    pub duid: u16,
    /// Total expected payload length in bytes
    pub total_length: u16,
    /// Received byte segments stored as (start_offset, end_offset) pairs
    pub received_segments: alloc::vec::Vec<(u16, u16)>,
    /// Accumulated payload buffer
    pub buffer: alloc::vec::Vec<u8>,
}

impl ClnpFlowReassembly {
    /// Creates a new flow reassembly context with allocated buffer space.
    pub fn new(duid: u16, total_length: u16) -> Self {
        Self {
            duid,
            total_length,
            received_segments: alloc::vec::Vec::new(),
            buffer: alloc::vec::from_elem(0u8, total_length as usize),
        }
    }

    /// Adds a fragment payload to this flow while enforcing strict RFC 1858 / BSD Overlapping Fragment Prohibitions.
    ///
    /// Returns `Ok(true)` when all segments have been fully reassembled without overlap.
    pub fn add_fragment(&mut self, offset: u16, payload: &[u8]) -> Result<bool, AeroError> {
        let end_offset = match offset.checked_add(payload.len() as u16) {
            Some(e) if e <= self.total_length => e,
            _ => return Err(AeroError::OverlappingSegmentOffset { payload: payload.to_vec() }),
        };

        // RFC 1858 Overlap Check: Reject if new segment [offset..end_offset] intersects any existing segment
        for &(existing_start, existing_end) in &self.received_segments {
            if offset < existing_end && end_offset > existing_start {
                return Err(AeroError::OverlappingSegmentOffset { payload: payload.to_vec() }); // OVERLAPPING FRAGMENT DETECTED!
            }
        }


        // Copy payload slice into reassembly buffer
        let start_idx = offset as usize;
        let end_idx = end_offset as usize;
        self.buffer[start_idx..end_idx].copy_from_slice(payload);
        self.received_segments.push((offset, end_offset));

        // Check if all bytes have been received
        let mut total_received = 0u16;
        for &(s, e) in &self.received_segments {
            total_received += e - s;
        }

        Ok(total_received >= self.total_length)
    }
}

impl fmt::Display for ClnpPdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CLNP [Type: {:#04x}, Src: {}, Dst: {}, TotalLen: {}, PayloadLen: {}]",
            self.pdu_type,
            self.src_nsap,
            self.dst_nsap,
            self.segment_length,
            self.payload.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clnp_builder_and_options_parsing() {
        let src_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x04];
        let dst_nsap = [0x47, 0x00, 0x01, 0x02, 0x03, 0x05];
        let payload = [0x11, 0x22, 0x33, 0x44];

        let builder = ClnpBuilder::new(pdu_type::DATA, &dst_nsap, &src_nsap)
            .with_priority(12)
            .with_security(&[0xDE, 0xAD])
            .with_payload(&payload);
        let raw = builder.build();

        let parsed = ClnpPdu::parse(&raw).unwrap();
        assert_eq!(parsed.pdu_type, pdu_type::DATA);
        assert_eq!(parsed.src_nsap.as_bytes(), &src_nsap);
        assert_eq!(parsed.dst_nsap.as_bytes(), &dst_nsap);
        assert_eq!(parsed.payload, &payload);

        let opts: alloc::vec::Vec<ClnpOption<'_>> = parsed.option_iterator().collect();
        assert_eq!(opts.len(), 2);
        assert_eq!(opts[0], ClnpOption::Priority(12));
        assert_eq!(opts[1], ClnpOption::Security(&[0xDE, 0xAD]));

        let allowed = [option_code::PRIORITY, option_code::SECURITY_PARAMETERS];
        assert!(!parsed.has_unauthorized_options(&allowed));

        let strict_allowed = [option_code::PRIORITY];
        assert!(parsed.has_unauthorized_options(&strict_allowed));

        assert!(!alloc::format!("{}", parsed).is_empty());
        assert!(!alloc::format!("{}", parsed.src_nsap).is_empty());
    }

    #[test]
    fn test_clnp_all_options_variants_and_builder() {
        let src_nsap = [0x47, 0x00, 0x01];
        let dst_nsap = [0x47, 0x00, 0x02];

        let raw = ClnpBuilder::new(pdu_type::DATA, &dst_nsap, &src_nsap)
            .with_lifetime(128)
            .with_qos(&[0x01, 0x02])
            .with_option(option_code::SOURCE_ROUTING, &[0x01, 0x02])
            .with_option(option_code::RECORDING_OF_ROUTE, &[0x03])
            .with_option(option_code::SCOPE, &[0x05])
            .with_option(option_code::PADDING, &[0x00, 0x00])
            .with_option(0xFE, &[0xAA]) // Unknown option
            .build();

        let parsed = ClnpPdu::parse(&raw).unwrap();
        assert_eq!(parsed.lifetime, 128);

        let opts: alloc::vec::Vec<ClnpOption<'_>> = parsed.option_iterator().collect();
        assert!(opts.len() >= 5);
        assert_eq!(opts[0].code(), option_code::QUALITY_OF_SERVICE);
        assert_eq!(opts[1].code(), option_code::SOURCE_ROUTING);
        assert_eq!(opts[2].code(), option_code::RECORDING_OF_ROUTE);
        assert_eq!(opts[3].code(), option_code::SCOPE);
        assert_eq!(opts[4].code(), option_code::PADDING);
    }
}
