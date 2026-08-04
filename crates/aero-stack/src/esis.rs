//! ISO 9542 End System to Intermediate System (ES-IS) Protocol Implementation.
//!
//! Provides zero-copy parsing (`EsisPdu<'a>`), Fletcher-16 verification, ESH/ISH/RD PDU handling, and PDU building.

use crate::checksum::{calculate_fletcher16_bytes, verify_fletcher16};
use crate::clnp::MAX_NSAP_LEN;
use crate::error::AeroError;
use core::fmt;

/// ISO 9542 ES-IS Network Layer Protocol Identifier (0x82).
pub const ESIS_NLPID: u8 = 0x82;

/// Standard ES-IS Protocol Version (0x01).
pub const ESIS_VERSION: u8 = 0x01;

/// Minimum fixed header length for an ES-IS PDU in bytes (9 bytes).
pub const MIN_ESIS_HEADER_LEN: usize = 9;

/// Default ES-IS holding time in seconds (300 seconds = 5 minutes).
pub const DEFAULT_HOLDING_TIME: u16 = 300;

/// Byte offset of NLPID in ES-IS header (0).
pub const OFFSET_NLPID: usize = 0;

/// Byte offset of Header Length Indicator in ES-IS header (1).
pub const OFFSET_HEADER_LEN: usize = 1;

/// Byte offset of Version in ES-IS header (2).
pub const OFFSET_VERSION: usize = 2;

/// Byte offset of Reserved byte in ES-IS header (3).
pub const OFFSET_RESERVED: usize = 3;

/// Byte offset of PDU Type Code in ES-IS header (4).
pub const OFFSET_PDU_TYPE: usize = 4;

/// Byte offset of Holding Time in ES-IS header (5).
pub const OFFSET_HOLDING_TIME: usize = 5;

/// Byte offset of Checksum in ES-IS header (7).
pub const OFFSET_CHECKSUM: usize = 7;

/// Bitmask for 5-bit PDU Type field in ES-IS header (0x1F).
pub const PDU_TYPE_MASK: u8 = 0x1F;

/// Standard ES-IS PDU Types.
pub mod pdu_type {
    /// End System Hello PDU Type Code (2 / 0x02).
    pub const ESH: u8 = 0x02;
    /// Intermediate System Hello PDU Type Code (4 / 0x04).
    pub const ISH: u8 = 0x04;
    /// Redirect PDU Type Code (6 / 0x06).
    pub const RD: u8 = 0x06;
}

/// Zero-copy ES-IS PDU representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsisPdu<'a> {
    /// Network Layer Protocol Identifier (0x82)
    pub nlpid: u8,
    /// Header length indicator in bytes
    pub header_length: u8,
    /// Protocol version (0x01)
    pub version: u8,
    /// Extracted PDU Type code
    pub pdu_type: u8,
    /// Holding time in seconds
    pub holding_time: u16,
    /// 16-bit Fletcher-16 checksum
    pub checksum: u16,
    /// Source address or System ID slice reference
    pub source_or_system_id: &'a [u8],
    /// Options byte slice
    pub options: &'a [u8],
}

impl<'a> EsisPdu<'a> {
    /// Parses an ES-IS PDU zero-copy from a raw byte slice.
    pub fn parse(buf: &'a [u8]) -> Result<Self, AeroError> {

        if buf.len() < MIN_ESIS_HEADER_LEN {
            return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
        }

        let nlpid = buf[OFFSET_NLPID];
        if nlpid != ESIS_NLPID {
            return Err(AeroError::InvalidProtocolId { id: nlpid, payload: buf.to_vec() });
        }

        let header_length = buf[OFFSET_HEADER_LEN];
        if (header_length as usize) < MIN_ESIS_HEADER_LEN || (header_length as usize) > buf.len() {
            return Err(AeroError::InvalidHeaderLength { payload: buf.to_vec() });
        }

        let version = buf[OFFSET_VERSION];
        if version != ESIS_VERSION {
            return Err(AeroError::InvalidProtocolId { id: version, payload: buf.to_vec() });
        }

        let pdu_type = buf[OFFSET_PDU_TYPE] & PDU_TYPE_MASK;
        let is_valid_pdu = matches!(pdu_type, pdu_type::ESH | pdu_type::ISH | pdu_type::RD);
        if !is_valid_pdu {
            return Err(AeroError::InvalidPduType { pdu_type, payload: buf.to_vec() });
        }

        let holding_time = u16::from_be_bytes([buf[OFFSET_HOLDING_TIME], buf[OFFSET_HOLDING_TIME + 1]]);
        let checksum = u16::from_be_bytes([buf[OFFSET_CHECKSUM], buf[OFFSET_CHECKSUM + 1]]);

        let header_bytes = &buf[..header_length as usize];

        // Verify checksum if not 0x0000
        if checksum != 0 && !verify_fletcher16(header_bytes) {
            return Err(AeroError::ChecksumMismatch { payload: buf.to_vec() });
        }

        let mut offset = MIN_ESIS_HEADER_LEN;
        let source_or_system_id = match pdu_type {
            pdu_type::ESH => {
                if offset >= header_bytes.len() {
                    return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
                }
                let num_addrs = header_bytes[offset];
                offset += 1;
                if num_addrs == 0 || offset >= header_bytes.len() {
                    &[]
                } else {
                    let addr_len = header_bytes[offset] as usize;
                    offset += 1;
                    if addr_len > MAX_NSAP_LEN || offset + addr_len > header_bytes.len() {
                        return Err(AeroError::InvalidAddressLength { payload: buf.to_vec() });
                    }
                    let addr = &header_bytes[offset..offset + addr_len];
                    offset += addr_len;
                    addr
                }
            }
            pdu_type::ISH | pdu_type::RD => {
                if offset >= header_bytes.len() {
                    return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
                }
                let addr_len = header_bytes[offset] as usize;
                offset += 1;
                if addr_len > MAX_NSAP_LEN || offset + addr_len > header_bytes.len() {
                    return Err(AeroError::InvalidAddressLength { payload: buf.to_vec() });
                }
                let addr = &header_bytes[offset..offset + addr_len];
                offset += addr_len;
                addr
            }
            _ => &[],
        };

        let options = &header_bytes[offset..];

        Ok(EsisPdu {
            nlpid,
            header_length,
            version,
            pdu_type,
            holding_time,
            checksum,
            source_or_system_id,
            options,
        })
    }

}

/// Helper struct for constructing ES-IS PDUs.
#[derive(Debug, Clone)]
pub struct EsisBuilder {
    /// ES-IS PDU Type code
    pub pdu_type: u8,
    /// Holding time in seconds
    pub holding_time: u16,
    /// System ID / NET byte vector
    pub system_id: alloc::vec::Vec<u8>,
    /// Options byte vector
    pub options: alloc::vec::Vec<u8>,
}

impl EsisBuilder {
    /// Creates an ESH (End System Hello) PDU builder.
    pub fn new_esh(holding_time: u16, system_id: &[u8]) -> Self {
        Self {
            pdu_type: pdu_type::ESH,
            holding_time,
            system_id: system_id.to_vec(),
            options: alloc::vec::Vec::new(),
        }
    }

    /// Creates an ISH (Intermediate System Hello) PDU builder.
    pub fn new_ish(holding_time: u16, system_id: &[u8]) -> Self {
        Self {
            pdu_type: pdu_type::ISH,
            holding_time,
            system_id: system_id.to_vec(),
            options: alloc::vec::Vec::new(),
        }
    }

    /// Creates a Redirect (RD) PDU builder.
    pub fn new_rd(holding_time: u16, destination: &[u8], subnetwork_addr: &[u8]) -> Self {
        let mut builder = Self {
            pdu_type: pdu_type::RD,
            holding_time,
            system_id: destination.to_vec(),
            options: alloc::vec::Vec::new(),
        };
        builder.options.extend_from_slice(subnetwork_addr);
        builder
    }

    /// Builds and serializes the complete ES-IS PDU with computed Fletcher-16 checksum.
    pub fn build(self) -> alloc::vec::Vec<u8> {
        let mut header_len = MIN_ESIS_HEADER_LEN;
        if self.pdu_type == pdu_type::ESH {
            header_len += 1 + 1 + self.system_id.len();
        } else if self.pdu_type == pdu_type::ISH {
            header_len += 1 + self.system_id.len();
        }
        header_len += self.options.len();

        let mut buf = alloc::vec::Vec::with_capacity(header_len);

        buf.push(ESIS_NLPID);
        buf.push(header_len as u8);
        buf.push(ESIS_VERSION);
        buf.push(0x00); // Reserved

        buf.push(self.pdu_type & PDU_TYPE_MASK);
        buf.extend_from_slice(&self.holding_time.to_be_bytes());
        buf.extend_from_slice(&[0, 0]); // Checksum placeholder

        if self.pdu_type == pdu_type::ESH {
            buf.push(1); // 1 address
            buf.push(self.system_id.len() as u8);
            buf.extend_from_slice(&self.system_id);
        } else if self.pdu_type == pdu_type::ISH {
            buf.push(self.system_id.len() as u8);
            buf.extend_from_slice(&self.system_id);
        }

        buf.extend_from_slice(&self.options);

        // Calculate Fletcher-16 checksum
        calculate_fletcher16_bytes(&mut buf, OFFSET_CHECKSUM);

        buf
    }
}

impl fmt::Display for EsisPdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ES-IS [Type: {:#04x}, HoldingTime: {}s, System ID Len: {}]",
            self.pdu_type,
            self.holding_time,
            self.source_or_system_id.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_esis_esh_builder_and_parse() {
        let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x01];
        let builder = EsisBuilder::new_esh(DEFAULT_HOLDING_TIME, &sys_id);
        let bytes = builder.build();

        let parsed = EsisPdu::parse(&bytes).unwrap();
        assert_eq!(parsed.pdu_type, pdu_type::ESH);
        assert_eq!(parsed.holding_time, DEFAULT_HOLDING_TIME);
        assert_eq!(parsed.source_or_system_id, &sys_id);
        assert!(!alloc::format!("{}", parsed).is_empty());
    }

    #[test]
    fn test_esis_ish_and_rd_builders_and_parse() {
        let sys_id = [0x47, 0x00, 0x01, 0x00, 0x00, 0x02];

        // ISH Builder
        let ish_bytes = EsisBuilder::new_ish(600, &sys_id).build();
        let parsed_ish = EsisPdu::parse(&ish_bytes).unwrap();
        assert_eq!(parsed_ish.pdu_type, pdu_type::ISH);
        assert_eq!(parsed_ish.holding_time, 600);
        assert_eq!(parsed_ish.source_or_system_id, &sys_id);

        // RD Builder
        let dst_nsap = [0x47, 0x00, 0x01, 0x02];
        let sub_addr = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let rd_bytes = EsisBuilder::new_rd(300, &dst_nsap, &sub_addr).build();
        let parsed_rd = EsisPdu::parse(&rd_bytes).unwrap();
        assert_eq!(parsed_rd.pdu_type, pdu_type::RD);
        assert_eq!(parsed_rd.holding_time, 300);
    }
}
