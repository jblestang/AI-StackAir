//! ISO 8802-2 / IEEE 802.2 Logical Link Control (LLC) Protocol Implementation.
//!
//! Provides zero-copy parsing (`LlcFrame<'a>`) and frame building capabilities.

use crate::error::AeroError;
use core::fmt;

/// Minimum header length for standard 802.2 LLC frame (DSAP, SSAP, Control).
pub const MIN_LLC_HEADER_LEN: usize = 3;

/// Additional header length required when SNAP extension is present (3-byte OUI + 2-byte Protocol ID).
pub const SNAP_HEADER_LEN: usize = 5;

/// Length of SNAP OUI field in bytes (3 bytes).
pub const SNAP_OUI_LEN: usize = 3;

/// Byte offset of DSAP field in raw LLC frame.
pub const OFFSET_DSAP: usize = 0;

/// Byte offset of SSAP field in raw LLC frame.
pub const OFFSET_SSAP: usize = 1;

/// Byte offset of Control byte in raw LLC frame.
pub const OFFSET_CONTROL: usize = 2;

/// Length of 1-byte control field (modulo 8 mode).
pub const CONTROL_LEN_MODULO8: usize = 3;

/// Length of 2-byte control field (modulo 128 mode).
pub const CONTROL_LEN_MODULO128: usize = 4;

/// Standard Unnumbered Information (UI) frame control byte (0x03).
pub const CONTROL_UI_FRAME: u8 = 0x03;

/// Bitmask for identifying I-Frame control byte (Bit 0 == 0).
pub const CONTROL_I_FRAME_MASK: u8 = 0x01;

/// Bitmask for identifying S-Frame control byte (Bits 0..1 == 01).
pub const CONTROL_S_FRAME_MASK: u8 = 0x03;

/// Expected value for S-Frame control byte mask match (0x01).
pub const CONTROL_S_FRAME_MATCH: u8 = 0x01;

/// Bitmask for Poll/Final (P/F) bit in U-Frame and S-Frame control byte (0x10).
pub const CONTROL_PF_BITMASK: u8 = 0x10;

/// Bitmask for 7-bit sequence numbers N(S) and N(R) in modulo 128 I/S frames (0x7F).
pub const SEQUENCE_NR_MASK: u8 = 0x7F;

/// Bitmask for 2-bit S-Frame Supervisory Type (0x03).
pub const S_FRAME_TYPE_MASK: u8 = 0x03;

/// Bit shift for extracting N(S) sequence number from I-Frame control byte.
pub const SHIFT_NS_SEQUENCE: u8 = 1;

/// Bit shift for extracting N(R) sequence number from I/S-Frame control byte.
pub const SHIFT_NR_SEQUENCE: u8 = 1;

/// Bit shift for extracting Supervisory Type from S-Frame control byte.
pub const SHIFT_SUPERVISORY_TYPE: u8 = 2;

/// Standard SAP definitions for Aeronautical and OSI networks.
pub mod sap {
    /// Null SAP (0x00) used for inactive or testing endpoints.
    pub const NULL_SAP: u8 = 0x00;
    /// LLC Subnetwork Management SAP (0x02).
    pub const LLC_MANAGEMENT_SAP: u8 = 0x02;
    /// SNA Path Control SAP (0x04).
    pub const SNA_SAP: u8 = 0x04;
    /// IPv4 / DoD IP Protocol SAP (0x06).
    pub const IP_SAP: u8 = 0x06;
    /// PROWAY LAN SAP (0x0E).
    pub const PROWAY_SAP: u8 = 0x0E;
    /// Spanning Tree BPDU SAP (0x42).
    pub const SPANNING_TREE_SAP: u8 = 0x42;
    /// Subnetwork Access Protocol (SNAP) SAP extension indicator (0xAA).
    pub const SNAP_SAP: u8 = 0xAA;
    /// NetBIOS SAP (0xF0).
    pub const NETBIOS_SAP: u8 = 0xF0;
    /// ISO Connectionless Network Service SAP (0xFE) for ISO 8473 CLNP and ISO 9542 ES-IS.
    pub const ISO_CLNS_SAP: u8 = 0xFE;
    /// Global Broadcast SAP (0xFF).
    pub const GLOBAL_SAP: u8 = 0xFF;
}

/// LLC Frame Type classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlcFrameType {
    /// Information frame (Connection-oriented)
    IFrame {
        /// Send sequence number N(S)
        ns: u8,
        /// Receive sequence number N(R)
        nr: u8,
        /// Poll/Final bit
        pf: bool,
    },
    /// Supervisory frame (Control & acknowledgment)
    SFrame {
        /// Supervisory function type
        s_type: u8,
        /// Receive sequence number N(R)
        nr: u8,
        /// Poll/Final bit
        pf: bool,
    },
    /// Unnumbered frame (Unacknowledged data / control)
    UFrame {
        /// Unnumbered function type
        u_type: u8,
        /// Poll/Final bit
        pf: bool,
    },
}

/// SNAP Extension Header (Subnetwork Access Protocol).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapHeader<'a> {
    /// 3-byte Organizationally Unique Identifier
    pub oui: &'a [u8; 3],
    /// 2-byte Protocol Identifier / EtherType
    pub protocol_id: u16,
}

/// Zero-copy representation of an IEEE 802.2 LLC Frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlcFrame<'a> {
    /// Destination Service Access Point
    pub dsap: u8,
    /// Source Service Access Point
    pub ssap: u8,
    /// Classified LLC Frame Type
    pub frame_type: LlcFrameType,
    /// Optional SNAP Extension Header
    pub snap: Option<SnapHeader<'a>>,
    /// Unparsed payload slice
    pub payload: &'a [u8],
}

impl<'a> LlcFrame<'a> {
    /// Parses an LLC frame zero-copy from a raw byte slice.
    pub fn parse(buf: &'a [u8]) -> Result<Self, AeroError> {
        if buf.len() < MIN_LLC_HEADER_LEN {
            return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
        }

        let dsap = buf[OFFSET_DSAP];
        let ssap = buf[OFFSET_SSAP];
        let control_byte_1 = buf[OFFSET_CONTROL];

        let dsap_base = dsap & !0x01;
        let is_valid_sap = matches!(
            dsap_base,
            sap::NULL_SAP
                | sap::LLC_MANAGEMENT_SAP
                | sap::SNA_SAP
                | sap::IP_SAP
                | sap::PROWAY_SAP
                | sap::SPANNING_TREE_SAP
                | sap::SNAP_SAP
                | sap::NETBIOS_SAP
                | sap::ISO_CLNS_SAP
                | sap::GLOBAL_SAP
        );
        if !is_valid_sap {
            return Err(AeroError::InvalidPduType { pdu_type: dsap, payload: buf.to_vec() });
        }

        let (frame_type, header_len) = if (control_byte_1 & CONTROL_I_FRAME_MASK) == 0 {
            // I-frame (2 bytes control in 802.2 modulo 128, or 1 byte modulo 8)
            let ns = (control_byte_1 >> SHIFT_NS_SEQUENCE) & SEQUENCE_NR_MASK;
            let pf = (control_byte_1 & CONTROL_I_FRAME_MASK) != 0;
            let nr = if buf.len() >= CONTROL_LEN_MODULO128 { (buf[3] >> SHIFT_NR_SEQUENCE) & SEQUENCE_NR_MASK } else { 0 };
            let len = if buf.len() >= CONTROL_LEN_MODULO128 { CONTROL_LEN_MODULO128 } else { CONTROL_LEN_MODULO8 };
            (LlcFrameType::IFrame { ns, nr, pf }, len)
        } else if (control_byte_1 & CONTROL_S_FRAME_MASK) == CONTROL_S_FRAME_MATCH {
            // S-frame
            let s_type = (control_byte_1 >> SHIFT_SUPERVISORY_TYPE) & S_FRAME_TYPE_MASK;
            let pf = (control_byte_1 & CONTROL_PF_BITMASK) != 0;
            let nr = if buf.len() >= CONTROL_LEN_MODULO128 { (buf[3] >> SHIFT_NR_SEQUENCE) & SEQUENCE_NR_MASK } else { 0 };
            let len = if buf.len() >= CONTROL_LEN_MODULO128 { CONTROL_LEN_MODULO128 } else { CONTROL_LEN_MODULO8 };
            (LlcFrameType::SFrame { s_type, nr, pf }, len)
        } else {
            // U-frame (1 byte control)
            let u_type = control_byte_1 & !CONTROL_PF_BITMASK;
            let pf = (control_byte_1 & CONTROL_PF_BITMASK) != 0;
            (LlcFrameType::UFrame { u_type, pf }, CONTROL_LEN_MODULO8)
        };

        let rest = &buf[header_len..];

        // Check for SNAP header (DSAP = 0xAA, SSAP = 0xAA, U-frame UI control = 0x03)
        let is_snap = dsap == sap::SNAP_SAP && ssap == sap::SNAP_SAP && control_byte_1 == CONTROL_UI_FRAME;

        if is_snap {
            if rest.len() < SNAP_HEADER_LEN {
                return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
            }
            let oui = match rest[..SNAP_OUI_LEN].try_into() {
                Ok(arr) => arr,
                Err(_) => return Err(AeroError::BufferTooShort { payload: buf.to_vec() }),
            };
            let protocol_id = u16::from_be_bytes([rest[3], rest[4]]);
            let payload = &rest[SNAP_HEADER_LEN..];

            Ok(LlcFrame {
                dsap,
                ssap,
                frame_type,
                snap: Some(SnapHeader { oui, protocol_id }),
                payload,
            })
        } else {
            Ok(LlcFrame {
                dsap,
                ssap,
                frame_type,
                snap: None,
                payload: rest,
            })
        }
    }

    /// Checks if this is an Individual DSAP (bit 0 == 0).
    pub fn is_individual_dsap(&self) -> bool {
        (self.dsap & CONTROL_I_FRAME_MASK) == 0
    }

    /// Checks if this is a Command SSAP (bit 0 == 0).
    pub fn is_command_ssap(&self) -> bool {
        (self.ssap & CONTROL_I_FRAME_MASK) == 0
    }
}

/// Helper struct for constructing LLC frame byte vectors.
#[derive(Debug, Clone)]
pub struct LlcBuilder {
    /// Destination SAP
    pub dsap: u8,
    /// Source SAP
    pub ssap: u8,
    /// Control field byte
    pub control: u8,
    /// Optional SNAP Extension
    pub snap: Option<([u8; 3], u16)>,
    /// Payload vector
    pub payload: alloc::vec::Vec<u8>,
}

impl LlcBuilder {
    /// Creates a new LLC frame builder with DSAP, SSAP, and control byte.
    pub fn new(dsap: u8, ssap: u8, control: u8) -> Self {
        Self {
            dsap,
            ssap,
            control,
            snap: None,
            payload: alloc::vec::Vec::new(),
        }
    }

    /// Configures SNAP extension header on this LLC frame.
    pub fn with_snap(mut self, oui: [u8; 3], protocol_id: u16) -> Self {
        self.dsap = sap::SNAP_SAP;
        self.ssap = sap::SNAP_SAP;
        self.control = CONTROL_UI_FRAME;
        self.snap = Some((oui, protocol_id));
        self
    }

    /// Appends payload bytes to this LLC frame.
    pub fn with_payload(mut self, payload: &[u8]) -> Self {
        self.payload.extend_from_slice(payload);
        self
    }

    /// Builds and serializes the complete LLC frame into a byte vector.
    pub fn build(self) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec::Vec::with_capacity(MIN_LLC_HEADER_LEN + SNAP_HEADER_LEN + self.payload.len());
        buf.push(self.dsap);
        buf.push(self.ssap);
        buf.push(self.control);

        if let Some((oui, pid)) = self.snap {
            buf.extend_from_slice(&oui);
            buf.extend_from_slice(&pid.to_be_bytes());
        }

        buf.extend_from_slice(&self.payload);
        buf
    }
}

impl fmt::Display for LlcFrame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LLC [DSAP: {:#04x}, SSAP: {:#04x}, Type: {:?}, Payload Len: {}]",
            self.dsap, self.ssap, self.frame_type, self.payload.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_llc_parse_iso_clns() {
        let raw = [sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, CONTROL_UI_FRAME, 0x81, 0x00, 0x00];
        let frame = LlcFrame::parse(&raw).unwrap();
        assert_eq!(frame.dsap, sap::ISO_CLNS_SAP);
        assert_eq!(frame.ssap, sap::ISO_CLNS_SAP);
        assert_eq!(frame.payload, &[0x81, 0x00, 0x00]);
        assert_eq!(frame.snap, None);
    }

    #[test]
    fn test_llc_builder_roundtrip() {
        let builder = LlcBuilder::new(sap::ISO_CLNS_SAP, sap::ISO_CLNS_SAP, CONTROL_UI_FRAME)
            .with_payload(&[0x81, 0x14]);
        let bytes = builder.build();

        let parsed = LlcFrame::parse(&bytes).unwrap();
        assert_eq!(parsed.dsap, sap::ISO_CLNS_SAP);
        assert_eq!(parsed.payload, &[0x81, 0x14]);
        assert!(parsed.is_individual_dsap());
        assert!(parsed.is_command_ssap());
        assert!(!alloc::format!("{}", parsed).is_empty());
    }

    #[test]
    fn test_llc_snap_extension_builder_and_parse() {
        let oui = [0x00, 0x80, 0xC2];
        let protocol_id = 0x0800; // IPv4 over SNAP
        let payload = [0xDE, 0xAD, 0xBE, 0xEF];

        let bytes = LlcBuilder::new(0, 0, 0)
            .with_snap(oui, protocol_id)
            .with_payload(&payload)
            .build();

        let parsed = LlcFrame::parse(&bytes).unwrap();
        assert_eq!(parsed.dsap, sap::SNAP_SAP);
        assert_eq!(parsed.ssap, sap::SNAP_SAP);

        let snap = parsed.snap.expect("SNAP header missing");
        assert_eq!(snap.oui, &oui);
        assert_eq!(snap.protocol_id, protocol_id);
        assert_eq!(parsed.payload, &payload);
    }

    #[test]
    fn test_llc_iframe_and_sframe_parsing() {
        // I-Frame modulo 128 (control byte 1: bit 0 == 0)
        let iframe_bytes = [0x02, 0x02, 0x00, 0x04, 0xAA, 0xBB];
        let parsed_i = LlcFrame::parse(&iframe_bytes).unwrap();
        assert!(matches!(parsed_i.frame_type, LlcFrameType::IFrame { .. }));

        // S-Frame modulo 128 (control byte 1: bits 0..1 == 01)
        let sframe_bytes = [0x02, 0x02, 0x01, 0x04, 0xAA, 0xBB];
        let parsed_s = LlcFrame::parse(&sframe_bytes).unwrap();
        assert!(matches!(parsed_s.frame_type, LlcFrameType::SFrame { .. }));
    }

    #[test]
    fn test_llc_buffer_too_short() {
        let short_bytes = [0xFE, 0xFE];
        assert_eq!(LlcFrame::parse(&short_bytes).unwrap_err(), AeroError::BufferTooShort { payload: short_bytes.to_vec() });
    }

}
