//! ISO 8073 Connection-Oriented Transport Protocol (COTP) Class 0 & Class 4 Implementation.
//!
//! Provides zero-copy parsing (`CotpPdu<'a>`), field extraction, full TLV parameter options parsing (`CotpOption<'a>`),
//! parameter authorization checks, and TPDU building.

use crate::error::AeroError;
use core::fmt;

/// Bitmask for extracting upper 4-bit TPDU Code from byte 1 (0xF0).
pub const TPDU_CODE_MASK: u8 = 0xF0;

/// Bitmask for extracting lower 4-bit Flow Control Credit from byte 1 (0x0F).
pub const CREDIT_MASK: u8 = 0x0F;

/// Bitmask for End of TSDU (EOT) flag in TPDU Number byte (0x80).
pub const EOT_BITMASK: u8 = 0x80;

/// Bitmask for 7-bit TPDU sequence number (0x7F).
pub const TPDU_NR_MASK: u8 = 0x7F;

/// Byte offset of Length Indicator byte (0).
pub const OFFSET_LI: usize = 0;

/// Byte offset of TPDU Code and Credit field in TPDU header bytes (0).
pub const OFFSET_CODE_CREDIT: usize = 0;

/// Byte offset of Destination Reference (2 bytes) in CR, CC, DR, DC, DT headers (1).
pub const OFFSET_DST_REF: usize = 1;

/// Byte offset of Source Reference (2 bytes) in CR, CC, DR headers (3).
pub const OFFSET_SRC_REF: usize = 3;

/// Byte offset of Transport Class parameter in CR and CC headers (5).
pub const OFFSET_CLASS: usize = 5;

/// Byte offset of Sequence Number N(R) in Class 4 DT headers (3).
pub const OFFSET_DT_CLASS4_NR: usize = 3;

/// Byte offset of Sequence Number N(R) in Class 0 DT headers (1).
pub const OFFSET_DT_CLASS0_NR: usize = 1;

/// Minimum required TPDU header length for Connection Request (CR) and Connection Confirm (CC) (6 bytes).
pub const MIN_HEADER_LEN_CR_CC: usize = 6;

/// Minimum required TPDU header length for Disconnect Request (DR) (6 bytes).
pub const MIN_HEADER_LEN_DR: usize = 6;

/// Minimum required TPDU header length for Disconnect Confirm (DC) (5 bytes).
pub const MIN_HEADER_LEN_DC: usize = 5;

/// Minimum required TPDU header length for Class 4 Data (DT) (4 bytes).
pub const MIN_HEADER_LEN_DT_CLASS4: usize = 4;

/// Minimum required TPDU header length for Class 0 Data (DT) (2 bytes).
pub const MIN_HEADER_LEN_DT_CLASS0: usize = 2;

/// Minimum required TPDU header length for generic control TPDUs (3 bytes).
pub const MIN_HEADER_LEN_GENERIC: usize = 3;

/// Standard ISO 8073 TPDU Codes.
pub mod tpdu_code {
    /// Connection Request TPDU Code (0xE0).
    pub const CR: u8 = 0xE0;
    /// Connection Confirm TPDU Code (0xD0).
    pub const CC: u8 = 0xD0;
    /// Disconnect Request TPDU Code (0x80).
    pub const DR: u8 = 0x80;
    /// Disconnect Confirm TPDU Code (0xC0).
    pub const DC: u8 = 0xC0;
    /// Data TPDU Code (0xF0).
    pub const DT: u8 = 0xF0;
    /// Expedited Data TPDU Code (0x10).
    pub const ED: u8 = 0x10;
    /// Data Acknowledgement TPDU Code (0x60).
    pub const AK: u8 = 0x60;
    /// Expedited Data Ack TPDU Code (0x20).
    pub const EA: u8 = 0x20;
    /// Reject TPDU Code (0x50).
    pub const RJ: u8 = 0x50;
    /// Error TPDU Code (0x70).
    pub const ER: u8 = 0x70;
}


/// Standard ISO 8073 & ATN Parameter Option Codes.
pub mod option_code {
    /// Maximum TPDU Size parameter code (0xC0).
    pub const MAX_TPDU_SIZE: u8 = 0xC0;
    /// Calling TSAP parameter code (0xC1).
    pub const CALLING_TSAP: u8 = 0xC1;
    /// Called TSAP parameter code (0xC2).
    pub const CALLED_TSAP: u8 = 0xC2;
    /// Checksum parameter code (0xC3).
    pub const CHECKSUM: u8 = 0xC3;
    /// Version Number parameter code (0xC4).
    pub const VERSION_NUMBER: u8 = 0xC4;
    /// Security Parameters code (0xC5).
    pub const SECURITY_PARAMETERS: u8 = 0xC5;
    /// Additional Option Selection code (0xC6).
    pub const ADDITIONAL_OPTION_SELECTION: u8 = 0xC6;
    /// Alternative Protocol Classes code (0xC7).
    pub const ALTERNATIVE_CLASSES: u8 = 0xC7;
    /// Acknowledge Time code (0x85).
    pub const ACK_TIME: u8 = 0x85;
    /// Extended Sequence Number code (0x8C).
    pub const EXTENDED_SEQUENCE_NUMBER: u8 = 0x8C;
}

/// COTP Transport Protocol Class
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CotpClass {
    /// Class 0: Simple Class (Un-multiplexed, no error recovery)
    Class0 = 0,
    /// Class 1: Basic Error Recovery Class
    Class1 = 1,
    /// Class 2: Multiplexing Class
    Class2 = 2,
    /// Class 3: Error Recovery and Multiplexing Class
    Class3 = 3,
    /// Class 4: Error Detection and Recovery Class (Avionic / ATN default)
    Class4 = 4,
}

/// Zero-copy representation of an ISO 8073 COTP TLV Parameter Option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CotpOption<'a> {
    /// Maximum TPDU Size parameter (0xC0) - value is log2 of size in bytes (e.g. 13 = 8192 bytes)
    MaxTpduSize(u8),
    /// Calling TSAP parameter (0xC1) - variable length
    CallingTsap(&'a [u8]),
    /// Called TSAP parameter (0xC2) - variable length
    CalledTsap(&'a [u8]),
    /// 16-bit Checksum parameter (0xC3)
    Checksum(u16),
    /// Version Number parameter (0xC4)
    Version(u8),
    /// Security Parameters (0xC5) - ATN Security Header
    Security(&'a [u8]),
    /// Additional Option Selection bitmask (0xC6)
    OptionSelection(u8),
    /// Alternative Protocol Classes (0xC7)
    AlternativeClasses(&'a [u8]),
    /// Acknowledge Time in ms (0x85)
    AckTime(u16),
    /// Unrecognized or vendor-specific parameter option
    Unknown {
        /// Parameter code byte
        code: u8,
        /// Raw parameter value slice
        value: &'a [u8],
    },
}

impl<'a> CotpOption<'a> {
    /// Returns the raw parameter code byte for this option.
    pub fn code(&self) -> u8 {
        match self {
            Self::MaxTpduSize(_) => option_code::MAX_TPDU_SIZE,
            Self::CallingTsap(_) => option_code::CALLING_TSAP,
            Self::CalledTsap(_) => option_code::CALLED_TSAP,
            Self::Checksum(_) => option_code::CHECKSUM,
            Self::Version(_) => option_code::VERSION_NUMBER,
            Self::Security(_) => option_code::SECURITY_PARAMETERS,
            Self::OptionSelection(_) => option_code::ADDITIONAL_OPTION_SELECTION,
            Self::AlternativeClasses(_) => option_code::ALTERNATIVE_CLASSES,
            Self::AckTime(_) => option_code::ACK_TIME,
            Self::Unknown { code, .. } => *code,
        }
    }
}

/// Zero-copy Iterator over ISO 8073 TLV Parameter Options.
#[derive(Debug, Clone)]
pub struct CotpOptionIterator<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for CotpOptionIterator<'a> {
    type Item = CotpOption<'a>;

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
            option_code::MAX_TPDU_SIZE if !val_bytes.is_empty() => CotpOption::MaxTpduSize(val_bytes[0]),
            option_code::CALLING_TSAP => CotpOption::CallingTsap(val_bytes),
            option_code::CALLED_TSAP => CotpOption::CalledTsap(val_bytes),
            option_code::CHECKSUM if val_bytes.len() >= 2 => CotpOption::Checksum(u16::from_be_bytes([val_bytes[0], val_bytes[1]])),
            option_code::VERSION_NUMBER if !val_bytes.is_empty() => CotpOption::Version(val_bytes[0]),
            option_code::SECURITY_PARAMETERS => CotpOption::Security(val_bytes),
            option_code::ADDITIONAL_OPTION_SELECTION if !val_bytes.is_empty() => CotpOption::OptionSelection(val_bytes[0]),
            option_code::ALTERNATIVE_CLASSES => CotpOption::AlternativeClasses(val_bytes),
            option_code::ACK_TIME if val_bytes.len() >= 2 => CotpOption::AckTime(u16::from_be_bytes([val_bytes[0], val_bytes[1]])),
            _ => CotpOption::Unknown { code, value: val_bytes },
        };

        Some(opt)
    }
}

/// Zero-copy COTP TPDU representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CotpPdu<'a> {
    /// Header Length Indicator byte
    pub length_indicator: u8,
    /// Extracted TPDU Code
    pub tpdu_code: u8,
    /// Flow Control Credit value
    pub credit: u8,
    /// Destination Reference number
    pub dst_ref: u16,
    /// Source Reference number
    pub src_ref: u16,
    /// Transport Protocol Class
    pub class: CotpClass,
    /// TPDU Sequence Number
    pub tpdu_nr: u8,
    /// End of TSDU flag
    pub eot: bool,
    /// Raw parameter options slice
    pub parameters: &'a [u8],
    /// Payload byte slice
    pub payload: &'a [u8],
}

impl<'a> CotpPdu<'a> {
    /// Parses a COTP TPDU zero-copy from raw byte slice.
    pub fn parse(buf: &'a [u8]) -> Result<Self, AeroError> {
        if buf.is_empty() {
            return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
        }

        let length_indicator = buf[OFFSET_LI];
        if (length_indicator as usize) >= buf.len() {
            return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
        }

        let header_len = (length_indicator as usize) + 1;
        let header_bytes = &buf[1..header_len];

        if header_bytes.is_empty() {
            return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
        }

        let raw_code = header_bytes[OFFSET_CODE_CREDIT];
        let tpdu_code = raw_code & TPDU_CODE_MASK;
        let credit = raw_code & CREDIT_MASK;

        let is_valid_tpdu = matches!(
            tpdu_code,
            tpdu_code::CR
                | tpdu_code::CC
                | tpdu_code::DR
                | tpdu_code::DC
                | tpdu_code::DT
                | tpdu_code::ED
                | tpdu_code::AK
                | tpdu_code::EA
                | tpdu_code::RJ
                | tpdu_code::ER
        );
        if !is_valid_tpdu {
            return Err(AeroError::InvalidPduType { pdu_type: tpdu_code, payload: buf.to_vec() });
        }

        let mut dst_ref = 0u16;
        let mut src_ref = 0u16;
        let mut class = CotpClass::Class0;
        let mut tpdu_nr = 0u8;
        let mut eot = true;
        let mut param_offset = 1;

        match tpdu_code {
            tpdu_code::CR | tpdu_code::CC => {
                if header_bytes.len() < MIN_HEADER_LEN_CR_CC {
                    return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
                }
                dst_ref = u16::from_be_bytes([header_bytes[OFFSET_DST_REF], header_bytes[OFFSET_DST_REF + 1]]);
                src_ref = u16::from_be_bytes([header_bytes[OFFSET_SRC_REF], header_bytes[OFFSET_SRC_REF + 1]]);
                let class_byte = header_bytes[OFFSET_CLASS];
                class = match class_byte & CREDIT_MASK {
                    0 => CotpClass::Class0,
                    1 => CotpClass::Class1,
                    2 => CotpClass::Class2,
                    3 => CotpClass::Class3,
                    4 => CotpClass::Class4,
                    _ => return Err(AeroError::InvalidPduType { pdu_type: class_byte, payload: buf.to_vec() }),
                };
                param_offset = MIN_HEADER_LEN_CR_CC;
            }
            tpdu_code::DR => {
                if header_bytes.len() < MIN_HEADER_LEN_DR {
                    return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
                }
                dst_ref = u16::from_be_bytes([header_bytes[OFFSET_DST_REF], header_bytes[OFFSET_DST_REF + 1]]);
                src_ref = u16::from_be_bytes([header_bytes[OFFSET_SRC_REF], header_bytes[OFFSET_SRC_REF + 1]]);
                param_offset = MIN_HEADER_LEN_DR;
            }
            tpdu_code::DC => {
                if header_bytes.len() < MIN_HEADER_LEN_DC {
                    return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
                }
                dst_ref = u16::from_be_bytes([header_bytes[OFFSET_DST_REF], header_bytes[OFFSET_DST_REF + 1]]);
                src_ref = u16::from_be_bytes([header_bytes[OFFSET_SRC_REF], header_bytes[OFFSET_SRC_REF + 1]]);
                param_offset = MIN_HEADER_LEN_DC;
            }
            tpdu_code::DT => {
                if header_bytes.len() < MIN_HEADER_LEN_DT_CLASS0 {
                    return Err(AeroError::BufferTooShort { payload: buf.to_vec() });
                }
                if header_bytes.len() >= MIN_HEADER_LEN_DT_CLASS4 {
                    dst_ref = u16::from_be_bytes([header_bytes[OFFSET_DST_REF], header_bytes[OFFSET_DST_REF + 1]]);
                    let nr_byte = header_bytes[OFFSET_DT_CLASS4_NR];
                    eot = (nr_byte & EOT_BITMASK) != 0;
                    tpdu_nr = nr_byte & TPDU_NR_MASK;
                    param_offset = MIN_HEADER_LEN_DT_CLASS4;
                } else {
                    // Class 0 DT
                    let nr_byte = header_bytes[OFFSET_DT_CLASS0_NR];
                    eot = (nr_byte & EOT_BITMASK) != 0;
                    tpdu_nr = nr_byte & TPDU_NR_MASK;
                    param_offset = MIN_HEADER_LEN_DT_CLASS0;
                }
            }
            tpdu_code::ED | tpdu_code::AK | tpdu_code::EA | tpdu_code::RJ | tpdu_code::ER => {
                if header_bytes.len() >= MIN_HEADER_LEN_GENERIC {
                    dst_ref = u16::from_be_bytes([header_bytes[OFFSET_DST_REF], header_bytes[OFFSET_DST_REF + 1]]);
                    param_offset = MIN_HEADER_LEN_GENERIC;
                }
            }
            _ => return Err(AeroError::InvalidPduType { pdu_type: tpdu_code, payload: buf.to_vec() }),
        }


        let parameters = if param_offset < header_bytes.len() {
            &header_bytes[param_offset..]
        } else {
            &[]
        };

        let payload = &buf[header_len..];

        Ok(CotpPdu {
            length_indicator,
            tpdu_code,
            credit,
            dst_ref,
            src_ref,
            class,
            tpdu_nr,
            eot,
            parameters,
            payload,
        })
    }

    /// Returns a zero-copy iterator over all TLV parameter options present in this COTP TPDU.
    pub fn options(&self) -> CotpOptionIterator<'a> {
        CotpOptionIterator {
            data: self.parameters,
            offset: 0,
        }
    }

    /// Checks if this COTP TPDU carries the ATN Security parameter option (0xC5).
    pub fn has_security_option(&self) -> bool {
        self.options().any(|opt| opt.code() == option_code::SECURITY_PARAMETERS)
    }

    /// Checks whether this COTP TPDU contains any parameter option code NOT present in `allowed_codes`.
    ///
    /// Returns `true` if an unauthorized or illegal option code is detected.
    pub fn has_unauthorized_options(&self, allowed_codes: &[u8]) -> bool {
        for opt in self.options() {
            let code = opt.code();
            if !allowed_codes.contains(&code) {
                return true;
            }
        }
        false
    }
}

/// Helper struct for constructing COTP TPDUs.
#[derive(Debug, Clone)]
pub struct CotpBuilder {
    /// TPDU Code
    pub tpdu_code: u8,
    /// Flow control credit
    pub credit: u8,
    /// Destination reference
    pub dst_ref: u16,
    /// Source reference
    pub src_ref: u16,
    /// Transport class
    pub class: CotpClass,
    /// Sequence number
    pub tpdu_nr: u8,
    /// End of TSDU flag
    pub eot: bool,
    /// Options vector
    pub parameters: alloc::vec::Vec<u8>,
    /// Payload vector
    pub payload: alloc::vec::Vec<u8>,
}

impl CotpBuilder {
    /// Creates a Connection Request (CR) TPDU builder.
    pub fn new_cr(src_ref: u16, class: CotpClass) -> Self {
        Self {
            tpdu_code: tpdu_code::CR,
            credit: 0,
            dst_ref: 0,
            src_ref,
            class,
            tpdu_nr: 0,
            eot: true,
            parameters: alloc::vec::Vec::new(),
            payload: alloc::vec::Vec::new(),
        }
    }

    /// Creates a Connection Confirm (CC) TPDU builder.
    pub fn new_cc(dst_ref: u16, src_ref: u16, class: CotpClass) -> Self {
        Self {
            tpdu_code: tpdu_code::CC,
            credit: 0,
            dst_ref,
            src_ref,
            class,
            tpdu_nr: 0,
            eot: true,
            parameters: alloc::vec::Vec::new(),
            payload: alloc::vec::Vec::new(),
        }
    }

    /// Creates a Disconnect Request (DR) TPDU builder.
    pub fn new_dr(dst_ref: u16, src_ref: u16) -> Self {
        Self {
            tpdu_code: tpdu_code::DR,
            credit: 0,
            dst_ref,
            src_ref,
            class: CotpClass::Class4,
            tpdu_nr: 0,
            eot: true,
            parameters: alloc::vec::Vec::new(),
            payload: alloc::vec::Vec::new(),
        }
    }

    /// Creates a Disconnect Confirm (DC) TPDU builder.
    pub fn new_dc(dst_ref: u16, src_ref: u16) -> Self {
        Self {
            tpdu_code: tpdu_code::DC,
            credit: 0,
            dst_ref,
            src_ref,
            class: CotpClass::Class4,
            tpdu_nr: 0,
            eot: true,
            parameters: alloc::vec::Vec::new(),
            payload: alloc::vec::Vec::new(),
        }
    }

    /// Creates a Data (DT) TPDU builder.
    pub fn new_dt(dst_ref: u16, tpdu_nr: u8, eot: bool) -> Self {
        Self {
            tpdu_code: tpdu_code::DT,
            credit: 0,
            dst_ref,
            src_ref: 0,
            class: CotpClass::Class4,
            tpdu_nr,
            eot,
            parameters: alloc::vec::Vec::new(),
            payload: alloc::vec::Vec::new(),
        }
    }

    /// Configures the COTP protocol class (Class 0 .. Class 4).
    pub fn with_class(mut self, class: CotpClass) -> Self {
        self.class = class;
        self
    }

    /// Appends a raw TLV parameter option to this COTP TPDU.
    pub fn with_option(mut self, code: u8, value: &[u8]) -> Self {
        self.parameters.push(code);
        self.parameters.push(value.len() as u8);
        self.parameters.extend_from_slice(value);
        self
    }

    /// Appends Maximum TPDU Size option (0xC0).
    pub fn with_max_tpdu_size(self, size_exponent: u8) -> Self {
        self.with_option(option_code::MAX_TPDU_SIZE, &[size_exponent])
    }

    /// Appends Calling TSAP option (0xC1).
    pub fn with_calling_tsap(self, tsap: &[u8]) -> Self {
        self.with_option(option_code::CALLING_TSAP, tsap)
    }

    /// Appends Called TSAP option (0xC2).
    pub fn with_called_tsap(self, tsap: &[u8]) -> Self {
        self.with_option(option_code::CALLED_TSAP, tsap)
    }

    /// Appends Security Parameters option (0xC5).
    pub fn with_security_parameters(self, sec: &[u8]) -> Self {
        self.with_option(option_code::SECURITY_PARAMETERS, sec)
    }

    /// Appends Checksum option (0xC3).
    pub fn with_checksum(self, checksum: u16) -> Self {
        self.with_option(option_code::CHECKSUM, &checksum.to_be_bytes())
    }

    /// Appends Acknowledgement Time option (0x85).
    pub fn with_ack_time(self, ack_time: u16) -> Self {
        self.with_option(option_code::ACK_TIME, &ack_time.to_be_bytes())
    }

    /// Appends payload bytes to this COTP TPDU.
    pub fn with_payload(mut self, payload: &[u8]) -> Self {
        self.payload.extend_from_slice(payload);
        self
    }

    /// Builds and serializes the complete COTP TPDU into a byte vector.
    pub fn build(self) -> alloc::vec::Vec<u8> {
        let mut header = alloc::vec::Vec::new();

        let code_byte = (self.tpdu_code & TPDU_CODE_MASK) | (self.credit & CREDIT_MASK);
        header.push(code_byte);

        match self.tpdu_code {
            tpdu_code::CR | tpdu_code::CC => {
                header.extend_from_slice(&self.dst_ref.to_be_bytes());
                header.extend_from_slice(&self.src_ref.to_be_bytes());
                header.push(self.class as u8);
            }
            tpdu_code::DR => {
                header.extend_from_slice(&self.dst_ref.to_be_bytes());
                header.extend_from_slice(&self.src_ref.to_be_bytes());
                header.push(0x00);
            }
            tpdu_code::DC => {
                header.extend_from_slice(&self.dst_ref.to_be_bytes());
                header.extend_from_slice(&self.src_ref.to_be_bytes());
            }
            tpdu_code::DT => {
                if self.class == CotpClass::Class0 {
                    let mut nr = self.tpdu_nr & TPDU_NR_MASK;
                    if self.eot {
                        nr |= EOT_BITMASK;
                    }
                    header.push(nr);
                } else {
                    header.extend_from_slice(&self.dst_ref.to_be_bytes());
                    let mut nr = self.tpdu_nr & TPDU_NR_MASK;
                    if self.eot {
                        nr |= EOT_BITMASK;
                    }
                    header.push(nr);
                }
            }
            _ => {
                header.extend_from_slice(&self.dst_ref.to_be_bytes());
            }
        }

        header.extend_from_slice(&self.parameters);

        let li = header.len() as u8;
        let mut result = alloc::vec::Vec::with_capacity(1 + header.len() + self.payload.len());
        result.push(li);
        result.extend_from_slice(&header);
        result.extend_from_slice(&self.payload);
        result
    }
}

impl fmt::Display for CotpPdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "COTP [Code: {:#04x}, DstRef: {}, SrcRef: {}, Class: {:?}, PayloadLen: {}]",
            self.tpdu_code,
            self.dst_ref,
            self.src_ref,
            self.class,
            self.payload.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cotp_cr_builder_and_options_parsing() {
        let builder = CotpBuilder::new_cr(0x1234, CotpClass::Class4)
            .with_max_tpdu_size(0x0D) // 8192 bytes
            .with_calling_tsap(&[0x41, 0x54, 0x4E])
            .with_security_parameters(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let raw = builder.build();

        let parsed = CotpPdu::parse(&raw).unwrap();
        assert_eq!(parsed.tpdu_code, tpdu_code::CR);
        assert_eq!(parsed.src_ref, 0x1234);
        assert_eq!(parsed.class, CotpClass::Class4);

        let opts: alloc::vec::Vec<CotpOption<'_>> = parsed.options().collect();
        assert_eq!(opts.len(), 3);
        assert_eq!(opts[0], CotpOption::MaxTpduSize(0x0D));
        assert_eq!(opts[1], CotpOption::CallingTsap(&[0x41, 0x54, 0x4E]));
        assert_eq!(opts[2], CotpOption::Security(&[0xDE, 0xAD, 0xBE, 0xEF]));

        // Option Authorization Test: allow only MaxTpduSize and CallingTsap
        let allowed = [option_code::MAX_TPDU_SIZE, option_code::CALLING_TSAP];
        assert!(parsed.has_unauthorized_options(&allowed)); // Security (0xC5) is present so unauthorized!

        let allowed_with_sec = [option_code::MAX_TPDU_SIZE, option_code::CALLING_TSAP, option_code::SECURITY_PARAMETERS];
        assert!(!parsed.has_unauthorized_options(&allowed_with_sec));
        assert!(!alloc::format!("{}", parsed).is_empty());
    }

    #[test]
    fn test_cotp_cc_dr_dc_dt_builders_and_options() {
        // CC Builder
        let cc_raw = CotpBuilder::new_cc(0x1111, 0x2222, CotpClass::Class4)
            .with_called_tsap(&[0x01, 0x02])
            .with_option(option_code::VERSION_NUMBER, &[1])
            .build();
        let parsed_cc = CotpPdu::parse(&cc_raw).unwrap();
        assert_eq!(parsed_cc.tpdu_code, tpdu_code::CC);
        assert_eq!(parsed_cc.dst_ref, 0x1111);
        assert_eq!(parsed_cc.src_ref, 0x2222);

        // DR Builder
        let dr_raw = CotpBuilder::new_dr(0x3333, 0x4444)
            .with_checksum(0x1234)
            .with_ack_time(100)
            .build();
        let parsed_dr = CotpPdu::parse(&dr_raw).unwrap();
        assert_eq!(parsed_dr.tpdu_code, tpdu_code::DR);

        // DC Builder
        let dc_raw = CotpBuilder::new_dc(0x5555, 0x6666).build();
        let parsed_dc = CotpPdu::parse(&dc_raw).unwrap();
        assert_eq!(parsed_dc.tpdu_code, tpdu_code::DC);

        // DT Builder Class 4
        let dt_raw = CotpBuilder::new_dt(0x7777, 5, true)
            .with_payload(&[0xAA, 0xBB])
            .build();
        let parsed_dt = CotpPdu::parse(&dt_raw).unwrap();
        assert_eq!(parsed_dt.tpdu_code, tpdu_code::DT);
        assert_eq!(parsed_dt.dst_ref, 0x7777);
        assert_eq!(parsed_dt.tpdu_nr, 5);
        assert!(parsed_dt.eot);
        assert_eq!(parsed_dt.payload, &[0xAA, 0xBB]);
    }
}
