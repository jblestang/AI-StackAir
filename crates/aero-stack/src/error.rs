//! Error types for zero-copy parsing, buffer handling, and filtering.

use alloc::vec::Vec;
use core::fmt;

/// Error types encountered during zero-copy parsing, Fletcher-16 verification, or filtering.
/// Each variant carries the exact raw byte payload that triggered the failure for SOC audit inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AeroError {
    /// Provided buffer is smaller than expected header size
    BufferTooShort {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Invalid magic byte / Network Layer Protocol Identifier (NLPID)
    InvalidProtocolId {
        /// Invalid NLPID value encountered
        id: u8,
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Invalid header length field
    InvalidHeaderLength {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Invalid PDU Type / Control field
    InvalidPduType {
        /// Invalid PDU type or SAP code encountered
        pdu_type: u8,
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Checksum verification failed
    ChecksumMismatch {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Invalid NSAP or NET address format/length
    InvalidAddressLength {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Truncated packet options or parameter fields
    InvalidOptionsField {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Packet field value out of expected bounds
    OutOfBounds {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Filter rule compilation or tree generation failed
    FilterCompilationError {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Malformed segmentation header or parameter bounds
    InvalidSegmentation {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Overlapping segment offset detected (Teardrop attack counter-measure)
    OverlappingSegmentOffset {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
    /// Integer overflow detected in offset or boundary calculation
    IntegerOverflowBoundary {
        /// Raw buffer payload causing error
        payload: Vec<u8>,
    },
}

impl AeroError {
    /// Returns a slice reference to the raw byte payload that caused this error.
    pub fn payload(&self) -> &[u8] {
        match self {
            Self::BufferTooShort { payload }
            | Self::InvalidProtocolId { payload, .. }
            | Self::InvalidHeaderLength { payload }
            | Self::InvalidPduType { payload, .. }
            | Self::ChecksumMismatch { payload }
            | Self::InvalidAddressLength { payload }
            | Self::InvalidOptionsField { payload }
            | Self::OutOfBounds { payload }
            | Self::FilterCompilationError { payload }
            | Self::InvalidSegmentation { payload }
            | Self::OverlappingSegmentOffset { payload }
            | Self::IntegerOverflowBoundary { payload } => payload.as_slice(),
        }
    }

    /// Returns the invalid PDU type or protocol ID associated with this error, if applicable.
    pub fn pdu_type(&self) -> Option<u8> {
        match self {
            Self::InvalidProtocolId { id, .. } => Some(*id),
            Self::InvalidPduType { pdu_type, .. } => Some(*pdu_type),
            _ => None,
        }
    }
}

impl fmt::Display for AeroError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeroError::BufferTooShort { payload } => {
                write!(f, "Buffer too short for protocol header (len: {})", payload.len())
            }
            AeroError::InvalidProtocolId { id, payload } => {
                write!(f, "Invalid Network Layer Protocol Identifier: {:#04x} (len: {})", id, payload.len())
            }
            AeroError::InvalidHeaderLength { payload } => {
                write!(f, "Header length field is invalid or inconsistent (len: {})", payload.len())
            }
            AeroError::InvalidPduType { pdu_type, payload } => {
                write!(f, "Invalid PDU Type: {:#04x} (len: {})", pdu_type, payload.len())
            }
            AeroError::ChecksumMismatch { payload } => {
                write!(f, "Fletcher-16 checksum verification failed (len: {})", payload.len())
            }
            AeroError::InvalidAddressLength { payload } => {
                write!(f, "NSAP/NET address length is out of range (1..=20) (len: {})", payload.len())
            }
            AeroError::InvalidOptionsField { payload } => {
                write!(f, "Options/Parameters field is malformed or truncated (len: {})", payload.len())
            }
            AeroError::OutOfBounds { payload } => {
                write!(f, "Value exceeds field range boundaries (len: {})", payload.len())
            }
            AeroError::FilterCompilationError { payload } => {
                write!(f, "Failed to compile HiCuts decision tree (len: {})", payload.len())
            }
            AeroError::InvalidSegmentation { payload } => {
                write!(f, "Segmentation part is invalid or inconsistent (len: {})", payload.len())
            }
            AeroError::OverlappingSegmentOffset { payload } => {
                write!(f, "Teardrop attack: Overlapping or invalid segment offset detected (len: {})", payload.len())
            }
            AeroError::IntegerOverflowBoundary { payload } => {
                write!(f, "Integer overflow in header or segment length calculation (len: {})", payload.len())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    #[test]
    fn test_error_display_formatting_all_variants() {
        let dummy = vec![0x11, 0x22];
        let errors = [
            (
                AeroError::BufferTooShort { payload: dummy.clone() },
                "Buffer too short for protocol header (len: 2)",
            ),
            (
                AeroError::InvalidProtocolId { id: 0x81, payload: dummy.clone() },
                "Invalid Network Layer Protocol Identifier: 0x81 (len: 2)",
            ),
            (
                AeroError::InvalidHeaderLength { payload: dummy.clone() },
                "Header length field is invalid or inconsistent (len: 2)",
            ),
            (
                AeroError::InvalidPduType { pdu_type: 0x1C, payload: dummy.clone() },
                "Invalid PDU Type: 0x1c (len: 2)",
            ),
            (
                AeroError::ChecksumMismatch { payload: dummy.clone() },
                "Fletcher-16 checksum verification failed (len: 2)",
            ),
            (
                AeroError::InvalidAddressLength { payload: dummy.clone() },
                "NSAP/NET address length is out of range (1..=20) (len: 2)",
            ),
            (
                AeroError::InvalidOptionsField { payload: dummy.clone() },
                "Options/Parameters field is malformed or truncated (len: 2)",
            ),
            (
                AeroError::OutOfBounds { payload: dummy.clone() },
                "Value exceeds field range boundaries (len: 2)",
            ),
            (
                AeroError::FilterCompilationError { payload: dummy.clone() },
                "Failed to compile HiCuts decision tree (len: 2)",
            ),
            (
                AeroError::InvalidSegmentation { payload: dummy.clone() },
                "Segmentation part is invalid or inconsistent (len: 2)",
            ),
            (
                AeroError::OverlappingSegmentOffset { payload: dummy.clone() },
                "Teardrop attack: Overlapping or invalid segment offset detected (len: 2)",
            ),
            (
                AeroError::IntegerOverflowBoundary { payload: dummy.clone() },
                "Integer overflow in header or segment length calculation (len: 2)",
            ),
        ];

        for (err, expected_str) in errors {
            assert_eq!(format!("{}", err), expected_str);
            assert_eq!(err.payload(), dummy.as_slice());
        }
    }
}

