//! Error types for zero-copy parsing, buffer handling, and filtering.

use core::fmt;

/// Error types encountered during zero-copy parsing, Fletcher-16 verification, or filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeroError {
    /// Provided buffer is smaller than expected header size
    BufferTooShort,
    /// Invalid magic byte / Network Layer Protocol Identifier (NLPID)
    InvalidProtocolId(u8),
    /// Invalid header length field
    InvalidHeaderLength,
    /// Invalid PDU Type / Control field
    InvalidPduType(u8),
    /// Checksum verification failed
    ChecksumMismatch,
    /// Invalid NSAP or NET address format/length
    InvalidAddressLength,
    /// Truncated packet options or parameter fields
    InvalidOptionsField,
    /// Packet field value out of expected bounds
    OutOfBounds,
    /// Filter rule compilation or tree generation failed
    FilterCompilationError,
    /// Malformed segmentation header or parameter bounds
    InvalidSegmentation,
    /// Overlapping segment offset detected (Teardrop attack counter-measure)
    OverlappingSegmentOffset,
    /// Integer overflow detected in offset or boundary calculation
    IntegerOverflowBoundary,
}

impl fmt::Display for AeroError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeroError::BufferTooShort => write!(f, "Buffer too short for protocol header"),
            AeroError::InvalidProtocolId(id) => write!(f, "Invalid Network Layer Protocol Identifier: {:#04x}", id),
            AeroError::InvalidHeaderLength => write!(f, "Header length field is invalid or inconsistent"),
            AeroError::InvalidPduType(t) => write!(f, "Invalid PDU Type: {:#04x}", t),
            AeroError::ChecksumMismatch => write!(f, "Fletcher-16 checksum verification failed"),
            AeroError::InvalidAddressLength => write!(f, "NSAP/NET address length is out of range (1..=20)"),
            AeroError::InvalidOptionsField => write!(f, "Options/Parameters field is malformed or truncated"),
            AeroError::OutOfBounds => write!(f, "Value exceeds field range boundaries"),
            AeroError::FilterCompilationError => write!(f, "Failed to compile HiCuts decision tree"),
            AeroError::InvalidSegmentation => write!(f, "Segmentation part is invalid or inconsistent"),
            AeroError::OverlappingSegmentOffset => write!(f, "Teardrop attack: Overlapping or invalid segment offset detected"),
            AeroError::IntegerOverflowBoundary => write!(f, "Integer overflow in header or segment length calculation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn test_error_display_formatting_all_variants() {
        let errors = [
            (AeroError::BufferTooShort, "Buffer too short for protocol header"),
            (AeroError::InvalidProtocolId(0x81), "Invalid Network Layer Protocol Identifier: 0x81"),
            (AeroError::InvalidHeaderLength, "Header length field is invalid or inconsistent"),
            (AeroError::InvalidPduType(0x1C), "Invalid PDU Type: 0x1c"),
            (AeroError::ChecksumMismatch, "Fletcher-16 checksum verification failed"),
            (AeroError::InvalidAddressLength, "NSAP/NET address length is out of range (1..=20)"),
            (AeroError::InvalidOptionsField, "Options/Parameters field is malformed or truncated"),
            (AeroError::OutOfBounds, "Value exceeds field range boundaries"),
            (AeroError::FilterCompilationError, "Failed to compile HiCuts decision tree"),
            (AeroError::InvalidSegmentation, "Segmentation part is invalid or inconsistent"),
            (AeroError::OverlappingSegmentOffset, "Teardrop attack: Overlapping or invalid segment offset detected"),
            (AeroError::IntegerOverflowBoundary, "Integer overflow in header or segment length calculation"),
        ];

        for (err, expected_str) in errors {
            assert_eq!(format!("{}", err), expected_str);
        }
    }
}
