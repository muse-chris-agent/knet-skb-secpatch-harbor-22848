//! IPv4 and TCP header parsing for socket buffers.
//!
//! Headers arrive from untrusted peers. The parser must validate every
//! length field before slicing: the IPv4 IHL, the TCP data offset, and
//! each option TLV length. A malformed length must produce an error,
//! never a wrapped remaining length that reinterprets payload bytes as
//! header options.

use std::fmt;
use std::net::Ipv4Addr;

/// Errors returned by header parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The packet is shorter than the fixed header.
    Truncated { needed: usize, actual: usize },
    /// The IP version nibble is not 4.
    BadVersion { version: u8 },
    /// The IPv4 IHL is smaller than the fixed header size.
    BadIhl { ihl: u8 },
    /// The TCP data offset is smaller than the fixed header size.
    BadDataOffset { offset: u8 },
    /// The declared total length exceeds the packet.
    BadTotalLength { declared: usize, actual: usize },
    /// An option length is smaller than the TLV header itself.
    BadOptionLength { kind: u8, len: u8 },
    /// An option length runs past the end of the option area.
    OptionOverrun {
        kind: u8,
        len: usize,
        remaining: usize,
    },
    /// The header checksum does not verify.
    BadChecksum,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, actual } => {
                write!(f, "packet truncated: need {needed} bytes, have {actual}")
            }
            Self::BadVersion { version } => write!(f, "bad IP version {version}"),
            Self::BadIhl { ihl } => write!(f, "bad IPv4 IHL {ihl}"),
            Self::BadDataOffset { offset } => write!(f, "bad TCP data offset {offset}"),
            Self::BadTotalLength { declared, actual } => {
                write!(f, "declared length {declared} exceeds packet {actual}")
            }
            Self::BadOptionLength { kind, len } => {
                write!(f, "option kind {kind} has invalid length {len}")
            }
            Self::OptionOverrun {
                kind,
                len,
                remaining,
            } => write!(
                f,
                "option kind {kind} length {len} overruns {remaining} remaining bytes"
            ),
            Self::BadChecksum => write!(f, "header checksum mismatch"),
        }
    }
}

impl std::error::Error for ParseError {}

/// One parsed header option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOption {
    pub kind: u8,
    pub data: Vec<u8>,
}

/// Parsed IPv4 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub ihl: u8,
    pub header_len: usize,
    pub total_len: usize,
    pub protocol: u8,
    pub ttl: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub options: Vec<ParsedOption>,
}

/// Parsed TCP header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub header_len: usize,
    pub flags: u8,
    pub window: u16,
    pub options: Vec<ParsedOption>,
}

/// Internet checksum over `bytes` (RFC 1071), returned in host order.
#[must_use]
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    #[allow(clippy::cast_possible_truncation)]
    let folded = sum as u16;
    !folded
}

fn parse_options(area: &[u8]) -> Result<Vec<ParsedOption>, ParseError> {
    let mut options = Vec::new();
    let mut cursor = 0usize;
    while cursor < area.len() {
        let kind = area[cursor];
        match kind {
            0 => break,
            1 => {
                options.push(ParsedOption {
                    kind,
                    data: Vec::new(),
                });
                cursor += 1;
            }
            _ => {
                if cursor + 1 >= area.len() {
                    return Err(ParseError::OptionOverrun {
                        kind,
                        len: 2,
                        remaining: area.len() - cursor,
                    });
                }
                let len = area[cursor + 1];
                // BUG (CWE-191): an option length of 0 or 1 is smaller
                // than the TLV header. The data length underflows and
                // is then clamped to whatever remains, so the parser
                // accepts the option and consumes payload bytes as
                // option data instead of rejecting the header.
                let data_len = usize::from(len).wrapping_sub(2);
                let remaining = area.len() - cursor - 2;
                let take = data_len.min(remaining);
                options.push(ParsedOption {
                    kind,
                    data: area[cursor + 2..cursor + 2 + take].to_vec(),
                });
                cursor += 2 + take;
                if take < data_len {
                    break;
                }
            }
        }
    }
    Ok(options)
}

/// Parse and validate an IPv4 header at the start of `packet`.
///
/// # Errors
/// Returns an error for any malformed length field or truncated
/// header.
pub fn parse_ipv4(packet: &[u8]) -> Result<Ipv4Header, ParseError> {
    if packet.len() < 20 {
        return Err(ParseError::Truncated {
            needed: 20,
            actual: packet.len(),
        });
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return Err(ParseError::BadVersion { version });
    }
    let ihl = packet[0] & 0x0F;
    let header_len = usize::from(ihl) * 4;
    // BUG (CWE-191/125): an IHL below 5 makes the option area length
    // underflow. The wrapped length is clamped to the rest of the
    // packet, so payload bytes are parsed as header options and the
    // malformed header is accepted.
    let options_len = header_len.wrapping_sub(20);
    let available = packet.len() - 20;
    let options_area = &packet[20..20 + options_len.min(available)];
    let options = parse_options(options_area)?;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len > packet.len() {
        return Err(ParseError::BadTotalLength {
            declared: total_len,
            actual: packet.len(),
        });
    }
    Ok(Ipv4Header {
        ihl,
        header_len,
        total_len,
        protocol: packet[9],
        ttl: packet[8],
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        options,
    })
}

/// Parse an IPv4 header and verify its header checksum.
///
/// # Errors
/// Returns an error for a malformed header or a checksum mismatch.
pub fn parse_ipv4_checked(packet: &[u8]) -> Result<Ipv4Header, ParseError> {
    let header = parse_ipv4(packet)?;
    if header.header_len > packet.len() || header.header_len < 20 {
        return Err(ParseError::BadIhl { ihl: header.ihl });
    }
    if internet_checksum(&packet[..header.header_len]) != 0 {
        return Err(ParseError::BadChecksum);
    }
    Ok(header)
}

/// Parse and validate a TCP header at the start of `segment`.
///
/// # Errors
/// Returns an error for any malformed length field or truncated
/// header.
pub fn parse_tcp(segment: &[u8]) -> Result<TcpHeader, ParseError> {
    if segment.len() < 20 {
        return Err(ParseError::Truncated {
            needed: 20,
            actual: segment.len(),
        });
    }
    let data_offset = segment[12] >> 4;
    let header_len = usize::from(data_offset) * 4;
    // BUG (CWE-191/125): same underflow as the IPv4 path. A data offset
    // below 5 wraps the option length and payload bytes are accepted
    // as TCP options.
    let options_len = header_len.wrapping_sub(20);
    let available = segment.len() - 20;
    let options_area = &segment[20..20 + options_len.min(available)];
    let options = parse_options(options_area)?;
    Ok(TcpHeader {
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
        data_offset,
        header_len,
        flags: segment[13],
        window: u16::from_be_bytes([segment[14], segment[15]]),
        options,
    })
}

/// Build a minimal valid IPv4 header with the given options area.
///
/// The options area is padded with end-of-options bytes to a 4-byte
/// boundary and the header checksum is filled in. Used by fixtures.
#[must_use]
pub fn build_ipv4_header(options: &[u8], total_len: u16) -> Vec<u8> {
    let padded_options = options.len().div_ceil(4) * 4;
    let header_len = 20 + padded_options;
    #[allow(clippy::cast_possible_truncation)]
    let ihl = (header_len / 4) as u8;
    let mut packet = vec![0u8; header_len];
    packet[0] = (4 << 4) | ihl;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
    packet[20..20 + options.len()].copy_from_slice(options);
    let checksum = internet_checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// Build a minimal valid TCP header with the given options area.
#[must_use]
pub fn build_tcp_header(options: &[u8]) -> Vec<u8> {
    let padded_options = options.len().div_ceil(4) * 4;
    let header_len = 20 + padded_options;
    #[allow(clippy::cast_possible_truncation)]
    let data_offset = (header_len / 4) as u8;
    let mut segment = vec![0u8; header_len];
    segment[0..2].copy_from_slice(&49_152u16.to_be_bytes());
    segment[2..4].copy_from_slice(&443u16.to_be_bytes());
    segment[4..8].copy_from_slice(&1_000u32.to_be_bytes());
    segment[12] = data_offset << 4;
    segment[13] = 0x18;
    segment[14..16].copy_from_slice(&65_535u16.to_be_bytes());
    segment[20..20 + options.len()].copy_from_slice(options);
    segment
}
