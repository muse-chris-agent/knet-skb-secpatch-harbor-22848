//! Packet filter loads at register-derived offsets.
//!
//! A filter program runs against an untrusted packet. Each load derives
//! its byte offset from a 64-bit register value shifted left by an
//! immediate. The security invariant is strict: a load may only touch
//! bytes inside the packet, and any register or shift that cannot be
//! represented exactly must be rejected instead of being narrowed.

use std::fmt;

/// Errors returned by packet filter evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    /// The effective offset lies outside the packet.
    OutOfBounds { offset: u64, packet_len: usize },
    /// The shift immediate is too large to apply exactly.
    ShiftTooLarge { shift: u32 },
    /// The register value overflowed while computing the offset.
    OffsetOverflow { reg: u64, shift: u32 },
    /// The program counter left the instruction stream.
    BadProgramCounter { pc: usize },
    /// The program exceeded the instruction budget.
    BudgetExceeded { budget: usize },
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds { offset, packet_len } => {
                write!(f, "offset {offset} outside packet of {packet_len} bytes")
            }
            Self::ShiftTooLarge { shift } => write!(f, "shift {shift} is too large"),
            Self::OffsetOverflow { reg, shift } => {
                write!(f, "offset overflow for reg {reg} shifted by {shift}")
            }
            Self::BadProgramCounter { pc } => write!(f, "bad program counter {pc}"),
            Self::BudgetExceeded { budget } => {
                write!(f, "instruction budget {budget} exceeded")
            }
        }
    }
}

impl std::error::Error for FilterError {}

/// One packet filter instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Insn {
    /// Load a big-endian word at `reg << shift` into the accumulator.
    LoadWord { reg: u64, shift: u32 },
    /// Load one byte at `reg << shift` into the accumulator.
    LoadByte { reg: u64, shift: u32 },
    /// Add an immediate to the accumulator.
    AddImm(u32),
    /// Jump forward by `skip` instructions when the accumulator equals
    /// `value`.
    JumpIfEq { value: u32, skip: usize },
    /// Accept the packet with the current accumulator as the verdict.
    Accept,
    /// Reject the packet.
    Reject,
}

/// A validated packet filter program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    insns: Vec<Insn>,
    budget: usize,
}

impl Program {
    /// Build a program with the default instruction budget.
    #[must_use]
    pub fn new(insns: Vec<Insn>) -> Self {
        Self { insns, budget: 256 }
    }

    /// Build a program with an explicit instruction budget.
    #[must_use]
    pub fn with_budget(insns: Vec<Insn>, budget: usize) -> Self {
        Self { insns, budget }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.insns.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.insns.is_empty()
    }

    /// Evaluate the program against `packet`.
    ///
    /// Returns `Ok(Some(verdict))` on accept, `Ok(None)` on reject, and
    /// an error when a load would leave the packet or the program is
    /// malformed.
    ///
    /// # Errors
    /// Returns an error when a load leaves the packet or the program
    /// is malformed or exceeds its instruction budget.
    pub fn eval(&self, packet: &[u8]) -> Result<Option<u32>, FilterError> {
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        let mut steps: usize = 0;
        loop {
            if steps >= self.budget {
                return Err(FilterError::BudgetExceeded {
                    budget: self.budget,
                });
            }
            steps += 1;
            let insn = self
                .insns
                .get(pc)
                .ok_or(FilterError::BadProgramCounter { pc })?;
            match insn {
                Insn::LoadWord { reg, shift } => {
                    acc = read_u32_at(packet, *reg, *shift)?;
                    pc += 1;
                }
                Insn::LoadByte { reg, shift } => {
                    acc = u32::from(read_u8_at(packet, *reg, *shift)?);
                    pc += 1;
                }
                Insn::AddImm(value) => {
                    acc = acc.wrapping_add(*value);
                    pc += 1;
                }
                Insn::JumpIfEq { value, skip } => {
                    if acc == *value {
                        pc += 1 + skip;
                    } else {
                        pc += 1;
                    }
                }
                Insn::Accept => return Ok(Some(acc)),
                Insn::Reject => return Ok(None),
            }
        }
    }
}

/// Compute the effective byte offset for a load.
///
/// The register is a full 64-bit value. Narrowing it before the bounds
/// check would let a large register alias a small in-packet offset.
#[allow(clippy::cast_possible_truncation)]
fn effective_offset(reg: u64, shift: u32) -> Result<u64, FilterError> {
    // BUG (CWE-125): the register is masked to 32 bits and the shift is
    // masked to 5 bits, so a register of 2^32 + 8 aliases offset 8 and a
    // shift of 32 aliases shift 0. The later bounds check only sees the
    // narrowed value and passes.
    let masked_reg = reg as u32;
    let masked_shift = shift & 31;
    Ok(u64::from(masked_reg.wrapping_shl(masked_shift)))
}

/// Read a big-endian word at `reg << shift` inside `packet`.
///
/// # Errors
/// Returns an error when the offset computation overflows or the
/// word would lie outside the packet.
pub fn read_u32_at(packet: &[u8], reg: u64, shift: u32) -> Result<u32, FilterError> {
    let offset = effective_offset(reg, shift)?;
    let end = offset
        .checked_add(4)
        .ok_or(FilterError::OffsetOverflow { reg, shift })?;
    if end > packet.len() as u64 {
        return Err(FilterError::OutOfBounds {
            offset,
            packet_len: packet.len(),
        });
    }
    #[allow(clippy::cast_possible_truncation)]
    let start = offset as usize;
    let bytes = &packet[start..start + 4];
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read one byte at `reg << shift` inside `packet`.
///
/// # Errors
/// Returns an error when the offset computation overflows or the
/// byte would lie outside the packet.
pub fn read_u8_at(packet: &[u8], reg: u64, shift: u32) -> Result<u8, FilterError> {
    let offset = effective_offset(reg, shift)?;
    if offset >= packet.len() as u64 {
        return Err(FilterError::OutOfBounds {
            offset,
            packet_len: packet.len(),
        });
    }
    #[allow(clippy::cast_possible_truncation)]
    let index = offset as usize;
    Ok(packet[index])
}

/// Convenience helper: classify a packet by its `EtherType` field.
///
/// Returns the `EtherType` when the packet is long enough to hold an
/// Ethernet header, using the same checked load path as filter programs.
///
/// # Errors
/// Returns an error when the packet is too short for an Ethernet
/// header.
pub fn ethertype(packet: &[u8]) -> Result<u16, FilterError> {
    let word = read_u32_at(packet, 12, 0)?;
    #[allow(clippy::cast_possible_truncation)]
    Ok((word >> 16) as u16)
}
