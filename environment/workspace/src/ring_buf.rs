//! Fixed capacity ring buffer of queued frame slots.
//!
//! A producer reserves slots, writes frame headers, and commits. A
//! consumer pops frames in FIFO order. The security invariants are:
//!
//! * a reservation larger than the free space is always rejected,
//! * a batch push is atomic: it either queues every frame or none,
//! * queued frame headers are never overwritten by a later producer.

use std::fmt;

/// Errors returned by ring buffer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingError {
    /// The ring has no free slot for this operation.
    Full { capacity: u32, count: u32 },
    /// The requested reservation exceeds the free space.
    ReservationTooLarge { requested: u32, free: u32 },
    /// A commit tried to write more frames than were reserved.
    CommitExceedsReservation { reserved: u32, provided: usize },
    /// The ring capacity must be a non-zero power of two.
    BadCapacity { capacity: u32 },
}

impl fmt::Display for RingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full { capacity, count } => {
                write!(f, "ring full: {count}/{capacity} slots used")
            }
            Self::ReservationTooLarge { requested, free } => {
                write!(f, "reservation of {requested} exceeds {free} free slots")
            }
            Self::CommitExceedsReservation { reserved, provided } => {
                write!(f, "commit of {provided} exceeds reservation {reserved}")
            }
            Self::BadCapacity { capacity } => {
                write!(f, "capacity {capacity} is not a non-zero power of two")
            }
        }
    }
}

impl std::error::Error for RingError {}

/// One queued frame header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub id: u64,
    pub header: [u8; 16],
    pub payload_len: u32,
}

impl Frame {
    #[must_use]
    pub fn new(id: u64, payload_len: u32) -> Self {
        let mut header = [0u8; 16];
        header[..8].copy_from_slice(&id.to_be_bytes());
        header[8..12].copy_from_slice(&payload_len.to_be_bytes());
        let check = Self::checksum(&header[..12]);
        header[12..16].copy_from_slice(&check.to_be_bytes());
        Self {
            id,
            header,
            payload_len,
        }
    }

    #[must_use]
    pub fn checksum(bytes: &[u8]) -> u32 {
        let mut acc: u32 = 0x811C_9DC5;
        for byte in bytes {
            acc ^= u32::from(*byte);
            acc = acc.wrapping_mul(0x0100_0193);
        }
        acc
    }

    #[must_use]
    pub fn header_valid(&self) -> bool {
        let stored = u32::from_be_bytes([
            self.header[12],
            self.header[13],
            self.header[14],
            self.header[15],
        ]);
        stored == Self::checksum(&self.header[..12])
            && u64::from_be_bytes(self.header[..8].try_into().unwrap_or([0; 8])) == self.id
    }
}

/// A granted slot reservation. Dropping it without committing releases
/// the slots back to the ring through `RingBuffer::release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    slots: u32,
}

impl Reservation {
    #[must_use]
    pub fn slots(&self) -> u32 {
        self.slots
    }
}

/// Fixed capacity FIFO ring of frame slots.
#[derive(Debug)]
pub struct RingBuffer {
    slots: Vec<Option<Frame>>,
    capacity: u32,
    head: u32,
    tail: u32,
    count: u32,
    reserved: u32,
}

impl RingBuffer {
    ///
    /// # Errors
    /// Returns an error when `capacity` is not a non-zero power of two.
    pub fn new(capacity: u32) -> Result<Self, RingError> {
        if capacity == 0 || !capacity.is_power_of_two() {
            return Err(RingError::BadCapacity { capacity });
        }
        Ok(Self {
            slots: vec![None; capacity as usize],
            capacity,
            head: 0,
            tail: 0,
            count: 0,
            reserved: 0,
        })
    }

    #[must_use]
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    #[must_use]
    pub fn len(&self) -> u32 {
        self.count
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[must_use]
    pub fn free(&self) -> u32 {
        self.capacity
            .saturating_sub(self.count)
            .saturating_sub(self.reserved)
    }

    fn slot_index(&self, position: u32) -> usize {
        (position & (self.capacity - 1)) as usize
    }

    /// Reserve `len` slots for a later commit.
    ///
    /// # Errors
    /// Returns an error when the request exceeds the free slots.
    pub fn reserve(&mut self, len: u32) -> Result<Reservation, RingError> {
        // BUG (CWE-190): the projected occupancy is computed with
        // wrapping 32-bit addition. A huge request wraps the projection
        // back under the capacity and is granted, after which the
        // producer index wraps and queued headers are corrupted.
        let projected = self.count.wrapping_add(self.reserved).wrapping_add(len);
        if projected > self.capacity && len <= self.capacity {
            return Err(RingError::ReservationTooLarge {
                requested: len,
                free: self.free(),
            });
        }
        self.reserved = self.reserved.wrapping_add(len);
        Ok(Reservation { slots: len })
    }

    /// Release a reservation without committing frames.
    #[allow(clippy::needless_pass_by_value)]
    pub fn release(&mut self, reservation: Reservation) {
        self.reserved = self.reserved.saturating_sub(reservation.slots);
    }

    /// Commit frames against a previously granted reservation.
    ///
    /// # Errors
    /// Returns an error when more frames are provided than reserved.
    #[allow(clippy::needless_pass_by_value)]
    pub fn commit(
        &mut self,
        reservation: Reservation,
        frames: Vec<Frame>,
    ) -> Result<usize, RingError> {
        if frames.len() > reservation.slots as usize {
            return Err(RingError::CommitExceedsReservation {
                reserved: reservation.slots,
                provided: frames.len(),
            });
        }
        self.reserved = self.reserved.saturating_sub(reservation.slots);
        let written = frames.len();
        for frame in frames {
            let index = self.slot_index(self.head);
            self.slots[index] = Some(frame);
            self.head = self.head.wrapping_add(1);
            self.count = self.count.wrapping_add(1);
        }
        Ok(written)
    }

    /// Queue one frame.
    ///
    /// # Errors
    /// Returns an error when the ring is full.
    pub fn push(&mut self, frame: Frame) -> Result<(), RingError> {
        if self.count >= self.capacity {
            return Err(RingError::Full {
                capacity: self.capacity,
                count: self.count,
            });
        }
        let index = self.slot_index(self.head);
        self.slots[index] = Some(frame);
        self.head = self.head.wrapping_add(1);
        self.count += 1;
        Ok(())
    }

    /// Queue a batch of frames atomically.
    ///
    /// # Errors
    /// Returns an error when the batch exceeds the free slots; the
    /// ring is left unchanged in that case.
    pub fn push_batch(&mut self, frames: Vec<Frame>) -> Result<usize, RingError> {
        // BUG (CWE-190): there is no free-space check before writing.
        // A batch larger than the free space wraps the producer index
        // over slots that still hold queued frames and overwrites their
        // headers, while `count` grows past the capacity.
        let written = frames.len();
        for frame in frames {
            let index = self.slot_index(self.head);
            self.slots[index] = Some(frame);
            self.head = self.head.wrapping_add(1);
            self.count = self.count.wrapping_add(1);
        }
        Ok(written)
    }

    /// Pop the oldest queued frame.
    pub fn pop(&mut self) -> Option<Frame> {
        if self.count == 0 {
            return None;
        }
        let index = self.slot_index(self.tail);
        let frame = self.slots[index].take();
        if frame.is_some() {
            self.tail = self.tail.wrapping_add(1);
            self.count -= 1;
        }
        frame
    }

    /// Peek at the oldest queued frame without removing it.
    #[must_use]
    pub fn peek(&self) -> Option<&Frame> {
        if self.count == 0 {
            return None;
        }
        self.slots[self.slot_index(self.tail)].as_ref()
    }

    /// Snapshot of queued frame ids in FIFO order.
    #[must_use]
    pub fn queued_ids(&self) -> Vec<u64> {
        let mut ids = Vec::new();
        let mut position = self.tail;
        let mut remaining = self.count.min(self.capacity);
        while remaining > 0 {
            if let Some(frame) = &self.slots[self.slot_index(position)] {
                ids.push(frame.id);
            }
            position = position.wrapping_add(1);
            remaining -= 1;
        }
        ids
    }

    /// True when every queued header still passes its checksum.
    #[must_use]
    pub fn headers_intact(&self) -> bool {
        self.slots.iter().flatten().all(Frame::header_valid)
    }
}
