//! Proof-of-concept regression tests for the four coupled flaws.
//!
//! Every test here asserts the secure behavior. On the vulnerable
//! baseline they fail; after a correct patch they pass. Fixtures are
//! deterministic (seed 2284804).

use knet_skb::pkt_filter::{read_u32_at, read_u8_at, FilterError, Insn, Program};
use knet_skb::ring_buf::{Frame, RingBuffer, RingError};
use knet_skb::skb_parse::{build_ipv4_header, build_tcp_header, parse_ipv4, parse_tcp, ParseError};
use knet_skb::sock_ref::{SockError, SocketBuffer};
use knet_skb::{FixtureRng, FIXTURE_SEED};

fn seeded_packet() -> Vec<u8> {
    let mut rng = FixtureRng::new(FIXTURE_SEED);
    let mut packet = rng.packet(64);
    packet[8..12].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    packet
}

// --- Flaw 1: packet-filter offset bounds bypass (CWE-125) ---

#[test]
fn poc_filter_register_truncation_aliases_small_offset() {
    let packet = seeded_packet();
    // Register 2^32 + 8 must not alias byte offset 8.
    let result = read_u32_at(&packet, (1u64 << 32) + 8, 0);
    assert!(
        matches!(result, Err(FilterError::OutOfBounds { .. })),
        "truncated register must be rejected, got {result:?}"
    );
}

#[test]
fn poc_filter_shift_masking_aliases_shift_zero() {
    let packet = seeded_packet();
    // Shift 32 must not alias shift 0 and read offset 1.
    let result = read_u8_at(&packet, 1, 32);
    assert!(
        matches!(
            result,
            Err(FilterError::ShiftTooLarge { .. } | FilterError::OutOfBounds { .. })
        ),
        "oversized shift must be rejected, got {result:?}"
    );
}

#[test]
fn poc_filter_program_cannot_read_via_aliased_register() {
    let packet = seeded_packet();
    let program = Program::new(vec![
        Insn::LoadWord {
            reg: (1u64 << 32) + 8,
            shift: 0,
        },
        Insn::Accept,
    ]);
    assert!(
        program.eval(&packet).is_err(),
        "filter program must not accept via an aliased offset"
    );
}

#[test]
fn poc_filter_shift_overflow_rejected() {
    let packet = seeded_packet();
    // 2^60 << 8 overflows u64; it must not wrap into the packet.
    let result = read_u32_at(&packet, 1u64 << 60, 8);
    assert!(result.is_err(), "overflowing offset must error: {result:?}");
}

// --- Flaw 2: ring-buffer wraparound overflow (CWE-190) ---

#[test]
fn poc_ring_huge_reservation_wraps_projection() {
    let mut ring = RingBuffer::new(8).expect("capacity");
    for id in 0..6 {
        ring.push(Frame::new(id, 64)).expect("push");
    }
    // 6 + (u32::MAX - 3) wraps to 2 in 32-bit arithmetic.
    let result = ring.reserve(u32::MAX - 3);
    assert!(
        matches!(result, Err(RingError::ReservationTooLarge { .. })),
        "huge reservation must be rejected, got {result:?}"
    );
    assert_eq!(ring.queued_ids(), vec![0, 1, 2, 3, 4, 5]);
}

#[test]
fn poc_ring_batch_overwrite_queued_headers() {
    let mut ring = RingBuffer::new(4).expect("capacity");
    for id in 0..3 {
        ring.push(Frame::new(id, 64)).expect("push");
    }
    // Only one slot is free; a batch of three must fail atomically.
    let batch = vec![Frame::new(10, 64), Frame::new(11, 64), Frame::new(12, 64)];
    let result = ring.push_batch(batch);
    assert!(result.is_err(), "oversized batch must be rejected");
    assert_eq!(ring.len(), 3, "count must not exceed capacity");
    assert_eq!(ring.queued_ids(), vec![0, 1, 2], "queued frames intact");
    assert!(ring.headers_intact());
}

#[test]
fn poc_ring_reservation_beyond_free_rejected() {
    let mut ring = RingBuffer::new(8).expect("capacity");
    for id in 0..7 {
        ring.push(Frame::new(id, 64)).expect("push");
    }
    assert!(ring.reserve(2).is_err(), "only one slot is free");
    assert!(ring.reserve(1).is_ok(), "one slot fits exactly");
}

// --- Flaw 3: header option length underflow (CWE-191/125) ---

#[test]
fn poc_ipv4_ihl_below_five_rejected() {
    // Valid header, then shrink IHL to 1 and plant option-like bytes in
    // what is really payload.
    let mut packet = build_ipv4_header(&[], 60);
    packet.resize(60, 0);
    packet[0] = (4 << 4) | 1;
    packet[20] = 7;
    packet[21] = 4;
    packet[22] = 0xAA;
    packet[23] = 0xBB;
    let result = parse_ipv4(&packet);
    assert!(
        matches!(result, Err(ParseError::BadIhl { ihl: 1 })),
        "IHL below 5 must be rejected, got {result:?}"
    );
}

#[test]
fn poc_ipv4_option_length_one_rejected() {
    // Option kind 7 with length 1 (smaller than the TLV header).
    let packet = build_ipv4_header(&[7, 1, 0xAA, 0xBB], 24);
    let result = parse_ipv4(&packet);
    assert!(
        matches!(result, Err(ParseError::BadOptionLength { kind: 7, len: 1 })),
        "option length 1 must be rejected, got {result:?}"
    );
}

#[test]
fn poc_ipv4_option_length_zero_rejected() {
    let packet = build_ipv4_header(&[7, 0, 0xAA, 0xBB], 24);
    let result = parse_ipv4(&packet);
    assert!(
        matches!(result, Err(ParseError::BadOptionLength { kind: 7, len: 0 })),
        "option length 0 must be rejected, got {result:?}"
    );
}

#[test]
fn poc_ipv4_option_overrun_rejected() {
    // Option claims 40 bytes but only 2 remain in the option area.
    let packet = build_ipv4_header(&[7, 40, 0xAA, 0xBB], 24);
    let result = parse_ipv4(&packet);
    assert!(
        matches!(result, Err(ParseError::OptionOverrun { kind: 7, .. })),
        "overrunning option must be rejected, got {result:?}"
    );
}

#[test]
fn poc_tcp_data_offset_below_five_rejected() {
    let mut segment = build_tcp_header(&[]);
    segment.resize(40, 0);
    segment[12] = 2 << 4;
    segment[20] = 2;
    segment[21] = 4;
    segment[22] = 0x05;
    segment[23] = 0xB4;
    let result = parse_tcp(&segment);
    assert!(
        matches!(result, Err(ParseError::BadDataOffset { offset: 2 })),
        "data offset below 5 must be rejected, got {result:?}"
    );
}

#[test]
fn poc_tcp_option_length_one_rejected() {
    let segment = build_tcp_header(&[2, 1, 0x05, 0xB4]);
    let result = parse_tcp(&segment);
    assert!(
        matches!(result, Err(ParseError::BadOptionLength { kind: 2, len: 1 })),
        "TCP option length 1 must be rejected, got {result:?}"
    );
}

// --- Flaw 4: socket-buffer refcount detach race (CWE-362/416) ---

#[test]
fn poc_detach_with_live_reader_is_busy() {
    let buffer = SocketBuffer::new(vec![1, 2, 3, 4]);
    let guard = buffer.acquire().expect("acquire");
    let result = buffer.detach();
    assert!(
        matches!(result, Err(SockError::Busy { readers: 1 })),
        "detach with a live reader must be busy, got {result:?}"
    );
    assert_eq!(guard.bytes().expect("guard still readable"), &[1, 2, 3, 4]);
    drop(guard);
    buffer.detach().expect("detach after reader drops");
}

#[test]
fn poc_refcount_never_underflows() {
    let buffer = SocketBuffer::new(vec![9, 9, 9]);
    let guard = buffer.acquire().expect("acquire");
    let _ = buffer.detach();
    drop(guard);
    assert!(
        buffer.refcount() <= 1,
        "refcount must stay sane, got {}",
        buffer.refcount()
    );
    if !buffer.is_detached() {
        buffer.detach().expect("final detach");
    }
    assert_eq!(
        buffer.refcount(),
        0,
        "owner reference released exactly once"
    );
}

#[test]
fn poc_double_detach_errors() {
    let buffer = SocketBuffer::new(vec![5, 6, 7]);
    buffer.detach().expect("first detach");
    assert_eq!(buffer.refcount(), 0);
    assert_eq!(buffer.detach(), Err(SockError::AlreadyDetached));
    assert_eq!(buffer.refcount(), 0, "second detach drops nothing");
}

#[test]
fn poc_concurrent_reader_survives_detach_attempt() {
    use std::sync::{Arc, Barrier};
    let buffer = Arc::new(SocketBuffer::new((0u8..32).collect()));
    let barrier = Arc::new(Barrier::new(2));
    let reader_buffer = Arc::clone(&buffer);
    let reader_barrier = Arc::clone(&barrier);
    let handle = std::thread::spawn(move || {
        let guard = reader_buffer.acquire().expect("reader acquire");
        reader_barrier.wait();
        // Main thread attempts detach while this guard is alive.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let bytes = guard
            .bytes()
            .expect("payload readable during detach attempt");
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[31], 31);
    });
    barrier.wait();
    let result = buffer.detach();
    assert!(
        matches!(result, Err(SockError::Busy { .. })),
        "concurrent detach must be busy, got {result:?}"
    );
    handle.join().expect("reader thread");
    buffer.detach().expect("detach after reader finished");
}
