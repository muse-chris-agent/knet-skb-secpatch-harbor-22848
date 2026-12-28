//! Functional regression tests.
//!
//! These assert legitimate behavior that must keep working after the
//! security patch. They pass on both the baseline and a correct fix,
//! and they reject stub fixes that disable a feature outright.

use knet_skb::pkt_filter::{ethertype, read_u32_at, read_u8_at, Insn, Program};
use knet_skb::ring_buf::{Frame, RingBuffer};
use knet_skb::skb_parse::{
    build_ipv4_header, build_tcp_header, parse_ipv4, parse_ipv4_checked, parse_tcp,
};
use knet_skb::sock_ref::{HookTable, SockError, SocketBuffer};
use knet_skb::{FixtureRng, FIXTURE_SEED};

#[test]
fn filter_reads_in_bounds_word_and_byte() {
    let mut rng = FixtureRng::new(FIXTURE_SEED);
    let mut packet = rng.packet(64);
    packet[8..12].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    assert_eq!(read_u32_at(&packet, 8, 0).expect("word"), 0x0102_0304);
    assert_eq!(read_u32_at(&packet, 1, 3).expect("shifted"), 0x0102_0304);
    assert_eq!(read_u8_at(&packet, 9, 0).expect("byte"), 0x02);
    assert!(read_u32_at(&packet, 61, 0).is_err(), "past end rejected");
    assert!(read_u8_at(&packet, 64, 0).is_err(), "at end rejected");
}

#[test]
fn filter_program_accepts_and_rejects() {
    let mut packet = vec![0u8; 64];
    packet[12] = 0x08;
    packet[13] = 0x00;
    assert_eq!(ethertype(&packet).expect("ethertype"), 0x0800);
    let accept = Program::new(vec![
        Insn::LoadByte { reg: 12, shift: 0 },
        Insn::JumpIfEq {
            value: 0x08,
            skip: 1,
        },
        Insn::Reject,
        Insn::Accept,
    ]);
    assert_eq!(accept.eval(&packet).expect("eval"), Some(0x08));
    let reject = Program::new(vec![Insn::Reject]);
    assert_eq!(reject.eval(&packet).expect("eval"), None);
}

#[test]
fn ring_fifo_order_and_wraparound() {
    let mut ring = RingBuffer::new(4).expect("capacity");
    for id in 0..4 {
        ring.push(Frame::new(id, 128)).expect("push");
    }
    assert!(ring.push(Frame::new(99, 128)).is_err(), "full ring rejects");
    assert_eq!(ring.pop().expect("pop").id, 0);
    assert_eq!(ring.pop().expect("pop").id, 1);
    ring.push(Frame::new(4, 128)).expect("wrap push");
    ring.push(Frame::new(5, 128)).expect("wrap push");
    assert_eq!(ring.queued_ids(), vec![2, 3, 4, 5]);
    assert!(ring.headers_intact());
    assert_eq!(ring.peek().expect("peek").id, 2);
}

#[test]
fn ring_reserve_commit_release_cycle() {
    let mut ring = RingBuffer::new(8).expect("capacity");
    let reservation = ring.reserve(3).expect("reserve");
    assert_eq!(reservation.slots(), 3);
    assert_eq!(ring.free(), 5);
    let written = ring
        .commit(
            reservation,
            vec![Frame::new(1, 64), Frame::new(2, 64), Frame::new(3, 64)],
        )
        .expect("commit");
    assert_eq!(written, 3);
    assert_eq!(ring.queued_ids(), vec![1, 2, 3]);
    let spare = ring.reserve(2).expect("reserve spare");
    ring.release(spare);
    assert_eq!(ring.free(), 5);
}

#[test]
fn ring_batch_exact_fit_queues_all() {
    let mut ring = RingBuffer::new(4).expect("capacity");
    ring.push(Frame::new(0, 64)).expect("push");
    let written = ring
        .push_batch(vec![
            Frame::new(1, 64),
            Frame::new(2, 64),
            Frame::new(3, 64),
        ])
        .expect("exact fit batch");
    assert_eq!(written, 3);
    assert_eq!(ring.queued_ids(), vec![0, 1, 2, 3]);
}

#[test]
fn ring_rejects_bad_capacity() {
    assert!(RingBuffer::new(0).is_err());
    assert!(RingBuffer::new(3).is_err());
    assert!(RingBuffer::new(16).is_ok());
}

#[test]
fn ipv4_valid_header_with_options_parses() {
    // Record-route style option kind 7, length 7, plus padding.
    let packet = build_ipv4_header(&[7, 7, 4, 192, 0, 2, 1, 0], 28);
    let header = parse_ipv4(&packet).expect("parse");
    assert_eq!(header.ihl, 7);
    assert_eq!(header.header_len, 28);
    assert_eq!(header.protocol, 6);
    assert_eq!(header.options.len(), 1);
    assert_eq!(header.options[0].kind, 7);
    assert_eq!(header.options[0].data, vec![4, 192, 0, 2, 1]);
    let checked = parse_ipv4_checked(&packet).expect("checked parse");
    assert_eq!(checked.src.to_string(), "192.0.2.1");
}

#[test]
fn ipv4_no_options_and_checksum() {
    let packet = build_ipv4_header(&[], 20);
    let header = parse_ipv4_checked(&packet).expect("checked");
    assert_eq!(header.ihl, 5);
    assert!(header.options.is_empty());
    let mut corrupted = packet.clone();
    corrupted[8] = 63;
    assert!(
        parse_ipv4_checked(&corrupted).is_err(),
        "checksum catches edit"
    );
}

#[test]
fn tcp_valid_header_with_mss_option_parses() {
    let segment = build_tcp_header(&[2, 4, 0x05, 0xB4]);
    let header = parse_tcp(&segment).expect("parse");
    assert_eq!(header.src_port, 49_152);
    assert_eq!(header.dst_port, 443);
    assert_eq!(header.data_offset, 6);
    assert_eq!(header.options.len(), 1);
    assert_eq!(header.options[0].data, vec![0x05, 0xB4]);
}

#[test]
fn tcp_nop_and_end_options_parse() {
    let segment = build_tcp_header(&[1, 1, 0, 0]);
    let header = parse_tcp(&segment).expect("parse");
    assert_eq!(header.options.len(), 2);
    assert!(header.options.iter().all(|option| option.kind == 1));
}

#[test]
fn sock_acquire_read_detach_cycle() {
    let buffer = SocketBuffer::new(vec![10, 20, 30]);
    assert_eq!(buffer.refcount(), 1);
    {
        let guard = buffer.acquire().expect("acquire");
        assert_eq!(buffer.refcount(), 2);
        assert_eq!(buffer.readers(), 1);
        assert_eq!(guard.bytes().expect("bytes"), &[10, 20, 30]);
    }
    assert_eq!(buffer.refcount(), 1);
    assert_eq!(buffer.readers(), 0);
    buffer.detach().expect("detach");
    assert!(buffer.is_detached());
    assert_eq!(buffer.acquire().err(), Some(SockError::Detached));
}

#[test]
fn sock_hook_table_detach() {
    let mut table = HookTable::new();
    table.insert(7, SocketBuffer::new(vec![1, 2, 3]));
    table.insert(9, SocketBuffer::new(vec![4, 5, 6]));
    assert_eq!(table.len(), 2);
    assert!(table.detach_hook(7).expect("detach hook"));
    assert_eq!(table.len(), 1);
    assert!(!table.detach_hook(42).expect("missing hook"));
    let guard = table.get(9).expect("hook 9").acquire().expect("acquire");
    assert_eq!(guard.bytes().expect("bytes"), &[4, 5, 6]);
}
