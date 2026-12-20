#![allow(clippy::unwrap_used, reason = "tests assert on fixed packets")]
#![allow(clippy::disallowed_methods, reason = "loopback sockets in stack tests")]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::Stream;
use concord_netstack::wire::{
    FLAG_ACK, FLAG_SYN, L4Checksum, PROTO_ICMP, PROTO_ICMPV6, TcpHeader, TcpOptions, emit_ip,
    emit_tcp, finish, parse_ip, parse_tcp, pseudo_header, sum_bytes,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

mod checksum;

const ADDR: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const ADDR6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2);
const PEER6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
const NEIGHBOR_SOLICITATION: u8 = 135;

fn icmp(src: IpAddr, dst: IpAddr, kind: u8) -> Packet {
    let (proto, header) = if src.is_ipv4() {
        (PROTO_ICMP, 20)
    } else {
        (PROTO_ICMPV6, 40)
    };
    let mut raw = vec![0u8; header + 12];
    emit_ip(&mut raw, src, dst, proto, 12).unwrap();
    let body = &mut raw[header..];
    body.copy_from_slice(&[kind, 0, 0, 0, 0, 7, 0, 1, 1, 2, 3, 4]);
    let pseudo = if src.is_ipv4() {
        0
    } else {
        pseudo_header(src, dst, proto, 12)
    };
    let sum = finish(sum_bytes(pseudo, body));
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    Packet::from_bytes(raw.as_slice().into())
}

fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Packet {
    tcp_packet_with_options(src, dst, seq, ack, flags, &TcpOptions::default(), payload)
}

fn tcp_packet_with_options(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &TcpOptions,
    payload: &[u8],
) -> Packet {
    let mut raw = vec![0u8; 100 + payload.len()];
    let header = TcpHeader {
        src,
        dst,
        seq,
        ack,
        flags,
        window: 65_535,
    };
    let len = emit_tcp(
        &mut raw,
        &header,
        options,
        payload.len(),
        L4Checksum::Full,
        |dst_body| {
            dst_body.copy_from_slice(payload);
            Some(())
        },
    )
    .unwrap();
    raw.truncate(len);
    Packet::from_bytes(raw.as_slice().into())
}

#[tokio::test]
async fn a_stopped_stack_ends_its_listeners() {
    let wired = Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &crate::testing::test_tasks(),
    );
    let mut accepted = wired.stack.listen_tcp(1);
    wired.driver.stop();
    let ended = tokio::time::timeout(Duration::from_secs(5), accepted.recv()).await;
    assert!(matches!(ended, Ok(None)));
}

fn unwired() -> Wired {
    Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &crate::testing::test_tasks(),
    )
}

async fn stop(driver: &StackDriver) {
    driver.stop();
    driver.wait_exited().await;
}

fn peer_at(port: u16) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::new(100, 64, 0, 1).into(), port)
}

#[tokio::test]
async fn a_stopped_stack_refuses_a_udp_send_it_has_room_for() {
    let wired = unwired();
    let port = wired.stack.bind_udp().unwrap();
    let cx = &mut Context::from_waker(Waker::noop());
    let before = port.poll_send_with(cx, None, b"x", peer_at(53));
    assert!(matches!(before, Poll::Ready(Ok(()))));
    stop(&wired.driver).await;
    let Poll::Ready(Err(err)) = port.poll_send_with(cx, None, b"x", peer_at(53)) else {
        panic!("a stopped stack took a datagram");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_udp_receive_parked_when_the_stack_stops_fails() {
    let wired = unwired();
    let port = wired.stack.bind_udp().unwrap();
    let cx = &mut Context::from_waker(Waker::noop());
    let mut buf = [0; 16];
    assert!(port.poll_recv_from(cx, &mut buf).is_pending());
    stop(&wired.driver).await;
    let Poll::Ready(Err(err)) = port.poll_recv_from(cx, &mut buf) else {
        panic!("the receive waits on a stopped stack");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_stopped_stack_delivers_no_queued_datagram() {
    let wired = unwired();
    let port = wired.stack.bind_udp().unwrap();
    {
        let mut inner = lock(&wired.stack.inner);
        let slot = inner.udp.get_mut(&port.port).unwrap();
        let data = b"queued".to_vec();
        slot.queued_bytes += datagram_cost(&data);
        slot.queue.push_back((peer_at(53), data));
    }
    stop(&wired.driver).await;
    let cx = &mut Context::from_waker(Waker::noop());
    let Poll::Ready(Err(err)) = port.poll_recv_from(cx, &mut [0; 16]) else {
        panic!("a stopped stack delivered a datagram");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_stopped_stack_opens_no_tcp_connection() {
    let wired = unwired();
    stop(&wired.driver).await;
    let Err(err) = wired.stack.connect_tcp(peer_at(80), Congestion::default()) else {
        panic!("a stopped stack opened a connection");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_stopped_stack_binds_no_udp_port() {
    let wired = unwired();
    stop(&wired.driver).await;
    let Err(err) = wired.stack.bind_udp() else {
        panic!("a stopped stack bound a port");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_listener_opened_on_a_stopped_stack_is_already_over() {
    let wired = unwired();
    stop(&wired.driver).await;
    let mut accepted = wired.stack.listen_tcp(1);
    assert!(matches!(
        accepted.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
}

#[tokio::test]
async fn answers_pings_to_its_own_addresses_only() {
    let wired = Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into(), ADDR6.into()],
            mtu: 1280,
            gso: false,
        },
        &crate::testing::test_tasks(),
    );
    let (mut send, mut recv) = (wired.send, wired.recv);
    let peer = IpAddr::from(Ipv4Addr::new(100, 64, 0, 1));
    let peer6 = IpAddr::from(PEER6);
    for (src, dst, kind) in [
        (peer, Ipv4Addr::new(100, 64, 0, 9).into(), 8),
        (
            peer6,
            Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 9).into(),
            128,
        ),
        (peer6, ADDR6.into(), NEIGHBOR_SOLICITATION),
        (peer, ADDR.into(), 8),
        (peer6, ADDR6.into(), 128),
    ] {
        send.send(icmp(src, dst, kind).try_into_ip().unwrap())
            .await
            .unwrap();
    }
    let mut out = Vec::new();
    while out.len() < 2 {
        recv.recv_many(&mut out, 8).await.unwrap();
    }
    let replies: Vec<_> = out
        .iter()
        .map(|reply| {
            let view = parse_ip(reply).unwrap();
            (view.src, view.dst, view.l4[0])
        })
        .collect();
    assert_eq!(
        replies,
        [
            (IpAddr::from(ADDR), peer, 0),
            (IpAddr::from(ADDR6), peer6, 129)
        ]
    );
}

#[tokio::test]
async fn multiple_tcp_segments_reach_an_attached_socket_in_order() {
    let wired = Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &crate::testing::test_tasks(),
    );
    let peer: SocketAddr = "100.64.0.1:8080".parse().unwrap();
    let mut conn = wired
        .stack
        .connect_tcp(peer, Congestion::default())
        .unwrap();
    let (mut send, mut recv) = (wired.send, wired.recv);
    let mut out = Vec::new();
    recv.recv_many(&mut out, 4).await.unwrap();
    let syn_ip = parse_ip(&out[0]).unwrap();
    let syn = parse_tcp(syn_ip.l4).unwrap();
    let local = SocketAddr::new(syn_ip.src, syn.src_port);
    let peer_iss = 10_000u32;
    send.send(
        tcp_packet(
            peer,
            local,
            peer_iss,
            syn.seq.wrapping_add(1),
            FLAG_SYN | FLAG_ACK,
            &[],
        )
        .try_into_ip()
        .unwrap(),
    )
    .await
    .unwrap();
    std::future::poll_fn(|cx| conn.poll_established(cx))
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept(),
    );
    let mut client = client.unwrap();
    let (socket, _) = accepted.unwrap();
    let attached = conn
        .direct()
        .unwrap()
        .attach_owned(&mut Some(socket.into()))
        .unwrap();

    let mut expected = Vec::new();
    let mut seq = peer_iss.wrapping_add(1);
    let mut batch = Vec::new();
    for index in 0..8u8 {
        let chunk = vec![index.wrapping_add(1); 1000];
        expected.extend_from_slice(&chunk);
        batch.push(tcp_packet(
            peer,
            local,
            seq,
            syn.seq.wrapping_add(1),
            FLAG_ACK,
            &chunk,
        ));
        seq = seq.wrapping_add(chunk.len() as u32);
    }
    for packet in batch {
        send.send(packet.try_into_ip().unwrap()).await.unwrap();
    }

    let mut received = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected);
    tokio::time::timeout(Duration::from_secs(2), async {
        while attached.moved().0 < expected.len() as u64 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(attached.moved().0, expected.len() as u64);
}

#[tokio::test]
async fn gso_enabled_stack_emits_segmented_tcp_frames_and_disabled_stack_stays_at_mtu() {
    for gso in [true, false] {
        let wired = Stack::start(
            &StackConfig {
                addrs: vec![ADDR.into()],
                mtu: 1280,
                gso,
            },
            &crate::testing::test_tasks(),
        );
        let peer: SocketAddr = "100.64.0.1:8082".parse().unwrap();
        let mut conn = wired
            .stack
            .connect_tcp(peer, Congestion::default())
            .unwrap();
        let (mut send, mut recv) = (wired.send, wired.recv);
        let mut out = Vec::new();
        recv.recv_many_gso(&mut out, 4).await.unwrap();
        let syn_ip = parse_ip(&out[0].packet).unwrap();
        let syn = parse_tcp(syn_ip.l4).unwrap();
        let local = SocketAddr::new(syn_ip.src, syn.src_port);
        let peer_iss = 30_000u32;
        send.send(
            tcp_packet(
                peer,
                local,
                peer_iss,
                syn.seq.wrapping_add(1),
                FLAG_SYN | FLAG_ACK,
                &[],
            )
            .try_into_ip()
            .unwrap(),
        )
        .await
        .unwrap();
        std::future::poll_fn(|cx| conn.poll_established(cx))
            .await
            .unwrap();

        let payload = vec![0xab; 16 * 1024];
        conn.write_all(&payload).await.unwrap();

        let mut frames = Vec::new();
        let mut data_bytes = 0usize;
        while data_bytes < 4 * 1024 {
            let mut batch = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), recv.recv_many_gso(&mut batch, 32))
                .await
                .unwrap()
                .unwrap();
            for frame in batch {
                let ip = parse_ip(&frame.packet).unwrap();
                let seg = parse_tcp(ip.l4).unwrap();
                data_bytes += seg.payload.len();
                frames.push(frame);
            }
        }
        if gso {
            assert!(
                frames
                    .iter()
                    .any(|f| f.gso_size > 0 && f.packet.len() > 1280),
                "expected at least one segmented frame above MTU"
            );
            recv.recycle_gso(&mut frames);
            assert!(frames.is_empty());
        } else {
            assert!(
                frames
                    .iter()
                    .all(|f| f.gso_size == 0 && f.packet.len() <= 1280),
                "expected all frames at or below MTU when GSO is off"
            );
        }
    }
}

#[tokio::test]
async fn small_mss_gso_frames_stay_within_batch_segment_limit() {
    let wired = Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: true,
        },
        &crate::testing::test_tasks(),
    );
    let peer: SocketAddr = "100.64.0.1:8083".parse().unwrap();
    let mut conn = wired
        .stack
        .connect_tcp(peer, Congestion::default())
        .unwrap();
    let (mut send, mut recv) = (wired.send, wired.recv);
    let mut out = Vec::new();
    recv.recv_many_gso(&mut out, 4).await.unwrap();
    let syn_ip = parse_ip(&out[0].packet).unwrap();
    let syn = parse_tcp(syn_ip.l4).unwrap();
    let local = SocketAddr::new(syn_ip.src, syn.src_port);
    let peer_iss = 40_000u32;
    let syn_ack_opts = TcpOptions {
        mss: Some(100),
        window_scale: Some(6),
        ..TcpOptions::default()
    };
    send.send(
        tcp_packet_with_options(
            peer,
            local,
            peer_iss,
            syn.seq.wrapping_add(1),
            FLAG_SYN | FLAG_ACK,
            &syn_ack_opts,
            &[],
        )
        .try_into_ip()
        .unwrap(),
    )
    .await
    .unwrap();
    std::future::poll_fn(|cx| conn.poll_established(cx))
        .await
        .unwrap();

    let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let writer = tokio::spawn(async move {
        conn.write_all(&payload).await.unwrap();
        conn
    });

    let mut received = Vec::with_capacity(expected.len());
    let mut expected_seq = syn.seq.wrapping_add(1);
    let mut gso_frames = 0usize;
    let mut max_segs = 0usize;
    tokio::time::timeout(Duration::from_secs(5), async {
        while received.len() < expected.len() {
            let mut batch = Vec::new();
            recv.recv_many_gso(&mut batch, 32).await.unwrap();
            for frame in &batch {
                let ip = parse_ip(&frame.packet).unwrap();
                let seg = parse_tcp(ip.l4).unwrap();
                if seg.payload.is_empty() {
                    continue;
                }
                if frame.gso_size > 0 {
                    let segs = seg.payload.len().div_ceil(usize::from(frame.gso_size));
                    assert!(
                        segs <= super::GSO_MAX_SEGMENTS,
                        "GSO frame carried {segs} segments (> GSO_MAX_SEGMENTS {}), payload {} gso {}",
                        super::GSO_MAX_SEGMENTS,
                        seg.payload.len(),
                        frame.gso_size
                    );
                    gso_frames += 1;
                    max_segs = max_segs.max(segs);
                }
                if seg.seq == expected_seq {
                    received.extend_from_slice(seg.payload);
                    expected_seq = expected_seq.wrapping_add(seg.payload.len() as u32);
                }
            }
            recv.recycle_gso(&mut batch);
            send.send(
                tcp_packet(
                    peer,
                    local,
                    peer_iss.wrapping_add(1),
                    expected_seq,
                    FLAG_ACK,
                    &[],
                )
                .try_into_ip()
                .unwrap(),
            )
            .await
            .unwrap();
        }
    })
    .await
    .unwrap();
    let _conn = writer.await.unwrap();
    assert!(gso_frames > 0, "expected segmented frames under MSS=100");
    assert_eq!(
        max_segs,
        super::GSO_MAX_SEGMENTS,
        "expected cwnd to reach multi-segment GSO capped at GSO_MAX_SEGMENTS=48, got max_segs={max_segs}"
    );
    assert_eq!(received, expected);
}

#[tokio::test]
async fn gso_outbound_queues_bound_in_flight_segments() {
    let wired = Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: true,
        },
        &crate::testing::test_tasks(),
    );
    let peer: SocketAddr = "100.64.0.1:8084".parse().unwrap();
    let mut conn = wired
        .stack
        .connect_tcp(peer, Congestion::default())
        .unwrap();
    let (mut send, mut recv) = (wired.send, wired.recv);
    let mut out = Vec::new();
    recv.recv_many_gso(&mut out, 4).await.unwrap();
    let syn_ip = parse_ip(&out[0].packet).unwrap();
    let syn = parse_tcp(syn_ip.l4).unwrap();
    let local = SocketAddr::new(syn_ip.src, syn.src_port);
    let peer_iss = 50_000u32;
    let syn_ack_opts = TcpOptions {
        window_scale: Some(8),
        ..TcpOptions::default()
    };
    send.send(
        tcp_packet_with_options(
            peer,
            local,
            peer_iss,
            syn.seq.wrapping_add(1),
            FLAG_SYN | FLAG_ACK,
            &syn_ack_opts,
            &[],
        )
        .try_into_ip()
        .unwrap(),
    )
    .await
    .unwrap();
    std::future::poll_fn(|cx| conn.poll_established(cx))
        .await
        .unwrap();

    let writer = tokio::spawn(async move {
        let chunk = vec![0x5au8; 256 * 1024];
        for _ in 0..24 {
            if conn.write_all(&chunk).await.is_err() {
                break;
            }
        }
        conn
    });

    // Ramp cwnd past 2 MiB so the sender can saturate the outbound GSO queues.
    let mut expected_seq = syn.seq.wrapping_add(1);
    let mut acked = 0usize;
    while acked < 2 << 20 {
        let mut batch = Vec::new();
        recv.recv_many_gso(&mut batch, 32).await.unwrap();
        for frame in &batch {
            let ip = parse_ip(&frame.packet).unwrap();
            let seg = parse_tcp(ip.l4).unwrap();
            if !seg.payload.is_empty() && seg.seq == expected_seq {
                expected_seq = expected_seq.wrapping_add(seg.payload.len() as u32);
                acked += seg.payload.len();
            }
        }
        recv.recycle_gso(&mut batch);
        send.send(
            tcp_packet(
                peer,
                local,
                peer_iss.wrapping_add(1),
                expected_seq,
                FLAG_ACK,
                &[],
            )
            .try_into_ip()
            .unwrap(),
        )
        .await
        .unwrap();
    }

    // Pause draining so the outbound channel and Inner.tx hit their buffer-capacity caps.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let ch_units = wired.stack.channel_units.load(Ordering::Acquire);
    let tx_units = lock(&wired.stack.inner).tx.units;
    assert!(
        (1..=OUTBOUND_QUEUE).contains(&ch_units),
        "channel_units {ch_units} should be in 1..={OUTBOUND_QUEUE}"
    );
    assert!(
        tx_units <= egress::MAX_TX_BACKLOG + 64,
        "tx_units {tx_units} exceeded backlog bound"
    );

    // Draining a batch releases channel credits and lets the driver move queued tx frames.
    let mut drained = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), recv.recv_many_gso(&mut drained, 8))
        .await
        .unwrap()
        .unwrap();
    assert!(!drained.is_empty());
    assert!(
        drained.iter().any(|f| f.gso_size > 0),
        "expected GSO frames in saturated queue"
    );
    wired.driver.stop();
    let _ = writer.await;
}

#[tokio::test]
async fn small_payload_gso_frames_are_charged_by_buffer_capacity() {
    let wired = Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: true,
        },
        &crate::testing::test_tasks(),
    );
    let (mut send, mut recv) = (wired.send, wired.recv);
    let mut conns = Vec::new();
    let syn_ack_opts = TcpOptions {
        mss: Some(100),
        ..TcpOptions::default()
    };
    // Open 30 flows with small MSS=100 so each 300 B write emits a 3-segment GSO frame backed by
    // a 64 KiB buffer.
    for i in 0..30u16 {
        let peer: SocketAddr = format!("100.64.0.1:{}", 9000 + i).parse().unwrap();
        let mut conn = wired
            .stack
            .connect_tcp(peer, Congestion::default())
            .unwrap();
        let mut out = Vec::new();
        let (local, syn_seq) = loop {
            out.clear();
            recv.recv_many_gso(&mut out, 8).await.unwrap();
            if let Some(found) = out.iter().find_map(|frame| {
                let ip = parse_ip(&frame.packet).ok()?;
                let seg = parse_tcp(ip.l4).ok()?;
                (seg.has(FLAG_SYN) && ip.dst == peer.ip() && seg.dst_port == peer.port())
                    .then_some((SocketAddr::new(ip.src, seg.src_port), seg.seq))
            }) {
                break found;
            }
        };
        send.send(
            tcp_packet_with_options(
                peer,
                local,
                60_000 + u32::from(i) * 100,
                syn_seq.wrapping_add(1),
                FLAG_SYN | FLAG_ACK,
                &syn_ack_opts,
                &[],
            )
            .try_into_ip()
            .unwrap(),
        )
        .await
        .unwrap();
        std::future::poll_fn(|cx| conn.poll_established(cx))
            .await
            .unwrap();
        conns.push(conn);
    }
    // Drain any handshake ACKs before saturating the outbound GSO queues.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut flush = Vec::new();
    while tokio::time::timeout(
        Duration::from_millis(10),
        recv.recv_many_gso(&mut flush, 64),
    )
    .await
    .is_ok()
    {
        flush.clear();
    }

    for conn in &mut conns {
        conn.write_all(&[0x3cu8; 300]).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // With right-sized tiered GSO pools, each 300 B 3-segment micro-GSO frame uses a <= 2 KiB
    // backing buffer and charges ceil(cap/1280) = 2 MTU units (instead of 52), so all 30 frames
    // fit in ~60 KiB of pinned heap without falsely stalling the outbound queue.
    let ch_units = wired.stack.channel_units.load(Ordering::Acquire);
    let (tx_frames, tx_units) = {
        let inner = lock(&wired.stack.inner);
        (inner.tx.queue.len(), inner.tx.units)
    };
    assert!(
        (30..=OUTBOUND_QUEUE).contains(&ch_units),
        "channel_units {ch_units} should reflect right-sized 2 KiB buffer capacities up to {OUTBOUND_QUEUE}"
    );
    assert_eq!(
        tx_frames, 0,
        "Inner.tx held {tx_frames} micro-GSO frames ({tx_units} units) despite ample 1024-unit budget"
    );
    let mut in_channel = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        recv.recv_many_gso(&mut in_channel, 64),
    )
    .await
    .unwrap()
    .unwrap();
    let mut gso_in_channel = 0usize;
    let mut expected_units = 0usize;
    for frame in &mut in_channel {
        let cap = frame.packet.buf_mut().capacity();
        if frame.gso_size > 0 {
            gso_in_channel += 1;
            assert!(
                cap <= 2 * 1024,
                "300 B micro-GSO frame should use <= 2 KiB tier, got {cap}"
            );
        }
        expected_units += cap.div_ceil(1280);
    }
    assert_eq!(gso_in_channel, 30);
    assert_eq!(ch_units, expected_units);
    recv.recycle_gso(&mut in_channel);
    wired.driver.stop();
}

#[tokio::test]
async fn gso_frames_with_open_cwnd_hit_exact_dual_cliff_ceiling_and_capacity_bound() {
    let wired = Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: true,
        },
        &crate::testing::test_tasks(),
    );
    let (mut send, mut recv) = (wired.send, wired.recv);
    let peer: SocketAddr = "100.64.0.9:11000".parse().unwrap();
    let mut conn = wired
        .stack
        .connect_tcp(peer, Congestion::default())
        .unwrap();
    let mut out = Vec::new();
    let (local, syn_seq) = loop {
        out.clear();
        recv.recv_many_gso(&mut out, 8).await.unwrap();
        if let Some(found) = out.iter().find_map(|frame| {
            let ip = parse_ip(&frame.packet).ok()?;
            let seg = parse_tcp(ip.l4).ok()?;
            (seg.has(FLAG_SYN) && ip.dst == peer.ip() && seg.dst_port == peer.port())
                .then_some((SocketAddr::new(ip.src, seg.src_port), seg.seq))
        }) {
            break found;
        }
    };
    let peer_seq = 80_000u32;
    let syn_ack_opts = TcpOptions {
        mss: Some(1228),
        window_scale: Some(8),
        ..TcpOptions::default()
    };
    send.send(
        tcp_packet_with_options(
            peer,
            local,
            peer_seq,
            syn_seq.wrapping_add(1),
            FLAG_SYN | FLAG_ACK,
            &syn_ack_opts,
            &[],
        )
        .try_into_ip()
        .unwrap(),
    )
    .await
    .unwrap();
    std::future::poll_fn(|cx| conn.poll_established(cx))
        .await
        .unwrap();

    // Stream 512 KiB and ACK every received span so slow start opens cwnd well past 58,944 B.
    let total_payload = 512 * 1024usize;
    let writer = tokio::spawn(async move {
        let data = vec![0x5au8; total_payload];
        conn.write_all(&data).await.unwrap();
        conn
    });
    let mut acked = syn_seq.wrapping_add(1);
    let target_end = acked.wrapping_add(total_payload as u32);
    let mut max_gso_payload = 0usize;
    let mut max_gso_segs = 0usize;
    let mut full_cliff_frames = 0usize;
    let mut batch = Vec::new();
    while acked != target_end {
        batch.clear();
        tokio::time::timeout(Duration::from_secs(2), recv.recv_many_gso(&mut batch, 32))
            .await
            .unwrap()
            .unwrap();
        for frame in &batch {
            let ip = parse_ip(&frame.packet).unwrap();
            let seg = parse_tcp(ip.l4).unwrap();
            if !seg.payload.is_empty() {
                if frame.gso_size > 0 {
                    let segs = seg.payload.len().div_ceil(usize::from(frame.gso_size));
                    // Lean 4 `dual_cliff_tcp_send_floor_theorem`: <= 58,944 B and <= 48 segments.
                    assert!(
                        seg.payload.len() <= 58_944,
                        "GSO payload {} exceeded Dual-Cliff cap 58,944",
                        seg.payload.len()
                    );
                    assert!(
                        segs <= 48,
                        "GSO segment count {segs} exceeded Dual-Cliff <= 48 cap"
                    );
                    max_gso_payload = max_gso_payload.max(seg.payload.len());
                    max_gso_segs = max_gso_segs.max(segs);
                    if seg.payload.len() == 58_944 {
                        full_cliff_frames += 1;
                    }
                }
                let end = seg.seq.wrapping_add(seg.payload.len() as u32);
                if (end.wrapping_sub(acked) as i32) > 0 {
                    acked = end;
                }
            }
        }
        recv.recycle_gso(&mut batch);
        send.send(
            tcp_packet_with_options(
                peer,
                local,
                peer_seq.wrapping_add(1),
                acked,
                FLAG_ACK,
                &TcpOptions::default(),
                &[],
            )
            .try_into_ip()
            .unwrap(),
        )
        .await
        .unwrap();
    }
    let _conn = writer.await.unwrap();
    assert_eq!(
        max_gso_payload, 58_944,
        "open-cwnd sender must actually reach the exact Dual-Cliff 58,944 B boundary"
    );
    assert_eq!(max_gso_segs, 48);
    assert!(full_cliff_frames >= 1);
    wired.driver.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gso_channel_units_pre_send_reservation_never_underflows_under_concurrent_drain() {
    let wired = Stack::start(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: true,
        },
        &crate::testing::test_tasks(),
    );
    let (mut send, mut recv) = (wired.send, wired.recv);
    let stack = wired.stack.clone();
    let syn_ack_opts = TcpOptions {
        mss: Some(1228),
        window_scale: Some(8),
        ..TcpOptions::default()
    };
    let mut flows = Vec::new();
    for i in 0..8u16 {
        let peer: SocketAddr = format!("100.64.0.10:{}", 12_000 + i).parse().unwrap();
        let mut conn = stack.connect_tcp(peer, Congestion::default()).unwrap();
        let mut out = Vec::new();
        let (local, syn_seq) = loop {
            out.clear();
            recv.recv_many_gso(&mut out, 8).await.unwrap();
            if let Some(found) = out.iter().find_map(|frame| {
                let ip = parse_ip(&frame.packet).ok()?;
                let seg = parse_tcp(ip.l4).ok()?;
                (seg.has(FLAG_SYN) && ip.dst == peer.ip() && seg.dst_port == peer.port())
                    .then_some((SocketAddr::new(ip.src, seg.src_port), seg.seq))
            }) {
                break found;
            }
        };
        send.send(
            tcp_packet_with_options(
                peer,
                local,
                90_000 + u32::from(i) * 100,
                syn_seq.wrapping_add(1),
                FLAG_SYN | FLAG_ACK,
                &syn_ack_opts,
                &[],
            )
            .try_into_ip()
            .unwrap(),
        )
        .await
        .unwrap();
        std::future::poll_fn(|cx| conn.poll_established(cx))
            .await
            .unwrap();
        flows.push(conn);
    }

    // Race concurrent drain against rapid multi-flow GSO sends; Lean 4
    // `egress_conc_reserve_before_send_inv` guarantees `channel_units` never underflows.
    let units_ref = stack.channel_units.clone();
    let consumer = tokio::spawn(async move {
        let mut batch = Vec::new();
        let mut seen = 0usize;
        while tokio::time::timeout(
            Duration::from_millis(100),
            recv.recv_many_gso(&mut batch, 16),
        )
        .await
        .is_ok_and(|r| r.is_ok())
        {
            let cur = units_ref.load(Ordering::Acquire);
            assert!(
                cur <= OUTBOUND_QUEUE,
                "channel_units underflowed or exceeded exact OUTBOUND_QUEUE bound: {cur}"
            );
            seen += batch.len();
            recv.recycle_gso(&mut batch);
        }
        seen
    });

    let chunk = vec![0x77u8; 32 * 1024];
    for _ in 0..4 {
        for conn in &mut flows {
            conn.write_all(&chunk).await.unwrap();
        }
        tokio::task::yield_now().await;
    }
    let seen = consumer.await.unwrap();
    assert!(seen > 0);
    assert_eq!(stack.channel_units.load(Ordering::Acquire), 0);
    wired.driver.stop();
}

#[test]
fn packet_pools_trim_all_and_pressure_gate_drop_retained_bytes_to_zero() {
    use concord_common::pressure::{MemoryPressure, PressurePublisher};

    let pools = super::egress::PacketPools::new_shared();
    for cap in [2 * 1024usize, 8 * 1024, 59_072] {
        let mut pkt = Packet::default();
        pkt.buf_mut().reserve(cap);
        lock(&pools).put(pkt);
    }
    assert!(
        lock(&pools).retained_bytes() >= 2 * 1024 + 8 * 1024 + 59_072,
        "all three tiers should hold recycled buffers before trim"
    );

    // `trim_pools()` drops cached free-list backing bytes to 0.
    super::trim_pools();
    assert_eq!(lock(&pools).retained_bytes(), 0);

    // Under memory pressure, put() must immediately release buffers instead of pooling them.
    let publisher = PressurePublisher::new();
    publisher.set(MemoryPressure::Warning);
    let mut pkt = Packet::default();
    pkt.buf_mut().reserve(59_072);
    lock(&pools).put(pkt);
    assert_eq!(
        lock(&pools).retained_bytes(),
        0,
        "PacketPools::put must not retain buffers under memory pressure"
    );
    drop(publisher);

    // Oversized buffers (> GSO_FRAME_CAP = 59,072 B) must never be retained in large_gso.
    let mut oversized = Packet::default();
    oversized.buf_mut().reserve(59_072 + 4096);
    assert!(oversized.buf_mut().capacity() > 59_072);
    lock(&pools).put(oversized);
    assert_eq!(
        lock(&pools).retained_bytes(),
        0,
        "PacketPools::put must drop buffers exceeding GSO_FRAME_CAP"
    );
}

#[test]
fn plain_packets_in_gso_mode_charge_buffer_capacity_and_drain_rollbacks_are_exact() {
    let pools = super::egress::PacketPools::new_shared();
    let mut tx = super::egress::TxState::new(pools, TAILSCALE_MTU, true);
    {
        let mut out = tx.out();
        assert!(out.send(&mut |buf| {
            buf[..40].fill(0x55);
            Some(40)
        }));
    }
    let plain = tx.queue.front_mut().unwrap();
    assert_eq!(plain.gso_size, 0);
    let cap = plain.packet.buf_mut().capacity();
    assert_eq!(
        plain.units(),
        cap.div_ceil(TAILSCALE_MTU),
        "plain packets in GSO-accounted mode must satisfy capacity(p) <= units(p) * mtu"
    );
    assert!(cap <= plain.units() * TAILSCALE_MTU);

    // Direct Inner::drain exact reservation + Full / Closed rollback verification.
    let mut inner = Inner {
        tcp: TcpStack::new(concord_netstack::StackConfig::default()),
        udp: HashMap::new(),
        listeners: HashMap::new(),
        inbound: inbound::Admitted::default(),
        fragments: Reassembler::default(),
        v4: Some(ADDR.into()),
        v6: None,
        rx: VecDeque::new(),
        direct: None,
        tx,
        next_port: EPHEMERAL_START,
        send_wakers: Waiters::default(),
    };
    let units = inner.tx.queue.front().unwrap().units();
    let channel_units = AtomicUsize::new(0);

    // 1. Pre-send reservation succeeds when channel has capacity.
    let (tx_ch, mut rx_ch) = mpsc::channel(1);
    inner.drain(&tx_ch, &channel_units);
    assert_eq!(inner.tx.queue.len(), 0);
    assert_eq!(channel_units.load(Ordering::Acquire), units);

    // 2. Full channel rolls back channel_units cleanly and restores frame to front of Inner.tx.
    let mut pkt2 = Packet::default();
    pkt2.buf_mut().reserve(2048);
    inner.tx.push_front(Outbound::for_test(pkt2, 0, 2));
    inner.drain(&tx_ch, &channel_units);
    assert_eq!(
        channel_units.load(Ordering::Acquire),
        units,
        "TrySendError::Full must roll back pre-send channel_units reservation"
    );
    assert_eq!(
        inner.tx.queue.len(),
        1,
        "TrySendError::Full must push the frame back to the front of Inner.tx"
    );

    // 3. Closed channel rolls back channel_units cleanly to its pre-call value.
    let _first = rx_ch.try_recv().unwrap();
    drop(rx_ch);
    channel_units.store(0, Ordering::Release);
    inner.drain(&tx_ch, &channel_units);
    assert_eq!(
        channel_units.load(Ordering::Acquire),
        0,
        "TrySendError::Closed must roll back pre-send channel_units reservation"
    );
}

#[tokio::test]
async fn gso_max_segments_48_caps_ipv6_ts_sack_and_reduced_mss_across_mtus() {
    use std::net::Ipv6Addr;

    struct GsoCase {
        local_ip: IpAddr,
        peer: SocketAddr,
        mtu: usize,
        peer_mss: Option<u16>,
        with_ts_sack: bool,
        inject_sack: bool,
        expected_max_segs: usize,
    }

    // 1. IPv6 + Timestamps + 3 SACK blocks at MTU 1280 (room = 1180) and reduced MSS 536,
    //    plus MTU 1408 (IPv4, IPv6+TS, IPv6+TS+3 SACK) and MTU 1420 (all <= GSO_MAX_SEGMENTS=48).
    let cases = [
        GsoCase {
            local_ip: IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
            peer: "[fd7a:115c:a1e0::2]:14001".parse().unwrap(),
            mtu: 1280,
            peer_mss: Some(1220),
            with_ts_sack: true,
            inject_sack: true,
            expected_max_segs: 48,
        },
        GsoCase {
            local_ip: IpAddr::V4(ADDR),
            peer: "100.64.0.15:14002".parse().unwrap(),
            mtu: 1280,
            peer_mss: Some(536),
            with_ts_sack: true,
            inject_sack: false,
            expected_max_segs: 48,
        },
        GsoCase {
            local_ip: IpAddr::V4(ADDR),
            peer: "100.64.0.15:14003".parse().unwrap(),
            mtu: 1408,
            peer_mss: Some(1368),
            with_ts_sack: false,
            inject_sack: false,
            expected_max_segs: 43,
        },
        GsoCase {
            local_ip: IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
            peer: "[fd7a:115c:a1e0::2]:14005".parse().unwrap(),
            mtu: 1408,
            peer_mss: Some(1348),
            with_ts_sack: true,
            inject_sack: false,
            expected_max_segs: 44,
        },
        GsoCase {
            local_ip: IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
            peer: "[fd7a:115c:a1e0::2]:14006".parse().unwrap(),
            mtu: 1408,
            peer_mss: Some(1348),
            with_ts_sack: true,
            inject_sack: true,
            expected_max_segs: 45,
        },
        GsoCase {
            local_ip: IpAddr::V4(ADDR),
            peer: "100.64.0.15:14004".parse().unwrap(),
            mtu: 1420,
            peer_mss: Some(1380),
            with_ts_sack: false,
            inject_sack: false,
            expected_max_segs: 42,
        },
    ];

    for GsoCase {
        local_ip,
        peer,
        mtu,
        peer_mss,
        with_ts_sack,
        inject_sack,
        expected_max_segs,
    } in cases
    {
        let wired = Stack::start(
            &StackConfig {
                addrs: vec![local_ip],
                mtu,
                gso: true,
            },
            &crate::testing::test_tasks(),
        );
        let (mut send, mut recv) = (wired.send, wired.recv);
        let mut conn = wired
            .stack
            .connect_tcp(peer, Congestion::default())
            .unwrap();
        let mut out = Vec::new();
        let (local, syn_seq) = loop {
            out.clear();
            recv.recv_many_gso(&mut out, 8).await.unwrap();
            if let Some(found) = out.iter().find_map(|frame| {
                let ip = parse_ip(&frame.packet).ok()?;
                let seg = parse_tcp(ip.l4).ok()?;
                (seg.has(FLAG_SYN) && ip.dst == peer.ip() && seg.dst_port == peer.port())
                    .then_some((SocketAddr::new(ip.src, seg.src_port), seg.seq))
            }) {
                break found;
            }
        };
        let peer_seq = 95_000u32;
        let syn_ack_opts = TcpOptions {
            mss: peer_mss,
            window_scale: Some(8),
            sack_permitted: with_ts_sack,
            timestamp: with_ts_sack.then_some((100, 0)),
            ..TcpOptions::default()
        };
        send.send(
            tcp_packet_with_options(
                peer,
                local,
                peer_seq,
                syn_seq.wrapping_add(1),
                FLAG_SYN | FLAG_ACK,
                &syn_ack_opts,
                &[],
            )
            .try_into_ip()
            .unwrap(),
        )
        .await
        .unwrap();
        std::future::poll_fn(|cx| conn.poll_established(cx))
            .await
            .unwrap();

        // Inject 3 out-of-order segments on the IPv6+TS+SACK case so outbound TCP options carry
        // Timestamps + 3 SACK blocks (36 B options -> room = 1280 - 40 - 20 - 40 = 1180 B).
        if inject_sack {
            for gap in [10u32, 30, 50] {
                send.send(
                    tcp_packet_with_options(
                        peer,
                        local,
                        peer_seq.wrapping_add(gap),
                        syn_seq.wrapping_add(1),
                        FLAG_ACK,
                        &TcpOptions {
                            timestamp: Some((101, 0)),
                            ..TcpOptions::default()
                        },
                        &[0xaa; 8],
                    )
                    .try_into_ip()
                    .unwrap(),
                )
                .await
                .unwrap();
            }
        }

        let total = 256 * 1024usize;
        let writer = tokio::spawn(async move {
            let data = vec![0x6du8; total];
            conn.write_all(&data).await.unwrap();
            conn
        });
        let mut acked = syn_seq.wrapping_add(1);
        let target = acked.wrapping_add(total as u32);
        let mut max_segs = 0usize;
        let mut batch = Vec::new();
        while acked != target {
            batch.clear();
            tokio::time::timeout(Duration::from_secs(2), recv.recv_many_gso(&mut batch, 32))
                .await
                .unwrap()
                .unwrap();
            for frame in &batch {
                let ip = parse_ip(&frame.packet).unwrap();
                let seg = parse_tcp(ip.l4).unwrap();
                if !seg.payload.is_empty() {
                    if frame.gso_size > 0 {
                        let segs = seg.payload.len().div_ceil(usize::from(frame.gso_size));
                        assert!(
                            segs <= super::GSO_MAX_SEGMENTS,
                            "mtu={mtu} mss={peer_mss:?} emitted {segs} > GSO_MAX_SEGMENTS (48)"
                        );
                        assert!(
                            segs <= expected_max_segs,
                            "mtu={mtu} mss={peer_mss:?} emitted {segs} > expected {expected_max_segs}"
                        );
                        max_segs = max_segs.max(segs);
                    }
                    let end = seg.seq.wrapping_add(seg.payload.len() as u32);
                    if (end.wrapping_sub(acked) as i32) > 0 {
                        acked = end;
                    }
                }
            }
            recv.recycle_gso(&mut batch);
            send.send(
                tcp_packet_with_options(
                    peer,
                    local,
                    peer_seq.wrapping_add(1),
                    acked,
                    FLAG_ACK,
                    &TcpOptions {
                        timestamp: with_ts_sack.then_some((102, 0)),
                        ..TcpOptions::default()
                    },
                    &[],
                )
                .try_into_ip()
                .unwrap(),
            )
            .await
            .unwrap();
        }
        let _conn = writer.await.unwrap();
        assert_eq!(
            max_segs, expected_max_segs,
            "mtu={mtu} mss={peer_mss:?} should reach exact max_segs={expected_max_segs}"
        );
        wired.driver.stop();
    }
}

struct CountingRx {
    wake: Arc<Notify>,
    parks: Arc<AtomicUsize>,
    wakeups: Arc<AtomicUsize>,
}

impl DirectRx for CountingRx {
    fn open(&mut self) {}

    fn close(&mut self) {}

    fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}

    fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        false
    }

    fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }

    fn prepare_park(&mut self) -> bool {
        self.parks.fetch_add(1, Ordering::SeqCst);
        false
    }

    fn unpark(&mut self) {
        self.wakeups.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn an_idle_stack_without_tcp_timers_stays_parked() {
    let wake = Arc::new(Notify::new());
    let parks = Arc::new(AtomicUsize::new(0));
    let wakeups = Arc::new(AtomicUsize::new(0));
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &crate::testing::test_tasks(),
        Some(Box::new(CountingRx {
            wake: wake.clone(),
            parks: parks.clone(),
            wakeups: wakeups.clone(),
        })),
    );
    yield_until(|| parks.load(Ordering::SeqCst) > 0).await;
    let parked = wakeups.load(Ordering::SeqCst);

    tokio::time::sleep(Duration::from_secs(4 * 60 * 60)).await;
    assert_eq!(wakeups.load(Ordering::SeqCst), parked);

    wake.notify_one();
    yield_until(|| wakeups.load(Ordering::SeqCst) > parked).await;
    drop(wired);
}

/// Lets the driver run without moving the paused clock.
async fn yield_until(done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the driver never got there");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn try_inline_rx_never_blocks_on_lock_and_serializes_with_rx_return_teardown() {
    use std::sync::{atomic::AtomicUsize, mpsc as std_mpsc};

    struct BlockingDirectRx {
        wake: Arc<Notify>,
        entered: std_mpsc::SyncSender<()>,
        release: Arc<Mutex<std_mpsc::Receiver<()>>>,
        closed: Arc<AtomicBool>,
        inline_calls: Arc<AtomicUsize>,
    }

    impl DirectRx for BlockingDirectRx {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            assert!(
                !self.closed.load(Ordering::SeqCst),
                "inline RX ran after DirectRx::close()"
            );
            self.inline_calls.fetch_add(1, Ordering::SeqCst);
            let _ = self.entered.send(());
            let _ = lock(&self.release).recv_timeout(Duration::from_secs(5));
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
    let (release_tx, release_rx) = std_mpsc::sync_channel(1);
    let closed = Arc::new(AtomicBool::new(false));
    let inline_calls = Arc::new(AtomicUsize::new(0));
    let rx = Box::new(BlockingDirectRx {
        wake: Arc::new(Notify::new()),
        entered: entered_tx,
        release: Arc::new(Mutex::new(release_rx)),
        closed: closed.clone(),
        inline_calls: inline_calls.clone(),
    });
    let tasks = crate::testing::test_tasks();
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &tasks,
        Some(rx),
    );

    {
        let _guard = lock(&wired.stack.inner);
        let stack = wired.stack.clone();
        let res = std::thread::spawn(move || stack.try_inline_rx())
            .join()
            .unwrap();
        assert!(!res);
        assert_eq!(inline_calls.load(Ordering::SeqCst), 0);
    }

    let stack_for_inline = wired.stack.clone();
    let calls_for_inline = inline_calls.clone();
    let inline_thread = std::thread::spawn(move || {
        loop {
            let before = calls_for_inline.load(Ordering::SeqCst);
            let consumed = stack_for_inline.try_inline_rx();
            if calls_for_inline.load(Ordering::SeqCst) > before {
                return consumed;
            }
            std::thread::yield_now();
        }
    });
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("inline RX did not enter try_drain_single within timeout");

    wired.driver.stop();
    let mut rx_return = wired.rx_return;
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        rx_return.try_recv().is_err(),
        "rx_return must not deliver DirectRx while an inline drain is still in flight"
    );
    assert!(
        !closed.load(Ordering::SeqCst),
        "DirectRx::close() must not run while an inline drain holds stack.inner"
    );

    release_tx.send(()).unwrap();
    assert!(!inline_thread.join().unwrap());
    assert_eq!(inline_calls.load(Ordering::SeqCst), 1);

    let returned = tokio::time::timeout(Duration::from_secs(2), rx_return)
        .await
        .unwrap()
        .unwrap();
    assert!(returned.is_some());
    assert!(closed.load(Ordering::SeqCst));

    assert!(!wired.stack.try_inline_rx());
    assert_eq!(inline_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn dropped_driver_future_closes_direct_rx_and_revokes_inline() {
    struct CloseTracker {
        wake: Arc<Notify>,
        closed: Arc<AtomicBool>,
        inline_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl DirectRx for CloseTracker {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            self.inline_calls.fetch_add(1, Ordering::SeqCst);
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let closed = Arc::new(AtomicBool::new(false));
    let inline_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (kept_stack, mut rx_return) = rt.block_on(async {
        let tasks = crate::testing::test_tasks();
        let wired = Stack::start_with_rx(
            &StackConfig {
                addrs: vec![ADDR.into()],
                mtu: 1280,
                gso: false,
            },
            &tasks,
            Some(Box::new(CloseTracker {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
                inline_calls: inline_calls.clone(),
            })),
        );
        tokio::task::yield_now().await;
        (wired.stack, wired.rx_return)
    });
    drop(rt);
    assert!(closed.load(Ordering::SeqCst));
    assert!(rx_return.try_recv().unwrap().is_some());
    assert!(!kept_stack.try_inline_rx());
    assert_eq!(inline_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn unpolled_driver_future_drop_closes_direct_rx_and_marks_finished() {
    struct UnpolledTracker {
        wake: Arc<Notify>,
        closed: Arc<AtomicBool>,
        inline_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl DirectRx for UnpolledTracker {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            self.inline_calls.fetch_add(1, Ordering::SeqCst);
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let closed = Arc::new(AtomicBool::new(false));
    let inline_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Return WITHOUT yielding so the spawned driver task is never polled even once.
    let (kept_stack, driver, mut rx_return) = rt.block_on(async {
        let tasks = crate::testing::test_tasks();
        let wired = Stack::start_with_rx(
            &StackConfig {
                addrs: vec![ADDR.into()],
                mtu: 1280,
                gso: false,
            },
            &tasks,
            Some(Box::new(UnpolledTracker {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
                inline_calls: inline_calls.clone(),
            })),
        );
        (wired.stack, wired.driver, wired.rx_return)
    });
    assert!(!closed.load(Ordering::SeqCst));
    assert!(!driver.is_finished());

    drop(rt);
    assert!(
        closed.load(Ordering::SeqCst),
        "dropping an unpolled driver future must still close DirectRx"
    );
    assert!(
        driver.is_finished(),
        "dropping an unpolled driver future must publish finished after close/return"
    );
    assert!(rx_return.try_recv().unwrap().is_some());
    assert!(!kept_stack.try_inline_rx());
    assert_eq!(inline_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_while_driver_draining_closes_and_returns_only_after_drain_exits() {
    use std::sync::mpsc as std_mpsc;

    struct PausingDrainRx {
        wake: Arc<Notify>,
        entered: std_mpsc::SyncSender<()>,
        release: Arc<Mutex<std_mpsc::Receiver<()>>>,
        closed: Arc<AtomicBool>,
    }

    impl DirectRx for PausingDrainRx {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {
            let _ = self.entered.try_send(());
            let _ = lock(&self.release).recv_timeout(Duration::from_secs(5));
        }
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
    let (release_tx, release_rx) = std_mpsc::sync_channel(1);
    let closed = Arc::new(AtomicBool::new(false));
    let tasks = crate::testing::test_tasks();
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &tasks,
        Some(Box::new(PausingDrainRx {
            wake: Arc::new(Notify::new()),
            entered: entered_tx,
            release: Arc::new(Mutex::new(release_rx)),
            closed: closed.clone(),
        })),
    );
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("driver did not enter drain_batches within timeout");

    wired.driver.stop();
    let mut rx_return = wired.rx_return;
    assert!(
        !wired.driver.wait_finished(Duration::from_millis(50)).await,
        "wait_finished must time out while driver is still inside drain_batches"
    );
    assert!(rx_return.try_recv().is_err());
    assert!(!closed.load(Ordering::SeqCst));
    assert!(!wired.driver.is_finished());

    release_tx.send(()).unwrap();
    assert!(
        wired.driver.wait_finished(Duration::from_secs(2)).await,
        "wait_finished must resolve once drain_batches exits and Stopped::drop runs"
    );
    assert!(closed.load(Ordering::SeqCst));
    assert!(wired.driver.is_finished());
    assert!(rx_return.try_recv().unwrap().is_some());
    assert!(!wired.stack.try_inline_rx());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_panic_loses_the_direct_source_and_errs_rx_return() {
    use std::sync::mpsc as std_mpsc;

    struct PanickingDrainRx {
        wake: Arc<Notify>,
        entered: std_mpsc::SyncSender<()>,
    }

    impl DirectRx for PanickingDrainRx {
        fn open(&mut self) {}
        fn close(&mut self) {}
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {
            let _ = self.entered.try_send(());
            panic!("simulated DirectRx panic during drain_batches");
        }
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
    let tasks = crate::testing::test_tasks();
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &tasks,
        Some(Box::new(PanickingDrainRx {
            wake: Arc::new(Notify::new()),
            entered: entered_tx,
        })),
    );
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("driver did not enter panicking drain_batches");

    assert!(wired.driver.wait_finished(Duration::from_secs(2)).await);
    assert!(wired.driver.is_finished());
    let mut rx_return = wired.rx_return;
    assert!(
        matches!(
            rx_return.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ),
        "rx_return must be closed when drain_batches unwinds and drops return_tx"
    );
    assert!(!wired.stack.try_inline_rx());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_rx_return_still_closes_the_direct_source() {
    struct CloseTracker {
        wake: Arc<Notify>,
        closed: Arc<AtomicBool>,
    }

    impl DirectRx for CloseTracker {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let closed = Arc::new(AtomicBool::new(false));
    let tasks = crate::testing::test_tasks();
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &tasks,
        Some(Box::new(CloseTracker {
            wake: Arc::new(Notify::new()),
            closed: closed.clone(),
        })),
    );
    drop(wired.rx_return);

    wired.driver.stop();
    assert!(wired.driver.wait_finished(Duration::from_secs(2)).await);
    assert!(closed.load(Ordering::SeqCst));
    assert!(wired.driver.is_finished());
    assert!(!wired.stack.try_inline_rx());
}

struct QueueRx {
    wake: Arc<Notify>,
    queue: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl DirectRx for QueueRx {
    fn open(&mut self) {}

    fn close(&mut self) {}

    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        let packets = std::mem::take(&mut *self.queue.lock().unwrap());
        if !packets.is_empty() {
            let slices: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
            visit(&slices);
        }
    }

    fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        false
    }

    fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }
}

#[tokio::test]
async fn a_packet_too_big_through_the_direct_source_shrinks_the_tcp_segments() {
    let wake = Arc::new(Notify::new());
    let queue = Arc::new(Mutex::new(Vec::new()));
    let feed = |packet: &[u8]| {
        queue.lock().unwrap().push(packet.to_vec());
        wake.notify_one();
    };
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
            gso: false,
        },
        &crate::testing::test_tasks(),
        Some(Box::new(QueueRx {
            wake: wake.clone(),
            queue: queue.clone(),
        })),
    );
    let mut recv = wired.recv;
    let mut out = Vec::new();
    let peer: SocketAddr = "100.64.0.1:9000".parse().unwrap();
    let mut conn = wired
        .stack
        .connect_tcp(peer, Congestion::default())
        .unwrap();
    recv.recv_many(&mut out, 8).await.unwrap();
    let ip = parse_ip(&out[0]).unwrap();
    let syn = parse_tcp(ip.l4).unwrap();
    assert!(syn.has(FLAG_SYN));
    let local = SocketAddr::new(ip.src, syn.src_port);
    let syn_ack = tcp_packet_with_options(
        peer,
        local,
        70_000,
        syn.seq.wrapping_add(1),
        FLAG_SYN | FLAG_ACK,
        &TcpOptions {
            mss: Some(1240),
            ..TcpOptions::default()
        },
        &[],
    );
    feed(&syn_ack);
    std::future::poll_fn(|cx| conn.poll_established(cx))
        .await
        .unwrap();

    conn.write_all(&[7u8; 4000]).await.unwrap();
    let first = loop {
        out.clear();
        recv.recv_many(&mut out, 8).await.unwrap();
        if let Some(data) = out.iter().find(|packet| {
            parse_ip(packet)
                .is_ok_and(|ip| parse_tcp(ip.l4).is_ok_and(|seg| !seg.payload.is_empty()))
        }) {
            break data.to_vec();
        }
    };
    assert_eq!(first.len(), 1280);
    let mut ptb = vec![0; concord_netstack::icmp::PACKET_TOO_BIG_MAX];
    let len = concord_netstack::icmp::build_packet_too_big(&mut ptb, &first, 1000).unwrap();
    feed(&ptb[..len]);
    let first_seq = parse_tcp(parse_ip(&first).unwrap().l4).unwrap().seq;
    let resent = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            out.clear();
            recv.recv_many(&mut out, 8).await.unwrap();
            if let Some(packet) = out.iter().find(|packet| {
                parse_ip(packet)
                    .is_ok_and(|ip| parse_tcp(ip.l4).is_ok_and(|seg| seg.seq == first_seq))
            }) {
                break packet.len();
            }
        }
    })
    .await
    .expect("the stack never resent the segment the Packet Too Big quoted");
    assert_eq!(resent, 1000);
    wired.driver.stop();
}
