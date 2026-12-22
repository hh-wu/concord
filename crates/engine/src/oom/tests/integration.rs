use super::*;

#[tokio::test]
async fn watchdog_critical_evicts_the_production_smux_session_and_allows_a_new_one() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen = accepted.clone();
    let server = tokio::spawn(async move {
        let mut peers = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            peers.spawn(async move {
                let mut greeting = [0; 3];
                socket.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                socket.write_all(&[5, 0]).await.unwrap();
                let mut head = [0; 5];
                socket.read_exact(&mut head).await.unwrap();
                let left = match head[3] {
                    1 => 5,
                    3 => usize::from(head[4]) + 2,
                    4 => 17,
                    kind => panic!("unexpected SOCKS address type {kind}"),
                };
                socket.read_exact(&mut vec![0; left]).await.unwrap();
                socket
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                tokio::io::copy(&mut socket, &mut tokio::io::sink())
                    .await
                    .unwrap();
            });
        }
        while let Some(result) = peers.join_next().await {
            result.unwrap();
        }
    });

    let fx = EngineFixture::new_async().await;
    fx.setup_yaml(
        &format!(
            "mixed-port: 0\nproxies:\n  - name: muxnode\n    type: socks5\n    server: 127.0.0.1\n    port: {port}\n    smux:\n      enabled: true\n      protocol: smux\n      max-streams: 1\nrules:\n  - MATCH,muxnode\n",
        ),
        CoreOptions::default(),
    )
    .await;
    let source = ControllableSource::new(false, sample(10 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source.clone());
    watchdog.apply(Some(limit(100 * MIB)));
    let runtime = fx.engine.shared.tunnel.runtime().unwrap();
    let outbound = match runtime.outbounds.node("muxnode").unwrap() {
        concord_group::Node::Leaf(leaf) => leaf.outbound().clone(),
        concord_group::Node::Group(_) => panic!("muxnode must be a leaf"),
    };
    let env = runtime.outbounds.env();
    let destination = Address::new("1.2.3.4", 80);
    let dial = DialCx::new(&env, concord_common::Initiator::Proxy, None);

    // The direct smux stream is outside ConnTable, so only resetting sessions can evict it.
    let mut first = tokio::time::timeout(PATIENCE, outbound.connect(&dial, &destination))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    *lock(&source.current) = sample(96 * MIB, None);
    watchdog.notify_external_pressure();
    let first_read = tokio::time::timeout(PATIENCE, first.read_u8())
        .await
        .unwrap();
    assert!(first_read.is_err());
    wait_for_pressure(MemoryPressure::Critical).await;

    let second = tokio::time::timeout(PATIENCE, outbound.connect(&dial, &destination))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    drop(second);
    watchdog.stop();
    finish_tasks(tracker).await;
    fx.engine.shutdown().await;
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn first_sample_waits_minimum_interval_and_external_pressure_wakes_the_sampler() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let source = ControllableSource::new(false, sample(10 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source.clone());
    watchdog.apply(Some(limit(100 * MIB)));
    tokio::task::yield_now().await;
    tokio::time::advance(MIN_INTERVAL - Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(source.samples.load(Ordering::SeqCst), 0);

    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(source.samples.load(Ordering::SeqCst), 1);
    *lock(&source.current) = sample(91 * MIB, None);
    watchdog.notify_external_pressure();
    tokio::task::yield_now().await;
    assert_eq!(source.samples.load(Ordering::SeqCst), 2);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    watchdog.stop();
    finish_tasks(tracker).await;
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn mitm_rebuild_inherits_arbiter_pressure_without_resurrecting_or_downgrading() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let dir2 = tempfile::tempdir().unwrap();
    let dir3 = tempfile::tempdir().unwrap();
    let fx = EngineFixture::new_async().await;
    fx.engine.set_pressure(3);
    assert_eq!(fx.engine.mitm().pressure(), 3);

    fx.engine.set_pressure(1);
    fx.engine
        .init_async(dir2.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    assert_eq!(fx.engine.mitm().pressure(), 3);

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    wait_for_pressure(MemoryPressure::None).await;
    tokio::time::resume();
    assert_eq!(fx.engine.mitm().pressure(), 0);
    fx.engine
        .init_async(dir3.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    assert_eq!(fx.engine.mitm().pressure(), 0);
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn manual_release_drains_pools_without_resetting_outbounds() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    let resets = fx.install_spy_outbounds();
    let tun_pool = concord_tun::testing::registered_chunk_pool();
    seed_all_pools(&tun_pool);

    fx.engine.release_memory();

    assert_eq!(resets.load(Ordering::SeqCst), 0);
    assert_all_pools_drained(&tun_pool);
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn severe_reclaim_resets_outbounds_and_drains_pools_with_watchdog_disabled() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    assert!(!fx.engine.watchdog_config().is_some_and(|cfg| cfg.enabled));
    let resets = fx.install_spy_outbounds();
    let tun_pool = concord_tun::testing::registered_chunk_pool();
    let packet_pool = concord_proxy::stack::registered_packet_pool();
    seed_all_pools(&tun_pool);
    packet_pool.seed_cached();
    assert!(packet_pool.retained_bytes() > 0);

    fx.engine.reclaim_severe_memory();

    assert!(resets.load(Ordering::SeqCst) > 0);
    assert_all_pools_drained(&tun_pool);
    assert_eq!(packet_pool.retained_bytes(), 0);
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn watchdog_closes_connections_resets_outbounds_clears_dns_and_drains_pools() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let dns_queries = Arc::new(AtomicUsize::new(0));
    let dns_closed = Arc::new(tokio::sync::Notify::new());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns_port = listener.local_addr().unwrap().port();
    let q_clone = dns_queries.clone();
    let closed = dns_closed.clone();
    let dns_srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let q = q_clone.clone();
            let closed = closed.clone();
            tokio::spawn(async move {
                let mut len = [0u8; 2];
                while stream.read_exact(&mut len).await.is_ok() {
                    let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if stream.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    q.fetch_add(1, Ordering::SeqCst);
                    let end = 12 + query[12..].iter().position(|b| *b == 0).unwrap() + 5;
                    let mut answer = query[..end].to_vec();
                    answer[2..4].copy_from_slice(&[0x81, 0x80]);
                    answer[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                    answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
                    answer.extend_from_slice(&[10, 0, 0, 42]);
                    let framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
                    if stream.write_all(&framed).await.is_err() {
                        break;
                    }
                }
                closed.notify_one();
            });
        }
    });

    let fx = EngineFixture::new_async().await;
    fx.setup_yaml(
        &format!(
            "mixed-port: 0\ndns:\n  enable: true\n  nameserver:\n    - tcp://127.0.0.1:{dns_port}\n"
        ),
        CoreOptions::default(),
    )
    .await;

    let runtime = fx.engine.shared.tunnel.runtime().unwrap();
    let ips1 = runtime
        .dns
        .lookup(
            "cached.example",
            IpVersion::Ipv4,
            concord_common::Initiator::Rule,
        )
        .await
        .unwrap();
    assert_eq!(
        ips1.first(IpVersion::Ipv4).unwrap().to_string(),
        "10.0.0.42"
    );
    assert_eq!(dns_queries.load(Ordering::SeqCst), 1);
    let _ = runtime
        .dns
        .lookup(
            "cached.example",
            IpVersion::Ipv4,
            concord_common::Initiator::Rule,
        )
        .await
        .unwrap();
    assert_eq!(dns_queries.load(Ordering::SeqCst), 1);

    let resets = fx.install_spy_outbounds();
    let tun_pool = concord_tun::testing::registered_chunk_pool();
    let source = ControllableSource::new(false, sample(10 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source.clone());
    let (record, _registration) = fx.register_conn();
    let closing = fx.engine.table.closing();
    seed_all_pools(&tun_pool);
    watchdog.apply(Some(limit(100 * MIB)));

    *lock(&source.current) = sample(96 * MIB, None);
    watchdog.notify_external_pressure();
    tokio::time::timeout(PATIENCE, closing.cancelled())
        .await
        .unwrap();
    assert!(record.is_closed());
    assert!(resets.load(Ordering::SeqCst) > 0);
    assert_all_pools_drained(&tun_pool);
    watchdog.stop();
    finish_tasks(tracker).await;

    tokio::time::timeout(PATIENCE, dns_closed.notified())
        .await
        .expect("DNS TCP upstream connection must be reset");
    let _ = runtime
        .dns
        .lookup(
            "cached.example",
            IpVersion::Ipv4,
            concord_common::Initiator::Rule,
        )
        .await
        .unwrap();
    assert_eq!(dns_queries.load(Ordering::SeqCst), 2);

    dns_srv.abort();
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn host_pressure_level_two_trims_netstack_and_proxy_pools_without_resetting_active_sessions()
{
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen = accepted.clone();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        seen.fetch_add(1, Ordering::SeqCst);
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        socket.write_all(&[5, 0]).await.unwrap();
        let mut head = [0; 5];
        socket.read_exact(&mut head).await.unwrap();
        let left = match head[3] {
            1 => 5,
            3 => usize::from(head[4]) + 2,
            4 => 17,
            kind => panic!("unexpected SOCKS address type {kind}"),
        };
        socket.read_exact(&mut vec![0; left]).await.unwrap();
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
    });

    let fx = EngineFixture::new_async().await;
    fx.setup_yaml(
        &format!(
            "mixed-port: 0\nproxies:\n  - name: muxnode\n    type: socks5\n    server: 127.0.0.1\n    port: {port}\n    smux:\n      enabled: true\n      protocol: smux\n      max-streams: 2\nrules:\n  - MATCH,muxnode\n",
        ),
        CoreOptions::default(),
    )
    .await;

    let runtime = fx.engine.shared.tunnel.runtime().unwrap();
    let outbound = match runtime.outbounds.node("muxnode").unwrap() {
        concord_group::Node::Leaf(leaf) => leaf.outbound().clone(),
        concord_group::Node::Group(_) => panic!("muxnode must be a leaf"),
    };
    let env = runtime.outbounds.env();
    let destination = Address::new("1.2.3.4", 80);
    let dial = DialCx::new(&env, concord_common::Initiator::Proxy, None);

    let mut stream1 = tokio::time::timeout(PATIENCE, outbound.connect(&dial, &destination))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let tun_pool = concord_tun::testing::registered_chunk_pool();
    let packet_pool = concord_proxy::stack::registered_packet_pool();
    seed_all_pools(&tun_pool);
    packet_pool.seed_cached();
    assert!(packet_pool.retained_bytes() > 0);

    // Host pressure level 2 (Android TRIM_MEMORY_BACKGROUND / warning) must drain both ChunkPool
    // and PacketPools free-lists to 0 retained bytes while keeping active sessions undisturbed.
    fx.engine.set_pressure(2);
    assert_all_pools_drained(&tun_pool);
    assert_eq!(packet_pool.retained_bytes(), 0);

    // The active multiplexed session must remain open and reusable across set_pressure(2):
    // stream1 stays writable/open and a second stream reuses the exact same session (accepted == 1).
    stream1.write_all(b"ping").await.unwrap();
    stream1.flush().await.unwrap();
    let mut read_one = Box::pin(stream1.read_u8());
    assert!(
        poll_once(&mut read_one).await.is_pending(),
        "set_pressure(2) must not close an active multiplexed stream"
    );
    drop(read_one);

    let mut stream2 = tokio::time::timeout(PATIENCE, outbound.connect(&dial, &destination))
        .await
        .unwrap()
        .unwrap();
    stream2.write_all(b"pong").await.unwrap();
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "set_pressure(2) must reuse the existing pooled session rather than resetting it"
    );

    drop(stream2);
    drop(stream1);
    fx.engine.shutdown().await;
    server.abort();
}

#[allow(
    clippy::disallowed_methods,
    reason = "loopback UDP echo server and port reservation in OOM test"
)]
#[tokio::test]
async fn host_pressure_level_two_trims_pools_without_disrupting_live_hysteria2_quic_tcp_and_udp_sessions()
 {
    use concord_common::{PacketBuf, PacketSessionExt};
    use tokio::net::UdpSocket;

    let _guard = PROCESS_PRESSURE_LOCK.lock().await;

    // 1. Loopback TCP and UDP echo targets behind the in-process Hysteria2 server.
    let tcp_echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp_echo_port = tcp_echo_listener.local_addr().unwrap().port();
    let tcp_echo_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_echo_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp_echo_port = udp_echo_sock.local_addr().unwrap().port();
    let udp_echo_srv = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo_sock.recv_from(&mut buf).await {
            let _ = udp_echo_sock.send_to(&buf[..n], peer).await;
        }
    });

    // Reserve a free UDP port for the in-process Concord Hysteria2 server listener.
    let hy2_port = {
        let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };

    // 2. Start an in-process Concord Hysteria2 server engine (loopback guard disabled so it can
    //    reach our loopback TCP/UDP echo servers).
    let srv_dir = tempfile::tempdir().unwrap();
    let server_engine = Engine::without_loopback_guard(EngineConfig {
        android: false,
        platform: Arc::new(concord_platform::NativePlatform::default()) as Arc<dyn Platform>,
        sink: Arc::new(QuietSink) as Arc<dyn EventSink>,
    });
    server_engine
        .init_async(srv_dir.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    std::fs::write(
        srv_dir.path().join("config.yaml"),
        format!(
            "mixed-port: 0\n\
             listeners:\n\
             \x20 - name: hy2-in\n\
             \x20   type: hysteria2\n\
             \x20   listen: 127.0.0.1\n\
             \x20   port: {hy2_port}\n\
             \x20   users:\n\
             \x20     alice: secret\n\
             rules:\n\
             \x20 - MATCH,DIRECT\n"
        ),
    )
    .unwrap();
    server_engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: Default::default(),
            options: CoreOptions::default(),
        })
        .await
        .unwrap();
    server_engine.start_listeners().await;
    assert_eq!(server_engine.faults(), []);

    // 3. Start the client Concord engine configured with a Hysteria2 QUIC outbound (TCP + UDP).
    let client_fx = EngineFixture::new_async().await;
    client_fx
        .setup_yaml(
            &format!(
                "mixed-port: 0\n\
                 proxies:\n\
                 \x20 - name: hy2node\n\
                 \x20   type: hysteria2\n\
                 \x20   server: 127.0.0.1\n\
                 \x20   port: {hy2_port}\n\
                 \x20   password: secret\n\
                 \x20   sni: localhost\n\
                 \x20   skip-cert-verify: true\n\
                 \x20   udp: true\n\
                 rules:\n\
                 \x20 - MATCH,hy2node\n"
            ),
            CoreOptions::default(),
        )
        .await;

    let runtime = client_fx.engine.shared.tunnel.runtime().unwrap();
    let outbound = match runtime.outbounds.node("hy2node").unwrap() {
        concord_group::Node::Leaf(leaf) => leaf.outbound().clone(),
        concord_group::Node::Group(_) => panic!("hy2node must be a leaf"),
    };
    let env = runtime.outbounds.env();
    let dial = DialCx::new(&env, concord_common::Initiator::Proxy, None);
    let tcp_dst = Address::Socket((Ipv4Addr::LOCALHOST, tcp_echo_port).into());
    let udp_dst = Address::Socket((Ipv4Addr::LOCALHOST, udp_echo_port).into());

    // 4. Open BOTH an active bidirectional QUIC TCP stream AND a live QUIC UDP association.
    let mut tcp_stream = tokio::time::timeout(PATIENCE, outbound.connect(&dial, &tcp_dst))
        .await
        .unwrap()
        .unwrap();
    tcp_stream.write_all(b"quic-tcp-1").await.unwrap();
    let mut tcp_reply = [0u8; 10];
    tokio::time::timeout(PATIENCE, tcp_stream.read_exact(&mut tcp_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tcp_reply, b"quic-tcp-1");

    let udp_session = tokio::time::timeout(PATIENCE, outbound.associate(&dial, &udp_dst))
        .await
        .unwrap()
        .unwrap();
    let mut tx_pkt = PacketBuf::from_slice(b"quic-udp-1");
    tokio::time::timeout(PATIENCE, udp_session.send(&mut tx_pkt, &udp_dst))
        .await
        .unwrap()
        .unwrap();
    let mut rx_pkt = PacketBuf::take();
    tokio::time::timeout(
        PATIENCE,
        std::future::poll_fn(|cx| udp_session.poll_recv(cx, &mut rx_pkt)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rx_pkt.as_slice(), b"quic-udp-1");

    // 5. Seed ChunkPool & PacketPools free-lists, then invoke host pressure level 2 (Android 14+
    //    TRIM_MEMORY_BACKGROUND -> MitmPressure.NO_BODIES -> Engine::set_pressure(2)).
    let tun_pool = concord_tun::testing::registered_chunk_pool();
    let packet_pool = concord_proxy::stack::registered_packet_pool();
    seed_all_pools(&tun_pool);
    packet_pool.seed_cached();
    assert!(packet_pool.retained_bytes() > 0);

    client_fx.engine.set_pressure(2);
    assert_all_pools_drained(&tun_pool);
    assert_eq!(packet_pool.retained_bytes(), 0);

    // 6. Both the active Hysteria2 QUIC TCP stream AND live QUIC UDP association MUST keep
    //    transferring bidirectional payloads uninterrupted, and a new stream must reuse cleanly.
    tcp_stream.write_all(b"quic-tcp-2").await.unwrap();
    tokio::time::timeout(PATIENCE, tcp_stream.read_exact(&mut tcp_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tcp_reply, b"quic-tcp-2");

    let mut tx_pkt2 = PacketBuf::from_slice(b"quic-udp-2");
    tokio::time::timeout(PATIENCE, udp_session.send(&mut tx_pkt2, &udp_dst))
        .await
        .unwrap()
        .unwrap();
    let mut rx_pkt2 = PacketBuf::take();
    tokio::time::timeout(
        PATIENCE,
        std::future::poll_fn(|cx| udp_session.poll_recv(cx, &mut rx_pkt2)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rx_pkt2.as_slice(), b"quic-udp-2");

    let mut tcp_stream2 = tokio::time::timeout(PATIENCE, outbound.connect(&dial, &tcp_dst))
        .await
        .unwrap()
        .unwrap();
    tcp_stream2.write_all(b"quic-tcp-3").await.unwrap();
    tokio::time::timeout(PATIENCE, tcp_stream2.read_exact(&mut tcp_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tcp_reply, b"quic-tcp-3");

    // 7. `release_memory()` trims pools without dropping live sessions; Critical enforcement resets outbounds.
    seed_all_pools(&tun_pool);
    packet_pool.seed_cached();
    assert!(packet_pool.retained_bytes() > 0);
    client_fx.engine.release_memory();
    assert_all_pools_drained(&tun_pool);
    assert_eq!(packet_pool.retained_bytes(), 0);
    tcp_stream.write_all(b"quic-tcp-r").await.unwrap();
    tokio::time::timeout(PATIENCE, tcp_stream.read_exact(&mut tcp_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tcp_reply, b"quic-tcp-r");

    assert!(
        !client_fx
            .engine
            .watchdog_config()
            .is_some_and(|cfg| cfg.enabled)
    );
    seed_all_pools(&tun_pool);
    packet_pool.seed_cached();
    assert!(packet_pool.retained_bytes() > 0);
    client_fx.engine.reclaim_severe_memory();
    assert_all_pools_drained(&tun_pool);
    assert_eq!(packet_pool.retained_bytes(), 0);

    let severe_tcp = tokio::time::timeout(PATIENCE, tcp_stream.read_u8())
        .await
        .unwrap();
    assert!(
        severe_tcp.is_err(),
        "Explicit severe memory reclaim must tear down active Hysteria2 QUIC stream"
    );
    let mut rx_severe_udp = PacketBuf::take();
    let severe_udp = tokio::time::timeout(
        PATIENCE,
        std::future::poll_fn(|cx| udp_session.poll_recv(cx, &mut rx_severe_udp)),
    )
    .await
    .unwrap();
    assert!(
        severe_udp.is_err(),
        "Explicit severe memory reclaim must tear down active Hysteria2 UDP association"
    );

    drop(tcp_stream);
    drop(udp_session);
    let mut tcp_stream = tokio::time::timeout(PATIENCE, outbound.connect(&dial, &tcp_dst))
        .await
        .unwrap()
        .unwrap();
    tcp_stream.write_all(b"quic-tcp-s").await.unwrap();
    tokio::time::timeout(PATIENCE, tcp_stream.read_exact(&mut tcp_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tcp_reply, b"quic-tcp-s");

    let udp_session = tokio::time::timeout(PATIENCE, outbound.associate(&dial, &udp_dst))
        .await
        .unwrap()
        .unwrap();
    let mut tx_pkt_s = PacketBuf::from_slice(b"quic-udp-s");
    tokio::time::timeout(PATIENCE, udp_session.send(&mut tx_pkt_s, &udp_dst))
        .await
        .unwrap()
        .unwrap();
    let mut rx_pkt_s = PacketBuf::take();
    tokio::time::timeout(
        PATIENCE,
        std::future::poll_fn(|cx| udp_session.poll_recv(cx, &mut rx_pkt_s)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rx_pkt_s.as_slice(), b"quic-udp-s");

    let source = ControllableSource::new(false, sample(10 * MIB, None));
    let (watchdog, tracker) = client_fx.watchdog(source.clone());
    let closing = client_fx.engine.table.closing();
    watchdog.apply(Some(limit(100 * MIB)));
    *lock(&source.current) = sample(96 * MIB, None);
    watchdog.notify_external_pressure();
    tokio::time::timeout(PATIENCE, closing.cancelled())
        .await
        .unwrap();

    let closed_tcp = tokio::time::timeout(PATIENCE, tcp_stream.read_u8())
        .await
        .unwrap();
    assert!(
        closed_tcp.is_err(),
        "Watchdog Critical enforcement must tear down active Hysteria2 QUIC stream"
    );
    let mut rx_closed = PacketBuf::take();
    let closed_udp = tokio::time::timeout(
        PATIENCE,
        std::future::poll_fn(|cx| udp_session.poll_recv(cx, &mut rx_closed)),
    )
    .await
    .unwrap();
    assert!(
        closed_udp.is_err(),
        "Watchdog Critical enforcement must tear down active Hysteria2 UDP association"
    );
    watchdog.stop();
    finish_tasks(tracker).await;

    // Clean recovery after Critical enforcement: redialing establishes a new Hysteria2 session.
    let mut recovered = tokio::time::timeout(PATIENCE, outbound.connect(&dial, &tcp_dst))
        .await
        .unwrap()
        .unwrap();
    recovered.write_all(b"quic-tcp-4").await.unwrap();
    tokio::time::timeout(PATIENCE, recovered.read_exact(&mut tcp_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tcp_reply, b"quic-tcp-4");

    drop(recovered);
    drop(tcp_stream2);
    drop(tcp_stream);
    drop(udp_session);
    client_fx.engine.shutdown().await;
    server_engine.shutdown().await;
    tcp_echo_srv.abort();
    udp_echo_srv.abort();
}
