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
    let runtime = fx.engine.env.tunnel.runtime().unwrap();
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
async fn arming_the_trigger_and_the_hosts_warning_each_collect_the_tailscale_library() {
    static COLLECTED: AtomicUsize = AtomicUsize::new(0);
    fn collect() {
        COLLECTED.fetch_add(1, Ordering::SeqCst);
    }
    async fn reached(count: usize) {
        tokio::time::timeout(PATIENCE, async {
            while COLLECTED.load(Ordering::SeqCst) < count {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("collected {COLLECTED:?} times, want {count}"));
    }

    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    let source = ControllableSource::new(false, sample(10 * MIB, None));
    let (watchdog, tracker) = fx.watchdog_releasing(source.clone(), Some(collect));
    watchdog.apply(Some(limit(100 * MIB)));

    for (usage, count) in [(92, 1), (96, 2)] {
        *lock(&source.current) = sample(usage * MIB, None);
        watchdog.notify_external_pressure();
        reached(count).await;
    }
    watchdog.stop();
    watchdog.set_host_level(concord_mitm::PRESSURE_NO_BODIES.into());
    reached(3).await;

    watchdog.set_host_level(0);
    finish_tasks(tracker).await;
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn a_decrypted_connection_past_the_line_has_an_unarmed_watchdog_sample_at_once() {
    use concord_common::intercept::{InterceptFlow, Offer};

    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let mut host = crate::HostProfile::native();
    host.resources.memory = Some(crate::MemoryBudget {
        limit: 3.try_into().unwrap(),
        safety_margin: 1.try_into().unwrap(),
    });
    let fx = EngineFixture::on(host).await;
    fx.setup_yaml(
        "mitm:\n  enable: true\n  hostname: [example.test]\n",
        CoreOptions::default(),
    )
    .await;
    let source = ControllableSource::new(false, sample(10 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source.clone());
    let wake = fx.engine.memory.pressure().wake().clone();
    let decrypt = async || {
        let flow = InterceptFlow::to_dst(
            concord_common::FlowMeta {
                network: concord_common::Network::Tcp,
                inbound: concord_common::InboundInfo::new(concord_common::InboundKind::Http),
                src: "127.0.0.1:40000".parse().unwrap(),
                dst: Address::new("example.test", 80),
                dscp: 0,
            },
            concord_common::ConnTiming::start(),
        );
        let interceptor = fx.engine.mitm().interceptor().unwrap();
        let (_client, stream) = tokio::io::duplex(64);
        let request = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let offer = interceptor.offer(&flow, Box::new(stream), request.to_vec());
        assert!(matches!(offer.await, Offer::Serve(_)));
    };

    watchdog.apply(Some(limit(100 * MIB)));
    source.wait_for_next_sample(0).await;
    *lock(&source.current) = sample(92 * MIB, None);
    decrypt().await;
    wait_for_pressure(MemoryPressure::Warning).await;

    let arbiter = fx.engine.memory.pressure();
    watchdog.stop();
    finish_tasks(tracker).await;
    let armed = CancellationToken::new();
    arbiter.with_watchdog_action(&armed, |levels| {
        arbiter.write_watchdog_locked(levels, MemoryPressure::Warning);
    });
    decrypt().await;
    assert!(poll_once(&mut Box::pin(wake.notified())).await.is_pending());
    arbiter.retire_watchdog(&armed);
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

    let runtime = fx.engine.env.tunnel.runtime().unwrap();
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
