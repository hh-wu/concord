use async_trait::async_trait;
use concord_common::BoxStream;

use super::lifecycle::{
    GateOutbound, quic_dispatcher, test_runtime_with_profile, test_runtime_with_sniffer,
};
use super::nat::{FlowSlot, MAX_PENDING_SNIFF, SniffGuard};
use super::*;
use crate::intercept::{ConnInterceptor, InterceptFlow, Offer};
use crate::sniff::testdata::QUIC_NGINX;
use crate::sniff::{Dispatcher, DispatcherConfig};

const ADDRESS: &str = "192.0.2.1";
const SNI: &str = "quic.nginx.org";

struct Blocker {
    listed: &'static str,
    asked: Mutex<Vec<(String, Instant)>>,
}

#[async_trait]
impl ConnInterceptor for Blocker {
    async fn offer(&self, _: &InterceptFlow, _: BoxStream, _: Vec<u8>) -> Offer {
        unreachable!()
    }

    fn drop_quic(&self, flow: &InterceptFlow) -> bool {
        let name = match (&flow.host, flow.dst_ip) {
            (Some(host), _) => host.to_string(),
            (None, ip) => ip.map(|ip| ip.to_string()).unwrap_or_default(),
        };
        let drop = name == self.listed;
        lock(&self.asked).push((name, Instant::now()));
        drop
    }
}

#[derive(Debug, PartialEq)]
struct Seen {
    /// What each decision was asked about, and whether it waited out the sniffer.
    asked: Vec<(String, bool)>,
    dials: usize,
    flows: usize,
}

async fn send_to(listed: &'static str, sniffer: Dispatcher, rounds: &[&[Vec<u8>]]) -> Seen {
    let (tunnel, inner) = inner();
    let outbound = GateOutbound::arc(false, []);
    let _runtime = test_runtime_with_sniffer(&tunnel, &inner, outbound.clone(), sniffer);
    let blocker = Arc::new(Blocker {
        listed,
        asked: Mutex::default(),
    });
    tunnel.set_interceptor(blocker.clone());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let inbound = InboundInfo::new(InboundKind::Socks5);
    let mut asked = Vec::new();
    for round in rounds {
        let sent = Instant::now();
        for payload in *round {
            let flow = UdpFlow {
                inbound: &inbound,
                src: source(),
                conn: 0,
                dst: Address::Socket(SocketAddr::new(ADDRESS.parse().unwrap(), 443)),
                dscp: 0,
            };
            handle(&inner, flow, UdpPayload::Borrowed(payload), &reply);
        }
        sleep(QUIC_WAIT * 2).await;
        asked.extend(
            lock(&blocker.asked)
                .drain(..)
                .map(|(name, at)| (name, at - sent >= QUIC_WAIT)),
        );
    }
    Seen {
        asked,
        dials: outbound.dials.load(Ordering::SeqCst),
        flows: inner.nat.flows.len(),
    }
}

fn client_hello() -> Vec<Vec<u8>> {
    QUIC_NGINX[..2]
        .iter()
        .map(|packet| hex::decode(packet).unwrap())
        .collect()
}

fn blocked(name: &str, waited: bool) -> Seen {
    Seen {
        asked: vec![(name.to_string(), waited)],
        dials: 0,
        flows: 0,
    }
}

fn forwarded(name: &str, waited: bool) -> Seen {
    Seen {
        asked: vec![(name.to_string(), waited)],
        dials: 1,
        flows: 1,
    }
}

#[tokio::test(start_paused = true)]
async fn quic_to_an_unlisted_address_is_dropped_by_its_listed_server_name() {
    let hello = client_hello();
    let seen = send_to(SNI, quic_dispatcher(), &[&hello]).await;
    assert_eq!(seen, blocked(SNI, false));
}

#[tokio::test(start_paused = true)]
async fn a_dropped_quic_flow_is_sniffed_and_dropped_again_when_retransmitted() {
    let hello = client_hello();
    let seen = send_to(SNI, quic_dispatcher(), &[&hello, &hello]).await;
    assert_eq!(
        seen,
        Seen {
            asked: vec![(SNI.to_string(), false); 2],
            dials: 0,
            flows: 0,
        }
    );
}

#[tokio::test(start_paused = true)]
async fn quic_with_an_unlisted_server_name_is_forwarded() {
    let hello = client_hello();
    let seen = send_to("other.test", quic_dispatcher(), &[&hello]).await;
    assert_eq!(seen, forwarded(SNI, false));
}

#[tokio::test(start_paused = true)]
async fn a_failed_quic_sniff_leaves_the_decision_to_the_address() {
    let short_header = [vec![0x40; 32]];
    let seen = send_to(SNI, quic_dispatcher(), &[&short_header]).await;
    assert_eq!(seen, forwarded(ADDRESS, false));
    let seen = send_to(ADDRESS, quic_dispatcher(), &[&short_header]).await;
    assert_eq!(seen, blocked(ADDRESS, false));
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_quic_sniff_leaves_the_decision_to_the_address() {
    let partial = [client_hello().swap_remove(0)];
    let seen = send_to(SNI, quic_dispatcher(), &[&partial]).await;
    assert_eq!(seen, forwarded(ADDRESS, true));
    let seen = send_to(ADDRESS, quic_dispatcher(), &[&partial]).await;
    assert_eq!(seen, blocked(ADDRESS, true));
}

#[tokio::test(start_paused = true)]
async fn without_a_quic_sniffer_the_decision_is_by_the_address() {
    let first = [client_hello().swap_remove(0)];
    let off = || Dispatcher::new(DispatcherConfig::default());
    let seen = send_to(SNI, off(), &[&first]).await;
    assert_eq!(seen, forwarded(ADDRESS, false));
    let seen = send_to(ADDRESS, off(), &[&first]).await;
    assert_eq!(seen, blocked(ADDRESS, false));
}

#[tokio::test(start_paused = true)]
async fn without_a_quic_sniffer_blocked_flow_preserves_full_nat_table() {
    let (tunnel, inner) = inner();
    let outbound = GateOutbound::arc(false, []);
    let _runtime = test_runtime_with_sniffer(
        &tunnel,
        &inner,
        outbound.clone(),
        Dispatcher::new(DispatcherConfig::default()),
    );
    let blocker = Arc::new(Blocker {
        listed: ADDRESS,
        asked: Mutex::default(),
    });
    tunnel.set_interceptor(blocker.clone());

    let mut existing = Vec::with_capacity(MAX_FLOWS);
    for i in 0..MAX_FLOWS {
        let id = FlowId {
            src: SocketAddr::from(([10, 1, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: 0,
            dst: Address::Socket(SocketAddr::from(([198, 51, 100, 1], 443))),
        };
        let _ = inner.nat.get_or_create_flow(id.clone(), pending_flow);
        existing.push(id);
    }
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);

    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let inbound = InboundInfo::new(InboundKind::Socks5);
    let payload = client_hello().swap_remove(0);
    let sent = Instant::now();
    let blocked_flow = UdpFlow {
        inbound: &inbound,
        src: source(),
        conn: 0,
        dst: Address::Socket(SocketAddr::new(ADDRESS.parse().unwrap(), 443)),
        dscp: 0,
    };
    handle(&inner, blocked_flow, UdpPayload::Borrowed(&payload), &reply);
    sleep(QUIC_WAIT * 2).await;

    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
    for id in &existing {
        assert!(inner.nat.flows.contains_key(id));
    }
    assert_eq!(outbound.dials.load(Ordering::SeqCst), 0);
    let asked: Vec<_> = lock(&blocker.asked)
        .drain(..)
        .map(|(name, at)| (name, at - sent >= QUIC_WAIT))
        .collect();
    assert_eq!(asked.as_slice(), &[(ADDRESS.to_string(), false)]);
}

async fn assert_sniff_blocked_preserves_full_nat_table(payload: Vec<Vec<u8>>, waited: bool) {
    let (tunnel, inner) = inner();
    let outbound = GateOutbound::arc(false, []);
    let _runtime = test_runtime_with_sniffer(&tunnel, &inner, outbound.clone(), quic_dispatcher());
    let blocker = Arc::new(Blocker {
        listed: ADDRESS,
        asked: Mutex::default(),
    });
    tunnel.set_interceptor(blocker.clone());

    let mut existing = Vec::with_capacity(MAX_FLOWS);
    for i in 0..MAX_FLOWS {
        let id = FlowId {
            src: SocketAddr::from(([10, 2, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: 0,
            dst: Address::Socket(SocketAddr::from(([198, 51, 100, 1], 443))),
        };
        let _ = inner.nat.get_or_create_flow(id.clone(), pending_flow);
        existing.push(id);
    }
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);

    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let inbound = InboundInfo::new(InboundKind::Socks5);
    let sent = Instant::now();
    for chunk in &payload {
        let blocked_flow = UdpFlow {
            inbound: &inbound,
            src: source(),
            conn: 0,
            dst: Address::Socket(SocketAddr::new(ADDRESS.parse().unwrap(), 443)),
            dscp: 0,
        };
        handle(&inner, blocked_flow, UdpPayload::Borrowed(chunk), &reply);
    }
    sleep(QUIC_WAIT * 2).await;

    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
    for id in &existing {
        assert!(inner.nat.flows.contains_key(id));
    }
    assert_eq!(outbound.dials.load(Ordering::SeqCst), 0);
    let asked: Vec<(String, bool)> = lock(&blocker.asked)
        .drain(..)
        .map(|(name, at)| (name, at - sent >= QUIC_WAIT))
        .collect();
    assert_eq!(asked, vec![(ADDRESS.to_string(), waited)]);
}

#[tokio::test(start_paused = true)]
async fn with_a_quic_sniffer_failed_sniff_blocked_flow_preserves_full_nat_table() {
    assert_sniff_blocked_preserves_full_nat_table(vec![vec![0x40; 32]], false).await;
}

#[tokio::test(start_paused = true)]
async fn with_a_quic_sniffer_timed_out_sniff_blocked_flow_preserves_full_nat_table() {
    let partial = vec![client_hello().swap_remove(0)];
    assert_sniff_blocked_preserves_full_nat_table(partial, true).await;
}

#[tokio::test(start_paused = true)]
async fn concurrent_ordinary_admission_during_rejected_sniff_retire_preserves_all_live_flows() {
    let (tunnel, inner) = inner();
    let outbound = GateOutbound::arc(false, []);
    let _runtime = test_runtime_with_sniffer(&tunnel, &inner, outbound, quic_dispatcher());
    let blocker = Arc::new(Blocker {
        listed: ADDRESS,
        asked: Mutex::default(),
    });
    tunnel.set_interceptor(blocker);

    let mut existing = Vec::with_capacity(MAX_FLOWS - 1);
    for i in 0..(MAX_FLOWS - 1) {
        let id = FlowId {
            src: SocketAddr::from(([10, 3, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: 0,
            dst: Address::Socket(SocketAddr::from(([198, 51, 100, 1], 443))),
        };
        let _ = inner.nat.get_or_create_flow(id.clone(), pending_flow);
        existing.push(id);
    }
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS - 1);

    let pause = Arc::new(super::nat::RetirePause {
        paused: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    *lock(&inner.nat.before_rejected_retire) = Some(pause.clone());

    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let inbound = InboundInfo::new(InboundKind::Socks5);
    let short_header = vec![0x40; 32];
    let blocked_flow = UdpFlow {
        inbound: &inbound,
        src: source(),
        conn: 0,
        dst: Address::Socket(SocketAddr::new(ADDRESS.parse().unwrap(), 443)),
        dscp: 0,
    };
    handle(
        &inner,
        blocked_flow,
        UdpPayload::Borrowed(&short_header),
        &reply,
    );
    pause.paused.notified().await;

    let ordinary_id = FlowId {
        src: SocketAddr::from(([10, 4, 0, 1], 2000)),
        conn: 0,
        dst: Address::Socket(SocketAddr::from(([198, 51, 100, 2], 443))),
    };
    assert!(matches!(
        inner
            .nat
            .get_or_create_flow(ordinary_id.clone(), pending_flow),
        FlowSlot::Created(_)
    ));

    pause.resume.notify_one();
    tokio::task::yield_now().await;

    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
    assert!(inner.nat.flows.contains_key(&ordinary_id));
    for id in &existing {
        assert!(inner.nat.flows.contains_key(id));
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_pending_creation_and_ordinary_admission_maintain_max_flows() {
    let (_tunnel, inner) = inner();
    for i in 0..MAX_FLOWS {
        let id = FlowId {
            src: SocketAddr::from(([10, 5, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: 0,
            dst: Address::Socket(SocketAddr::from(([198, 51, 100, 1], 443))),
        };
        let _ = inner.nat.get_or_create_flow(id, pending_flow);
    }
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);

    let pending: Vec<(FlowId, Arc<Flow>)> = std::thread::scope(|s| {
        let nat = &inner.nat;
        let t_pending = s.spawn(move || {
            let mut created = Vec::new();
            for i in 0..64 {
                let id = FlowId {
                    src: SocketAddr::from(([10, 6, 0, i as u8], 3000)),
                    conn: 0,
                    dst: Address::Socket(SocketAddr::from(([198, 51, 100, 2], 443))),
                };
                if let Some(FlowSlot::Created(flow)) =
                    nat.get_or_create_pending_flow(id.clone(), pending_flow)
                {
                    created.push((id, flow));
                }
            }
            created
        });
        let t_ordinary = s.spawn(move || {
            for i in 0..64 {
                let id = FlowId {
                    src: SocketAddr::from(([10, 7, 0, i as u8], 4000)),
                    conn: 0,
                    dst: Address::Socket(SocketAddr::from(([198, 51, 100, 3], 443))),
                };
                let _ = nat.get_or_create_flow(id, pending_flow);
            }
        });
        t_ordinary.join().unwrap();
        t_pending.join().unwrap()
    });

    assert_eq!(
        pending.len(),
        64,
        "all 64 eligible pending flows must be admitted"
    );
    assert_eq!(
        inner.nat.flows.len(),
        MAX_FLOWS + pending.len(),
        "ordinary admissions must still evict up to MAX_FLOWS live flows"
    );
    for (id, flow) in &pending {
        let mut guard = SniffGuard::new(&inner.nat, Some(&**flow));
        inner.nat.retire_pending_flow(id, flow, &mut guard);
    }
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
    assert_eq!(inner.nat.pending_sniff_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn pending_sniff_capacity_ceiling_and_lifecycle_transitions() {
    let (_tunnel, inner) = inner();
    let oldest_live = FlowId {
        src: SocketAddr::from(([10, 12, 0, 0], 1000)),
        conn: 0,
        dst: Address::Socket(SocketAddr::from(([198, 51, 100, 10], 443))),
    };
    let _ = inner
        .nat
        .get_or_create_flow(oldest_live.clone(), || Flow::new(10, SniffState::Idle));
    for i in 1..MAX_FLOWS {
        let id = FlowId {
            src: SocketAddr::from(([10, 12, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: i as u64,
            dst: Address::Socket(SocketAddr::from(([198, 51, 100, 10], 443))),
        };
        let _ = inner
            .nat
            .get_or_create_flow(id, || Flow::new(20, SniffState::Idle));
    }
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);

    let pending_id = |n: usize| FlowId {
        src: SocketAddr::from(([10, 13, (n >> 8) as u8, (n & 0xff) as u8], 2000)),
        conn: n as u64,
        dst: Address::Socket(SocketAddr::from(([198, 51, 100, 11], 443))),
    };
    let mut pending = Vec::with_capacity(MAX_PENDING_SNIFF);
    for n in 0..MAX_PENDING_SNIFF {
        let tick = if n == 0 { 0 } else { 50 };
        let id = pending_id(n);
        let Some(FlowSlot::Created(flow)) = inner
            .nat
            .get_or_create_pending_flow(id.clone(), || Flow::new(tick, SniffState::Idle))
        else {
            panic!("pending entry {} must be admitted", n + 1);
        };
        pending.push((id, flow));
    }
    assert_eq!(inner.nat.pending_sniff_count(), MAX_PENDING_SNIFF);
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS + MAX_PENDING_SNIFF);

    assert!(
        inner
            .nat
            .get_or_create_pending_flow(pending_id(MAX_PENDING_SNIFF), || {
                Flow::new(50, SniffState::Idle)
            })
            .is_none(),
        "257th pending flow must be refused at MAX_PENDING_SNIFF"
    );
    assert_eq!(inner.nat.pending_sniff_count(), MAX_PENDING_SNIFF);
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS + MAX_PENDING_SNIFF);
    assert!(inner.nat.flows.contains_key(&oldest_live));

    let dup = inner
        .nat
        .get_or_create_pending_flow(pending[0].0.clone(), || Flow::new(50, SniffState::Idle));
    assert!(
        matches!(dup, Some(FlowSlot::Existing(ref existing)) if Arc::ptr_eq(existing, &pending[0].1))
    );
    assert_eq!(inner.nat.pending_sniff_count(), MAX_PENDING_SNIFF);

    let expired = inner.nat.expire_idle_flows(60, 60);
    assert_eq!(expired.len(), 1);
    pending.remove(0);
    assert_eq!(inner.nat.pending_sniff_count(), MAX_PENDING_SNIFF - 1);

    let replacement_id = pending_id(MAX_PENDING_SNIFF);
    let Some(FlowSlot::Created(replacement_flow)) = inner
        .nat
        .get_or_create_pending_flow(replacement_id.clone(), || Flow::new(50, SniffState::Idle))
    else {
        panic!("one pending admission must succeed after one pending expiry");
    };
    pending.push((replacement_id, replacement_flow));
    assert_eq!(inner.nat.pending_sniff_count(), MAX_PENDING_SNIFF);
    assert!(
        inner
            .nat
            .get_or_create_pending_flow(pending_id(MAX_PENDING_SNIFF + 1), || {
                Flow::new(50, SniffState::Idle)
            })
            .is_none()
    );

    let (rejected_id, rejected_flow) = pending.pop().unwrap();
    {
        let mut guard = SniffGuard::new(&inner.nat, Some(&*rejected_flow));
        inner
            .nat
            .retire_pending_flow(&rejected_id, &rejected_flow, &mut guard);
    }
    assert_eq!(inner.nat.pending_sniff_count(), MAX_PENDING_SNIFF - 1);

    let (admitted_id, admitted_flow) = pending.pop().unwrap();
    {
        let mut guard = SniffGuard::new(&inner.nat, Some(&*admitted_flow));
        assert!(
            inner
                .nat
                .admit_sniffed(&admitted_id, &admitted_flow, &mut guard)
        );
    }
    assert_eq!(inner.nat.pending_sniff_count(), MAX_PENDING_SNIFF - 2);
    assert!(inner.nat.flows.contains_key(&admitted_id));
    assert!(
        !inner.nat.flows.contains_key(&oldest_live),
        "accepting a pending flow into a full live table must retire one eligible live victim"
    );
    assert_eq!(
        inner.nat.flows.len(),
        MAX_FLOWS + inner.nat.pending_sniff_count()
    );

    for (id, flow) in &pending {
        let mut guard = SniffGuard::new(&inner.nat, Some(&**flow));
        inner.nat.retire_pending_flow(id, flow, &mut guard);
    }
    assert_eq!(inner.nat.pending_sniff_count(), 0);
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
}

#[tokio::test(start_paused = true)]
async fn expiring_pending_flow_releases_sniff_count_before_ordinary_admission() {
    let (_tunnel, inner) = inner();
    for i in 0..MAX_FLOWS {
        let id = FlowId {
            src: SocketAddr::from(([10, 8, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: 0,
            dst: Address::Socket(SocketAddr::from(([198, 51, 100, 4], 443))),
        };
        let _ = inner
            .nat
            .get_or_create_flow(id, || Flow::new(1, SniffState::Idle));
    }

    let pending_id = FlowId {
        src: SocketAddr::from(([10, 9, 0, 1], 2000)),
        conn: 0,
        dst: Address::Socket(SocketAddr::from(([198, 51, 100, 5], 443))),
    };
    let FlowSlot::Created(flow) = inner
        .nat
        .get_or_create_pending_flow(pending_id.clone(), pending_flow)
        .expect("pending flow")
    else {
        panic!("expected new pending flow");
    };
    let mut guard = SniffGuard::new(&inner.nat, Some(&*flow));
    assert_eq!(inner.nat.pending_sniff_count(), 1);
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS + 1);

    let expired = inner.nat.expire_idle_flows(60, 60);
    assert_eq!(expired.len(), 1);
    assert_eq!(inner.nat.pending_sniff_count(), 0);
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);

    let ordinary_id = FlowId {
        src: SocketAddr::from(([10, 9, 0, 2], 2001)),
        conn: 0,
        dst: Address::Socket(SocketAddr::from(([198, 51, 100, 6], 443))),
    };
    let _ = inner
        .nat
        .get_or_create_flow(ordinary_id.clone(), pending_flow);
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
    assert!(inner.nat.flows.contains_key(&ordinary_id));

    inner
        .nat
        .retire_pending_flow(&pending_id, &flow, &mut guard);
    drop(guard);
    assert_eq!(inner.nat.pending_sniff_count(), 0);
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
}

#[tokio::test(start_paused = true)]
async fn failed_pending_admission_stops_establishment_without_creating_session() {
    let (_tunnel, inner) = inner();
    let pending_id = FlowId {
        src: SocketAddr::from(([10, 10, 0, 1], 2002)),
        conn: 0,
        dst: Address::Socket(SocketAddr::from(([198, 51, 100, 7], 443))),
    };
    let FlowSlot::Created(flow) = inner
        .nat
        .get_or_create_pending_flow(pending_id.clone(), pending_flow)
        .expect("pending flow")
    else {
        panic!("expected new pending flow");
    };
    let mut guard = SniffGuard::new(&inner.nat, Some(&*flow));
    assert_eq!(inner.nat.expire_idle_flows(60, 60).len(), 1);
    assert!(!inner.nat.admit_sniffed(&pending_id, &flow, &mut guard));
    assert_eq!(inner.nat.pending_sniff_count(), 0);
    assert!(inner.nat.slots.is_empty());
}

#[tokio::test(start_paused = true)]
async fn post_sniff_missing_fake_ip_retires_without_evicting_full_nat_table() {
    let (tunnel, inner) = inner();
    let outbound = GateOutbound::arc(false, []);
    let mut profile = concord_config::Profile::rejected_empty();
    profile.dns.enable = true;
    profile.dns.enhanced_mode = concord_config::dns::EnhancedMode::FakeIp;
    profile.dns.fake_ip_range = concord_config::net::IpCidr::parse("198.18.0.1/16");
    let runtime = test_runtime_with_profile(
        &tunnel,
        &inner,
        outbound.clone(),
        quic_dispatcher(),
        profile,
    );
    let fake_ip = runtime
        .dns
        .fake_ip_pools()
        .next()
        .expect("fake-ip pool")
        .1
        .lookup("stale-quic.example")
        .expect("allocated fake ip");

    let mut existing = Vec::with_capacity(MAX_FLOWS);
    for i in 0..MAX_FLOWS {
        let id = FlowId {
            src: SocketAddr::from(([10, 11, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: 0,
            dst: Address::Socket(SocketAddr::from(([198, 51, 100, 8], 443))),
        };
        let _ = inner
            .nat
            .get_or_create_flow(id.clone(), || Flow::new(1, SniffState::Idle));
        existing.push(id);
    }

    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let inbound = InboundInfo::new(InboundKind::Socks5);
    let partial = client_hello().swap_remove(0);
    let flow = UdpFlow {
        inbound: &inbound,
        src: source(),
        conn: 0,
        dst: Address::Socket(SocketAddr::new(fake_ip, 443)),
        dscp: 0,
    };
    handle(&inner, flow, UdpPayload::Borrowed(&partial), &reply);
    assert_eq!(inner.nat.pending_sniff_count(), 1);

    runtime.dns.flush_fake_ip();
    sleep(QUIC_WAIT * 2).await;

    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
    assert_eq!(inner.nat.pending_sniff_count(), 0);
    assert_eq!(outbound.dials.load(Ordering::SeqCst), 0);
    assert!(inner.nat.slots.is_empty());
    for id in &existing {
        assert!(inner.nat.flows.contains_key(id));
    }
}

#[tokio::test(start_paused = true)]
async fn establish_skips_connect_when_pending_flow_replaced_before_admission() {
    let (tunnel, inner) = inner();
    let outbound = GateOutbound::arc(false, []);
    let _runtime = test_runtime_with_sniffer(&tunnel, &inner, outbound.clone(), quic_dispatcher());

    let mut existing = Vec::with_capacity(MAX_FLOWS - 1);
    for i in 0..(MAX_FLOWS - 1) {
        let id = FlowId {
            src: SocketAddr::from(([10, 12, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: 0,
            dst: Address::Socket(SocketAddr::from(([198, 51, 100, 9], 443))),
        };
        let _ = inner
            .nat
            .get_or_create_flow(id.clone(), || Flow::new(1, SniffState::Idle));
        existing.push(id);
    }
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS - 1);

    let pause = Arc::new(super::nat::RetirePause {
        paused: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    *lock(&inner.nat.before_pending_admit) = Some(pause.clone());

    let dst = Address::Socket(SocketAddr::new(ADDRESS.parse().unwrap(), 443));
    let target_id = FlowId {
        src: source(),
        conn: 0,
        dst: dst.clone(),
    };
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let inbound = InboundInfo::new(InboundKind::Socks5);
    for payload in client_hello() {
        let udp = UdpFlow {
            inbound: &inbound,
            src: source(),
            conn: 0,
            dst: dst.clone(),
            dscp: 0,
        };
        handle(&inner, udp, UdpPayload::Borrowed(&payload), &reply);
    }
    pause.paused.notified().await;

    // Expire the pending flow and install a replacement flow at the same FlowId.
    let expired = inner.nat.expire_idle_flows(60, 60);
    assert_eq!(expired.len(), 1);
    assert_eq!(inner.nat.pending_sniff_count(), 0);
    let FlowSlot::Created(replacement) = inner
        .nat
        .get_or_create_flow(target_id.clone(), || Flow::new(1, SniffState::Idle))
    else {
        panic!("expected replacement flow to be created");
    };
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);

    pause.resume.notify_one();
    sleep(Duration::from_millis(50)).await;

    assert_eq!(outbound.dials.load(Ordering::SeqCst), 0);
    assert!(inner.nat.slots.is_empty());
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
    assert_eq!(inner.nat.pending_sniff_count(), 0);
    for id in &existing {
        assert!(inner.nat.flows.contains_key(id));
    }
    let current = inner
        .nat
        .flows
        .get(&target_id)
        .expect("replacement flow must stay in NAT table");
    assert!(Arc::ptr_eq(&*current, &replacement));
}
