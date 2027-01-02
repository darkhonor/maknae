//! The component socket (#772): a person's rootless launch helper holds it open as its standing
//! session (#875). It is sent its stop state first, each change after, and a beat each
//! `CONTROL_POLL_EVERY`, and its acks come back.

use std::sync::Arc;
use std::time::Duration;

use maknae_launch_gate::throttle::{self, PerUid};
use maknae_proto::component::{ComponentReply, ComponentUp};
use maknae_proto::desired::{Resource, State};
use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::OwnedSemaphorePermit;

use crate::desired::graphs::{replaced, Sending};
use crate::desired::link::{next_part, Exchange, HelperSeat, Links, Listing};
use crate::desired::{Acked, Component};

pub(crate) const HELPER_DOMAIN: &str = "maknae_launch_user_t";
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);
/// How long a helper's connection may sit with nothing from it before it is closed.
pub(crate) const IDLE: Duration = Duration::from_secs(60);

/// `context` is the peer's SELinux context, `None` where SELinux is off. Only a non-root peer
/// is admitted, and with SELinux on only one in a person's helper domain. The peer is its uid.
pub(crate) fn admit(uid: u32, context: std::io::Result<Option<String>>) -> Result<u32, String> {
    let context = context.map_err(|e| format!("its SELinux context cannot be read: {e}"))?;
    let refused = || format!("uid {uid} in {context:?} is not a person's launch helper");
    if uid == 0 {
        return Err(refused());
    }
    match &context {
        None => Ok(uid),
        Some(c) if c.split(':').nth(2) == Some(HELPER_DOMAIN) => Ok(uid),
        Some(_) => Err(refused()),
    }
}

#[derive(Default)]
pub(crate) struct ComponentChannel {
    refused: PerUid,
}

impl ComponentChannel {
    /// Counts `uid`'s refusal and returns its journal line at each power of `uid`'s count.
    pub(crate) fn count_refused(&self, uid: u32, why: &str) -> Option<String> {
        let tally = self.refused.count(Some(uid))?;
        let line = throttle::line(tally, "peers refused", Some(uid));
        Some(format!("maknaed: component: {line}; the latest: {why}"))
    }
}

/// The connection's peer: its uid, and its SELinux context or `None` where SELinux is off.
pub(crate) type PeerOf = Arc<
    dyn Fn(&UnixStream) -> std::io::Result<(u32, std::io::Result<Option<String>>)> + Send + Sync,
>;

pub(crate) fn peer_of_socket() -> PeerOf {
    Arc::new(|stream| {
        let uid = maknae_io::peercred::capture(stream)?.uid;
        Ok((uid, maknae_io::peer_identity::peer_security_context(stream)))
    })
}

/// How long a connection may sit between frames, and how long one frame may take.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    pub(crate) idle: Duration,
    pub(crate) io: Duration,
}

async fn read_up<R: AsyncRead + Unpin>(stream: &mut R, bounds: Bounds) -> Option<ComponentUp> {
    let mut prefix = [0u8; 4];
    tokio::time::timeout(bounds.idle, stream.read_exact(&mut prefix))
        .await
        .ok()?
        .ok()?;
    let len = frame_len::<ComponentUp>(prefix).ok()?;
    let mut frame = vec![0u8; 4 + len];
    frame[..4].copy_from_slice(&prefix);
    tokio::time::timeout(bounds.io, stream.read_exact(&mut frame[4..]))
        .await
        .ok()?
        .ok()?;
    decode_frame::<ComponentUp>(&frame).ok()
}

async fn read_one<R: AsyncRead + Unpin>(mut r: R, bounds: Bounds) -> (R, Option<ComponentUp>) {
    let up = read_up(&mut r, bounds).await;
    (r, up)
}

async fn write_reply<W: AsyncWrite + Unpin>(
    stream: &mut W,
    reply: &ComponentReply,
    bound: Duration,
) -> Option<()> {
    let frame = encode_frame(reply).ok()?;
    tokio::time::timeout(bound, stream.write_all(&frame))
        .await
        .ok()?
        .ok()
}

/// One connection: closed unread unless its peer is admitted, then seated as its uid's
/// standing session, which lets `permit` go, until it closes, is idle past `bounds.idle`,
/// sends a malformed frame or a refused ack, or a newer connection of its uid displaces it.
pub(crate) async fn serve_connection(
    stream: UnixStream,
    channel: &ComponentChannel,
    peer_of: &PeerOf,
    bounds: Bounds,
    links: &Links,
    permit: Option<OwnedSemaphorePermit>,
) {
    let Ok((uid, context)) = peer_of(&stream) else {
        return;
    };
    let peer = match admit(uid, context) {
        Ok(peer) => peer,
        Err(why) => {
            if let Some(line) = channel.count_refused(uid, &why) {
                eprintln!("{line}");
            }
            return;
        }
    };
    let seat = links.seat(peer);
    drop(permit);
    serve_seated(stream, peer, bounds, links, &seat).await;
    links.unseat(peer, seat.id);
}

async fn serve_seated(
    stream: UnixStream,
    peer: u32,
    bounds: Bounds,
    links: &Links,
    seat: &HelperSeat,
) {
    let c = Component::PersonHelper(peer);
    let desired = links.desired();
    let mut exchange = Exchange::new(c.clone(), links.notes().clone());
    let Some(mut states) = desired.member(&c) else {
        return;
    };
    let crl = links.crl();
    let mut lists = crl.changed();
    let mut listing = Listing::of(crl, &mut lists);
    let mut state = Arc::clone(&states.borrow_and_update());
    let (r, mut w) = stream.into_split();
    let reply = ComponentReply::State((*state).clone());
    if write_reply(&mut w, &reply, bounds.io).await.is_none() {
        return;
    }
    let graphs = desired.graphs();
    let mut sending = Sending::of(graphs, &c, seat.graph);
    let mut wanted = graphs.wanted(&c);
    let now = wanted.as_mut().and_then(|w| w.borrow_and_update().clone());
    if let Some(line) = sending.want(now) {
        crate::run::journal(line);
    }
    let beat = |state: &State<Resource>, graph| ComponentReply::Beat {
        epoch: state.epoch,
        generation: state.generation,
        graph,
    };
    if sending.named().is_some()
        && write_reply(&mut w, &beat(&state, sending.named()), bounds.io)
            .await
            .is_none()
    {
        return;
    }
    let reading = read_one(r, bounds);
    tokio::pin!(reading);
    let mut pending = None;
    let mut resend = false;
    let every = maknae_proto::CONTROL_POLL_EVERY;
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if states.has_changed().unwrap_or(false) {
            state = Arc::clone(&states.borrow_and_update());
            pending = Some(Arc::clone(&state));
            resend = false;
        }
        if let Some(s) = pending.take() {
            let reply = ComponentReply::State((*s).clone());
            if write_reply(&mut w, &reply, bounds.io).await.is_none() {
                break;
            }
        }
        tokio::select! {
            biased;
            () = seat.displaced.notified() => break,
            (r, up) = &mut reading => {
                match up {
                    Some(ComponentUp::Ack(ack)) => match exchange.ack(desired, &ack) {
                        Acked::Resend => resend = true,
                        Acked::Refused => break,
                        Acked::Retired(_) | Acked::Passed { .. } | Acked::Kept => {}
                    },
                    Some(ComponentUp::Graph(report)) => {
                        if let Some(line) = sending.reported(report) {
                            crate::run::journal(line);
                        }
                    }
                    None => break,
                }
                reading.set(read_one(r, bounds));
            }
            changed = states.changed() => {
                if changed.is_err() {
                    break;
                }
                state = Arc::clone(&states.borrow_and_update());
                pending = Some(Arc::clone(&state));
                resend = false;
            }
            built = replaced(&mut wanted) => {
                if let Some(line) = sending.want(built) {
                    crate::run::journal(line);
                }
                let reply = beat(&state, sending.named());
                if write_reply(&mut w, &reply, bounds.io).await.is_none() {
                    break;
                }
            }
            _ = ticks.tick() => {
                if std::mem::take(&mut resend) {
                    pending = Some(Arc::clone(&state));
                } else {
                    let reply = beat(&state, sending.named());
                    if write_reply(&mut w, &reply, bounds.io).await.is_none() {
                        break;
                    }
                }
            }
            Ok(()) = lists.changed() => listing = Listing::of(crl, &mut lists),
            () = std::future::ready(()), if listing.is_some() => {
                if let Some(part) = next_part(&mut listing) {
                    let reply = ComponentReply::CrlPart(part);
                    if write_reply(&mut w, &reply, bounds.io).await.is_none() {
                        break;
                    }
                }
            }
            part = sending.part() => {
                let reply = ComponentReply::GraphPart(part);
                if write_reply(&mut w, &reply, bounds.io).await.is_none() {
                    break;
                }
            }
        }
    }
}

/// Serves `listener` until the task is aborted, at most `capacity` connections at once before
/// they are seated.
pub(crate) async fn serve_component(
    listener: tokio::net::UnixListener,
    channel: Arc<ComponentChannel>,
    peer_of: PeerOf,
    bounds: Bounds,
    capacity: usize,
    links: Arc<Links>,
) {
    let permits = Arc::new(tokio::sync::Semaphore::new(capacity));
    loop {
        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_BACKOFF).await;
            continue;
        };
        let (channel, peer_of, links) = (
            Arc::clone(&channel),
            Arc::clone(&peer_of),
            Arc::clone(&links),
        );
        tokio::spawn(async move {
            serve_connection(stream, &channel, &peer_of, bounds, &links, Some(permit)).await;
        });
    }
}

pub(crate) fn not_bound(path: &std::path::Path, why: &str) -> String {
    format!(
        "maknaed: the component socket {:?} is not bound: {why}; launch helpers are not sent their stop state",
        path
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired::graphs::Built;
    use crate::desired::{control_for_test, ControlForTest};
    use maknae_proto::component::person_graph_name;
    use maknae_proto::desired::{CrlPart, GraphVersion};
    use maknae_vault::graph_sig::{check_graph, SignedGraph};
    use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};

    fn nobody() -> u32 {
        nix::unistd::User::from_name("nobody")
            .unwrap()
            .expect("the nobody account exists on every supported host")
            .uid
            .as_raw()
    }

    /// Links over no dials, with a fresh empty control store and a view enrolling no one.
    fn links() -> Arc<Links> {
        links_over(crate::desired::Desired::in_memory(7).unwrap())
    }

    fn links_over(desired: Arc<crate::desired::Desired>) -> Arc<Links> {
        links_with(desired, maknae_vault::Crl::none())
    }

    fn links_with(
        desired: Arc<crate::desired::Desired>,
        crl: Arc<maknae_vault::Crl>,
    ) -> Arc<Links> {
        Arc::new(Links::new(
            desired,
            Arc::new(crate::task::TaskStore::new()),
            Arc::new(crate::enrollment::FixedEnrollment(Default::default())),
            Arc::new(crate::desired::link::Fixed(Default::default())),
            crate::desired::status::Notes::channel().0,
            crl,
        ))
    }

    #[tokio::test]
    async fn a_persons_helper_is_sent_its_state_then_the_list_in_parts() {
        let serials: Vec<[u8; 20]> = (0u16..600)
            .map(|n| {
                let mut s = [0x40; 20];
                s[18..].copy_from_slice(&n.to_be_bytes());
                s
            })
            .collect();
        let der = maknae_vault::encode_list(serials.iter().map(|s| s.as_slice()));
        let crl = maknae_vault::Crl::none();
        crl.install(&der).unwrap();
        let f = Fixture {
            channel: ComponentChannel::default(),
            links: links_with(crate::desired::Desired::in_memory(7).unwrap(), crl),
        };
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let reading = async move {
            let mut replies = Vec::new();
            loop {
                let mut prefix = [0u8; 4];
                ours.read_exact(&mut prefix).await.unwrap();
                let len = frame_len::<ComponentReply>(prefix).unwrap();
                let mut frame = prefix.to_vec();
                frame.resize(4 + len, 0);
                ours.read_exact(&mut frame[4..]).await.unwrap();
                let reply = decode_frame::<ComponentReply>(&frame).unwrap();
                let last = matches!(&reply, ComponentReply::CrlPart(p) if p.last);
                replies.push(reply);
                if last {
                    return replies;
                }
            }
        };
        let helper = as_helper(nobody());
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let (replies, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(reading, serving)
        })
        .await
        .expect("the list is read and the closed connection ends");
        let Some((ComponentReply::State(_), parts)) = replies.split_first() else {
            panic!("its state first: {replies:?}");
        };
        let mut whole = Vec::new();
        for (i, reply) in parts.iter().enumerate() {
            let ComponentReply::CrlPart(part) = reply else {
                panic!("only the list's parts after the state: {reply:?}");
            };
            assert_eq!(part.index as usize, i);
            whole.extend_from_slice(&part.bytes.0);
        }
        assert!(parts.len() > 1);
        assert_eq!(whole, der);
    }

    struct Fixture {
        channel: ComponentChannel,
        links: Arc<Links>,
    }

    fn fixture() -> Fixture {
        Fixture {
            channel: ComponentChannel::default(),
            links: links(),
        }
    }

    #[test]
    fn admission_takes_only_a_persons_helper_at_its_own_uid() {
        assert_eq!(admit(1001, Ok(None)), Ok(1001));
        let ctx = |t: &str| Ok(Some(format!("system_u:system_r:{t}:s0")));
        assert_eq!(admit(1001, ctx("maknae_launch_user_t")), Ok(1001));
        assert_eq!(HELPER_DOMAIN, "maknae_launch_user_t");
        let why = admit(0, Ok(None)).unwrap_err();
        assert!(why.contains("uid 0"), "{why}");
    }

    #[test]
    fn a_peer_in_the_wrong_selinux_domain_is_refused() {
        let ctx = |t: &str| Ok(Some(format!("system_u:system_r:{t}:s0")));
        for (uid, t) in [
            (0, "maknae_tool_run_people_t"),
            (0, "maknae_launch_user_t"),
            (0, "unconfined_t"),
            (1001, "maknae_launch_t"),
            (1001, "maknae_tool_run_agents_t"),
            (1001, "maknae_tool_t"),
            (1001, "unconfined_t"),
        ] {
            let why = admit(uid, ctx(t)).unwrap_err();
            assert!(why.contains(t), "{why}");
        }
        assert!(admit(1001, Ok(Some("maknae_launch_t".into()))).is_err());
        let why = admit(0, Err(std::io::Error::other("sentinel-848-peersec"))).unwrap_err();
        assert!(why.contains("sentinel-848-peersec"), "{why}");
    }

    #[tokio::test]
    async fn a_peer_refused_admission_is_sent_nothing_and_never_seated() {
        let f = fixture();
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let peer_of: PeerOf =
            Arc::new(|_| Ok((0, Ok(Some("system_u:system_r:maknae_tool_t:s0".to_owned())))));
        up(&mut ours, &ack_of(&f.links, 0)).await;
        serve_connection(theirs, &f.channel, &peer_of, bounds(), &f.links, None).await;
        assert!(drained(&mut ours).await.is_empty());
        assert!(f.links.desired().held().is_empty());
    }

    #[tokio::test]
    async fn the_socket_peer_is_this_process() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let (uid, context) = peer_of_socket()(&ours).unwrap();
        assert_eq!(uid, nix::unistd::geteuid().as_raw());
        assert_eq!(
            context.unwrap(),
            maknae_io::peer_identity::peer_security_context(&ours).unwrap()
        );
    }

    #[test]
    fn a_refused_peer_is_journalled_at_each_power_of_its_uids_count() {
        let f = fixture();
        let lines: Vec<Option<String>> =
            (0..4).map(|_| f.channel.count_refused(7, "why")).collect();
        let line = |n: u64| {
            Some(format!(
                "maknaed: component: {n} peers refused from uid 7; the latest: why"
            ))
        };
        assert_eq!(lines, [line(1), line(2), None, line(4)]);
        assert_eq!(
            f.channel.count_refused(8, "other").as_deref(),
            Some("maknaed: component: 1 peers refused from uid 8; the latest: other")
        );
    }

    fn bounds() -> Bounds {
        Bounds {
            idle: Duration::from_secs(5),
            io: Duration::from_secs(5),
        }
    }

    fn as_helper(uid: u32) -> PeerOf {
        Arc::new(move |_| Ok((uid, Ok(None))))
    }

    /// Every byte until the peer closed; a close with our bytes unread resets on Linux.
    async fn drained(ours: &mut UnixStream) -> Vec<u8> {
        let mut out = Vec::new();
        match ours.read_to_end(&mut out).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("{e}"),
        }
        out
    }

    async fn every_reply(ours: &mut UnixStream) -> Vec<ComponentReply> {
        let out = drained(ours).await;
        let mut got = Vec::new();
        let mut at = 0;
        while at < out.len() {
            let len = frame_len::<ComponentReply>(out[at..at + 4].try_into().unwrap()).unwrap();
            got.push(decode_frame::<ComponentReply>(&out[at..at + 4 + len]).unwrap());
            at += 4 + len;
        }
        got
    }

    #[tokio::test]
    async fn a_malformed_or_idle_connection_is_closed() {
        let f = fixture();
        let helper = as_helper(nobody());
        for (sent, idle) in [
            (&[0u8, 0, 0xff, 0xff][..], IDLE),
            (&[][..], Duration::from_millis(50)),
        ] {
            let bounds = Bounds {
                idle,
                io: Duration::from_secs(5),
            };
            let (mut ours, theirs) = UnixStream::pair().unwrap();
            ours.write_all(sent).await.unwrap();
            tokio::time::timeout(
                Duration::from_secs(2),
                serve_connection(theirs, &f.channel, &helper, bounds, &f.links, None),
            )
            .await
            .expect("the connection is closed");
            assert!(
                matches!(every_reply(&mut ours).await[..], [ComponentReply::State(_)]),
                "sent its state and no more"
            );
        }
    }

    fn ack_of(links: &Links, generation: u64) -> ComponentUp {
        ComponentUp::Ack(maknae_proto::desired::Ack {
            epoch: links.desired().epoch(),
            received: generation,
            applied: maknae_proto::desired::Applied::Through(generation),
        })
    }

    #[tokio::test]
    async fn a_graph_report_leaves_the_session_open() {
        let f = fixture();
        let helper = as_helper(nobody());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            up(&mut ours, &ComponentUp::Graph(Default::default())).await;
            site(&f.links);
            assert_eq!(state_of(&mut ours).await.generation, 1);
            ours.shutdown().await.unwrap();
        };
        tokio::join!(serving, client);
    }

    const KEY: maknae_crypto::plane_key::PlaneKey = maknae_crypto::plane_key::PlaneKey::MlDsa87;

    /// `uid`'s person graph, whose endpoint alone is `len` bytes, wanted of its helper, and the
    /// CA whose kernel leaf signs it.
    fn person_wanting(links: &Links, uid: u32, len: usize) -> (TestCa, GraphVersion) {
        let ca = TestCa::new(KEY);
        let kernel = ca.kernel(KEY, None);
        let graphs = links.desired().graphs();
        graphs.sign_with(Arc::new(move || Some(kernel.clone())));
        let built = Built::of(
            maknae_graph::component::encode(&maknae_graph::component::ComponentGraph {
                component: person_graph_name(uid),
                host: TRUST_DOMAIN.into(),
                policy: [1; 48],
                providers: vec![maknae_graph::component::Provider {
                    name: "openai".into(),
                    endpoint: format!("https://api.example.test/{}", "a".repeat(len)),
                }],
                tools: Vec::new(),
            })
            .unwrap(),
        );
        let v = built.version;
        graphs.publish(&Component::PersonHelper(uid), Some(built));
        (ca, v)
    }

    fn checked(ca: &TestCa, whole: &[u8], uid: u32) -> SignedGraph {
        let signed = SignedGraph::from_wire(whole).unwrap();
        check_graph(
            &ca.trust(),
            TRUST_DOMAIN,
            &person_graph_name(uid),
            &signed,
            maknae_io::now_since_epoch().unwrap(),
        )
        .unwrap();
        signed
    }

    fn graph_part(reply: ComponentReply) -> CrlPart {
        match reply {
            ComponentReply::GraphPart(part) => part,
            other => panic!("{other:?} where a graph part was due"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_persons_helper_is_named_its_version_then_sent_its_graph() {
        let f = fixture();
        let uid = nobody();
        let (ca, v) = person_wanting(&f.links, uid, 10_000);
        let helper = as_helper(uid);
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let client = async {
            let state = state_of(&mut ours).await;
            assert_eq!(
                reply(&mut ours).await,
                ComponentReply::Beat {
                    epoch: state.epoch,
                    generation: state.generation,
                    graph: Some(v),
                }
            );
            let mut whole = Vec::new();
            for index in 0.. {
                let part = graph_part(reply(&mut ours).await);
                assert_eq!(part.index, index);
                whole.extend_from_slice(&part.bytes.0);
                if part.last {
                    break;
                }
            }
            assert_eq!(GraphVersion::from(checked(&ca, &whole, uid).version()), v);
            ours.shutdown().await.unwrap();
        };
        tokio::join!(serving, client);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_for_a_person_goes_out_before_the_next_graph_part() {
        use nix::sys::socket::{setsockopt, sockopt};
        let f = fixture();
        let uid = nobody();
        let (ca, v) = person_wanting(&f.links, uid, 100_000);
        let helper = as_helper(uid);
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        setsockopt(&theirs, sockopt::SndBuf, &4096).unwrap();
        setsockopt(&ours, sockopt::RcvBuf, &4096).unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let client = async {
            state_of(&mut ours).await;
            assert!(matches!(
                reply(&mut ours).await,
                ComponentReply::Beat { graph: Some(n), .. } if n == v
            ));
            let first = graph_part(reply(&mut ours).await);
            assert_eq!(first.index, 0);
            site(&f.links);
            let mut whole = first.bytes.0.to_vec();
            let mut last = first.index;
            let mut stopped_before = None;
            loop {
                match reply(&mut ours).await {
                    ComponentReply::GraphPart(part) => {
                        assert_eq!(part.index, last + 1);
                        last = part.index;
                        whole.extend_from_slice(&part.bytes.0);
                        if part.last {
                            break;
                        }
                    }
                    ComponentReply::State(s) => {
                        assert_eq!(s.stopped, vec![maknae_proto::desired::Resource::Site]);
                        stopped_before = Some(last + 1);
                    }
                    other => panic!("{other:?} where a part or the stop was due"),
                }
            }
            let before = stopped_before.expect("the stop was sent");
            assert!(
                before <= last,
                "the stop went out before part {before} of {last}"
            );
            checked(&ca, &whole, uid);
            ours.shutdown().await.unwrap();
        };
        tokio::join!(serving, client);
    }

    /// A helper's stop state that takes every state it is given.
    struct Takes;

    impl maknae_vault::standing::Apply for Takes {
        fn apply(
            &self,
            _: State<Resource>,
        ) -> maknae_vault::standing::BoxFuture<'_, Result<(), maknae_proto::desired::ApplyFailure>>
        {
            Box::pin(async { Ok(()) })
        }

        fn settled(&self) -> bool {
            true
        }

        fn stop_everything(&self) -> maknae_vault::standing::BoxFuture<'_, ()> {
            Box::pin(async {})
        }

        fn running(&self) -> Vec<maknae_proto::desired::TaskRun> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn a_persons_real_helper_holds_its_graph_and_status_says_current() {
        let f = fixture();
        let uid = nobody();
        let (ca, v) = person_wanting(&f.links, uid, 10_000);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let _serving = maknae_launch_gate::AbortOnDrop::spawn(serve_component(
            listener,
            Arc::new(f.channel),
            as_helper(uid),
            bounds(),
            4,
            Arc::clone(&f.links),
        ));
        let name = person_graph_name(uid);
        let graph = maknae_vault::graph_hold::GraphHold::new(ca.trust(), TRUST_DOMAIN, &name);
        let _helper = maknae_launch_gate::report::Standing::connect(
            path,
            Arc::new(|line: &str| panic!("the helper said: {line}")),
            Arc::new(Takes),
            maknae_vault::Crl::none(),
            Arc::clone(&graph),
            maknae_launch_gate::report::served_by(maknae_io::effective_uid()),
        );
        let lines = || f.links.desired().control_view();
        tokio::time::timeout(Duration::from_secs(20), async {
            while graph.valid().is_none()
                || lines().last().map(String::as_str) != Some("graph_people=1/1")
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{:?} {:?}", graph.report(), lines()));
        assert_eq!(graph.valid().map(|g| g.component.clone()), Some(name));
        assert_eq!(graph.report().applied, Some(v));
        assert_eq!(
            lines(),
            [
                "members=0",
                "lost=0",
                "kernel_channel=ok",
                "graph_people=1/1"
            ]
        );
    }

    #[tokio::test]
    async fn an_ack_far_ahead_of_the_state_ends_the_session() {
        let f = fixture();
        let helper = as_helper(nobody());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            up(&mut ours, &ack_of(&f.links, u64::MAX)).await;
            tokio::time::timeout(Duration::from_secs(2), drained(&mut ours))
                .await
                .expect("the session ends with the client still open");
        };
        tokio::join!(serving, client);
    }

    async fn reply(ours: &mut UnixStream) -> ComponentReply {
        let read = async {
            let mut prefix = [0u8; 4];
            ours.read_exact(&mut prefix).await.unwrap();
            let len = frame_len::<ComponentReply>(prefix).unwrap();
            let mut frame = vec![0u8; 4 + len];
            frame[..4].copy_from_slice(&prefix);
            ours.read_exact(&mut frame[4..]).await.unwrap();
            decode_frame::<ComponentReply>(&frame).unwrap()
        };
        tokio::time::timeout(Duration::from_secs(20), read)
            .await
            .expect("a reply in time")
    }

    async fn state_of(
        ours: &mut UnixStream,
    ) -> maknae_proto::desired::State<maknae_proto::desired::Resource> {
        match reply(ours).await {
            ComponentReply::State(s) => s,
            other => panic!("{other:?} where a state was due"),
        }
    }

    fn site(links: &Links) {
        links.desired().inject_site(true);
        links
            .desired()
            .publish(&crate::task::StopFacts::default(), Vec::new());
    }

    async fn up(ours: &mut UnixStream, up: &ComponentUp) {
        ours.write_all(&encode_frame(up).unwrap()).await.unwrap();
    }

    #[tokio::test]
    async fn a_held_helper_connection_releases_its_capacity_permit() {
        let Fixture { channel, links } = fixture();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("c.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let uids = Arc::new(std::sync::atomic::AtomicU32::new(5_000));
        let peer_of: PeerOf = Arc::new(move |_| {
            Ok((
                uids.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                Ok(None),
            ))
        });
        let served = tokio::spawn(serve_component(
            listener,
            Arc::new(channel),
            peer_of,
            bounds(),
            1,
            Arc::clone(&links),
        ));
        let mut first = UnixStream::connect(&path).await.unwrap();
        assert_eq!(state_of(&mut first).await.generation, 0);
        let mut second = UnixStream::connect(&path).await.unwrap();
        assert_eq!(state_of(&mut second).await.generation, 0);
        assert!(links.desired().held().is_superset(
            &[
                Component::PersonHelper(5_000),
                Component::PersonHelper(5_001)
            ]
            .into()
        ));
        served.abort();
    }

    #[tokio::test]
    async fn a_second_connection_from_the_same_uid_displaces_the_first() {
        let f = fixture();
        let helper = as_helper(nobody());
        let (mut a, theirs_a) = UnixStream::pair().unwrap();
        let (mut b, theirs_b) = UnixStream::pair().unwrap();
        let first = serve_connection(theirs_a, &f.channel, &helper, bounds(), &f.links, None);
        let second = async {
            assert_eq!(state_of(&mut a).await.generation, 0);
            let serving = serve_connection(theirs_b, &f.channel, &helper, bounds(), &f.links, None);
            let client = async {
                assert_eq!(state_of(&mut b).await.generation, 0);
                assert!(drained(&mut a).await.is_empty(), "the first is closed");
                site(&f.links);
                assert_eq!(state_of(&mut b).await.generation, 1);
                assert!(f
                    .links
                    .desired()
                    .held()
                    .contains(&Component::PersonHelper(nobody())));
                b.shutdown().await.unwrap();
            };
            tokio::join!(serving, client);
        };
        tokio::join!(first, second);
        assert!(!f
            .links
            .desired()
            .held()
            .contains(&Component::PersonHelper(nobody())));
    }

    /// A stop of `uid`'s work, and the components it is due at.
    fn stop_of(links: &Links, uid: u32) -> std::collections::BTreeMap<Component, u64> {
        let tasks = crate::task::TaskStore::new();
        crate::task::CutLog::stop_person(
            &**links.desired(),
            &tasks,
            &crate::enrollment::FixedEnrollment(Default::default()),
            uid,
            &[],
            Duration::from_secs(60),
            crate::desired::Initiator::Person,
        );
        links.desired().owing_person(&tasks, uid)
    }

    async fn applied(links: &Links, uid: u32, within: Duration) -> bool {
        links
            .desired()
            .person_applied_within(&crate::task::TaskStore::new(), uid, within)
            .await
    }

    /// Polls `f` once; its answer if it has one.
    async fn now<T>(f: &mut std::pin::Pin<&mut impl std::future::Future<Output = T>>) -> Option<T> {
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(match f.as_mut().poll(cx) {
                std::task::Poll::Ready(v) => Some(v),
                std::task::Poll::Pending => None,
            })
        })
        .await
    }

    #[tokio::test]
    async fn a_helper_that_seats_during_the_wait_and_does_not_acknowledge_has_not_applied() {
        use maknae_proto::desired::Resource;
        let f = fixture();
        let egress = Component::Egress;
        f.links.reconcile([egress.clone()].into());
        f.links.desired().connect_for_test(&[egress.clone()].into());
        let due = stop_of(&f.links, nobody());
        assert_eq!(due.keys().collect::<Vec<_>>(), [&egress], "{due:?}");
        let mut waiting = std::pin::pin!(applied(&f.links, nobody(), Duration::from_secs(60)));
        assert_eq!(now(&mut waiting).await, None, "egress has not applied");
        let helper = as_helper(nobody());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let client = async {
            let seated = state_of(&mut ours).await;
            let theirs =
                |r: &Resource| matches!(r, Resource::UserWork { uid, .. } if *uid == nobody());
            assert!(seated.stopped.iter().any(theirs), "{seated:?}");
            let g = f.links.desired().generation(&egress);
            let acked = f.links.desired().acknowledged(
                &egress,
                &maknae_proto::desired::Ack {
                    epoch: f.links.desired().epoch(),
                    received: g,
                    applied: maknae_proto::desired::Applied::Through(g),
                },
            );
            assert!(
                matches!(acked, crate::desired::Acked::Retired(_)),
                "{acked:?}"
            );
            assert_eq!(
                now(&mut waiting).await,
                None,
                "the helper seated during the wait owes the stop"
            );
            drop(ours);
        };
        tokio::join!(serving, client);
    }

    #[tokio::test]
    async fn a_helper_that_leaves_during_the_wait_is_no_longer_waited_for() {
        let f = fixture();
        let helper = as_helper(nobody());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let mut serving = std::pin::pin!(serving);
        let seated = async {
            state_of(&mut ours).await;
        };
        tokio::select! {
            () = seated => {}
            () = &mut serving => panic!("the helper's connection ended before its state"),
        }
        let due = stop_of(&f.links, nobody());
        assert!(
            due.contains_key(&Component::PersonHelper(nobody())),
            "{due:?}"
        );
        let mut waiting = std::pin::pin!(applied(&f.links, nobody(), Duration::from_secs(60)));
        assert_eq!(now(&mut waiting).await, None, "the helper has not applied");
        drop(ours);
        serving.await;
        assert_eq!(now(&mut waiting).await, Some(true));
    }

    #[tokio::test(start_paused = true)]
    async fn a_seated_helper_that_does_not_acknowledge_has_not_applied_its_persons_stop() {
        let f = fixture();
        let helper = as_helper(nobody());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            let due = stop_of(&f.links, nobody());
            assert!(
                due.contains_key(&Component::PersonHelper(nobody())),
                "{due:?}"
            );
            assert!(!applied(&f.links, nobody(), Duration::from_secs(2)).await);
            drop(ours);
        };
        tokio::join!(serving, client);
    }

    #[tokio::test]
    async fn a_seated_helper_that_acknowledges_has_applied_its_persons_stop() {
        let f = fixture();
        let helper = as_helper(nobody());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            let due = stop_of(&f.links, nobody());
            let generation = state_of(&mut ours).await.generation;
            assert_eq!(
                due.get(&Component::PersonHelper(nobody())),
                Some(&generation)
            );
            up(&mut ours, &ack_of(&f.links, generation)).await;
            assert!(applied(&f.links, nobody(), Duration::from_secs(20)).await);
            drop(ours);
        };
        tokio::join!(serving, client);
    }

    #[tokio::test]
    async fn a_persons_helper_that_exits_is_not_reported_lost() {
        let f = fixture();
        let helper = as_helper(nobody());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, bounds(), &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            let ack = maknae_proto::desired::Ack {
                epoch: f.links.desired().epoch(),
                received: 0,
                applied: maknae_proto::desired::Applied::Through(0),
            };
            up(&mut ours, &ComponentUp::Ack(ack)).await;
            assert!(f
                .links
                .desired()
                .held()
                .contains(&Component::PersonHelper(nobody())));
            let status = f.links.desired().status();
            for _ in 0..=maknae_proto::desired::CONTROL_MISSED_MAX {
                assert!(status.tick().is_empty(), "a silent helper is never lost");
            }
            assert_eq!(status.view()[0], "members=0");
            drop(ours);
        };
        tokio::join!(serving, client);
        let helper = Component::PersonHelper(nobody());
        assert!(!f.links.desired().held().contains(&helper));
        for _ in 0..=maknae_proto::desired::CONTROL_MISSED_MAX * 2 {
            assert!(f.links.desired().status().tick().is_empty());
        }
        assert_eq!(
            f.links.desired().status().view(),
            ["members=0", "lost=0", "kernel_channel=ok"]
        );
    }

    #[tokio::test]
    async fn a_lost_state_reply_on_the_component_socket_is_resent() {
        let f = fixture();
        let helper = as_helper(nobody());
        let standing = Bounds {
            idle: IDLE,
            io: Duration::from_secs(5),
        };
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &helper, standing, &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            site(&f.links);
            let lost = state_of(&mut ours).await;
            assert_eq!(lost.generation, 1);
            let ack = maknae_proto::desired::Ack {
                epoch: lost.epoch,
                received: 0,
                applied: maknae_proto::desired::Applied::Through(0),
            };
            up(&mut ours, &ComponentUp::Ack(ack)).await;
            assert_eq!(state_of(&mut ours).await, lost, "resent with the next beat");
            let ack = maknae_proto::desired::Ack {
                epoch: lost.epoch,
                received: 1,
                applied: maknae_proto::desired::Applied::Through(1),
            };
            up(&mut ours, &ComponentUp::Ack(ack)).await;
            assert_eq!(
                reply(&mut ours).await,
                ComponentReply::Beat {
                    epoch: lost.epoch,
                    generation: 1,
                    graph: None,
                }
            );
            ours.shutdown().await.unwrap();
        };
        tokio::join!(serving, client);
    }

    /// The control plane over its own socket, with `contained` the uids it holds stopped.
    fn control(contained: &[u32]) -> ControlForTest {
        control_for_test(
            Arc::new(crate::task::TaskStore::new()),
            Arc::new(crate::enrollment::Containing(
                crate::enrollment::FixedEnrollment(Default::default()),
                contained.iter().copied().collect(),
            )),
            crate::desired::Desired::in_memory(7).unwrap(),
            Default::default(),
        )
    }

    async fn next_reply(ours: &mut UnixStream) -> Option<ComponentReply> {
        let mut prefix = [0u8; 4];
        ours.read_exact(&mut prefix).await.ok()?;
        let len = frame_len::<ComponentReply>(prefix).unwrap();
        let mut frame = vec![0u8; 4 + len];
        frame[..4].copy_from_slice(&prefix);
        ours.read_exact(&mut frame[4..]).await.unwrap();
        Some(decode_frame::<ComponentReply>(&frame).unwrap())
    }

    /// The `Report` frame a launch helper used to send.
    fn old_report_frame() -> Vec<u8> {
        use ciborium::Value;
        fn map<const N: usize>(entries: [(&str, Value); N]) -> Value {
            Value::Map(
                entries
                    .into_iter()
                    .map(|(k, v)| (Value::Text(k.into()), v))
                    .collect(),
            )
        }
        let cause = map([(
            "Confine",
            map([("reason", Value::Text("sentinel-881".into()))]),
        )]);
        let not_started = map([("code", Value::Text("Confine".into())), ("cause", cause)]);
        let report = map([
            ("seq", Value::Integer(1.into())),
            ("resource", map([("Launch", Value::Bytes(vec![7; 16]))])),
            ("body", map([("LaunchNotStarted", not_started)])),
        ]);
        let mut body = Vec::new();
        ciborium::into_writer(&map([("Report", report)]), &mut body).unwrap();
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend(body);
        frame
    }

    #[tokio::test]
    async fn a_report_frame_on_the_component_socket_ends_the_connection_and_writes_no_launch_record(
    ) {
        let ctl = control(&[]);
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("c.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let _served = ctl.serve_components(listener);
        let mut ours = UnixStream::connect(&path).await.unwrap();
        state_of(&mut ours).await;
        ours.write_all(&old_report_frame()).await.unwrap();
        let answered = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match next_reply(&mut ours).await {
                    Some(ComponentReply::State(_) | ComponentReply::Beat { .. }) => {}
                    other => break other,
                }
            }
        })
        .await
        .expect("the connection ends");
        let launch: Vec<String> = ctl
            .records
            .records()
            .into_iter()
            .map(|r| r.action)
            .filter(|a| a.starts_with("launch."))
            .collect();
        assert!(launch.is_empty(), "a launch record was written: {launch:?}");
        assert_eq!(answered, None, "closed without an answer");
    }

    #[tokio::test]
    async fn the_component_socket_still_carries_the_persons_helpers_stop_state() {
        let me = nix::unistd::geteuid().as_raw();
        let ctl = control(&[me]);
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("c.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let _served = ctl.serve_components(listener);
        let mut ours = UnixStream::connect(&path).await.unwrap();
        let user = maknae_proto::desired::Resource::User(me);
        let told = loop {
            let state = tokio::time::timeout(Duration::from_secs(10), next_reply(&mut ours))
                .await
                .expect("the stop is sent")
                .expect("the connection is open");
            match state {
                ComponentReply::State(s) if s.stopped.contains(&user) => break s,
                _ => {}
            }
        };
        let ack = maknae_proto::desired::Ack {
            epoch: told.epoch,
            received: told.generation,
            applied: maknae_proto::desired::Applied::Through(told.generation),
        };
        up(&mut ours, &ComponentUp::Ack(ack)).await;
        let helper = Component::PersonHelper(me);
        tokio::time::timeout(Duration::from_secs(10), async {
            while ctl.applied(&helper) != Some((told.generation, told.generation)) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the acknowledgement is taken");
    }

    #[test]
    fn an_unbound_socket_is_journalled_by_path() {
        assert_eq!(
            not_bound(std::path::Path::new("/run/x.sock"), "why"),
            "maknaed: the component socket \"/run/x.sock\" is not bound: why; launch helpers are not sent their stop state"
        );
    }
}
