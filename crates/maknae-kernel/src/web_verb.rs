//! The web tools (#566 part 4): `maknaed` decides a `web.fetch` or `web.search`, mints a
//! per-call proxy identity for it, and tells the loop where it may connect.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use maknae_audit_append::{AuditEmit, AuditRecord, WebAudit};
use maknae_config::{search_site, AgentId, SearchBackend, Site, SiteHost, WebConfig};
use maknae_proto::{InvocationId, Payload, SecretText, Verb};
use maknae_security::{
    combine, finalize, Action, AttrValue, Attributes, Context, Decision, Lane, Request, Resource,
    RuleCitation,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::composition::CatalogNow;
use crate::desired::guard::{Guard, Tripped};
use crate::handler::may_respond;
use crate::handler::{Stamp, TaskStamp};
use crate::proxy_identity::{
    GrantOrigin, GrantStamp, MintRefusal, ProxyGrant, ProxyIdentities, WebAction,
};
use crate::proxy_socket::{host_port, site_host, Stage};
use crate::run::{rule_audit, Trail};

const NOT_CONFIGURED: &str = "web tools are not configured";
const NO_SEARCH: &str = "web search is not configured";
const OFF_LANE: &str = "web tools need the local lane";
const NO_TASK: &str = "web: the agent's request cites no task";
const NO_PIN: &str = "web: the authorizer pins no policy";
const NOT_A_URL: &str = "web.fetch: the url is not an absolute URL with a host";
const USERINFO: &str = "web.fetch: the url carries userinfo";
const SCHEME: &str = "web.fetch: the scheme is not https or http";
const NO_ID: &str = "web: no invocation id";
const NO_EXPIRY: &str = "web: the deadline is past the clock's range";
const NOT_MINTED: &str = "web: no identity could be minted";
const FULL: &str = "web: the proxy identity map is full";
const UNDECIDED: &str = "web: the decision could not be made";
const BAD_CONVERSATION: &str = "web: malformed request: conversation id";
const NOT_WEB: &str = "web: the verb is not a web verb";
const DDG_SEARCH: &str = "https://html.duckduckgo.com/html/?q=";

const UNAUTHORIZED: &str = "unauthorized";
const UNAVAILABLE: &str = "unavailable";

/// What a web verb asks for: the fetch's URL or the search's query text.
#[derive(Clone, Copy)]
pub(crate) enum WebAsk<'a> {
    Fetch(&'a str),
    Search(&'a str),
}

impl WebAsk<'_> {
    fn web_action(self) -> WebAction {
        match self {
            WebAsk::Fetch(_) => WebAction::Fetch,
            WebAsk::Search(_) => WebAction::Search,
        }
    }
}

/// Who asks: the grant's subject, uid, lane and stamp, as a tool call's grantee is built.
pub(crate) struct Asker {
    pub(crate) uid: u32,
    pub(crate) since: u64,
    pub(crate) subject: String,
    pub(crate) lane: Lane,
    pub(crate) stamped: Option<(AgentId, Option<TaskStamp>)>,
}

pub(crate) enum Outcome {
    Permitted {
        payload: Box<Payload>,
        invocation: InvocationId,
    },
    Refused {
        stage: &'static str,
        reason: String,
        posture: &'static str,
    },
}

/// One web verb's outcome with the facts its record carries; never the identity, the URL's
/// path or the query's text.
pub(crate) struct Handled {
    pub(crate) action: &'static str,
    pub(crate) target: Option<String>,
    pub(crate) query_bytes: Option<u64>,
    pub(crate) role: Option<&'static str>,
    pub(crate) rule: Option<RuleCitation>,
    pub(crate) outcome: Outcome,
}

impl Handled {
    fn new(action: &'static str) -> Self {
        Self {
            action,
            target: None,
            query_bytes: None,
            role: None,
            rule: None,
            outcome: Outcome::Refused {
                stage: Stage::Unavailable.as_str(),
                reason: UNDECIDED.into(),
                posture: UNAVAILABLE,
            },
        }
    }

    fn refused(mut self, stage: &'static str, reason: impl Into<String>) -> Self {
        self.outcome = Outcome::Refused {
            stage,
            reason: reason.into(),
            posture: UNAUTHORIZED,
        };
        self
    }

    fn unavailable(mut self, reason: &str) -> Self {
        self.outcome = Outcome::Refused {
            stage: Stage::Unavailable.as_str(),
            reason: reason.into(),
            posture: UNAVAILABLE,
        };
        self
    }
}

/// The stage a composition's refusal of a web verb names, read from its reason.
fn denied_at(reason: &str) -> &'static str {
    if reason.ends_with(" is not one of the web sites") {
        Stage::Site.as_str()
    } else {
        Stage::denied_at(reason).as_str()
    }
}

/// The URL to fetch and the exact site it reaches, or the refusal's reason.
fn fetch_target(text: &str) -> Result<(SecretText, Site), &'static str> {
    let url = url::Url::parse(text).map_err(|_| NOT_A_URL)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(USERINFO);
    }
    let scheme = url.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(SCHEME);
    }
    let (host, port) = match (url.host(), url.port_or_known_default()) {
        (Some(url::Host::Domain(name)), Some(port)) => (name.to_owned(), port),
        (Some(url::Host::Ipv4(addr)), Some(port)) => (addr.to_string(), port),
        (Some(url::Host::Ipv6(addr)), Some(port)) => (addr.to_string(), port),
        _ => return Err(NOT_A_URL),
    };
    let site = Site::parse(&host_port(&host, port)).map_err(|_| NOT_A_URL)?;
    if site.host == SiteHost::Any {
        return Err(NOT_A_URL);
    }
    Ok((SecretText::new(String::from(url)), site))
}

/// The backend request for `query`, percent-encoded.
fn search_url(backend: &SearchBackend, query: &str) -> SecretText {
    let searxng;
    let base = match backend {
        SearchBackend::Searxng { url } => {
            searxng = format!(
                "{}/search?format=json&q=",
                url.as_str().trim_end_matches('/')
            );
            searxng.as_str()
        }
        SearchBackend::DuckDuckGo => DDG_SEARCH,
    };
    let mut out = maknae_io::Zeroizing::new(String::with_capacity(base.len() + 3 * query.len()));
    out.push_str(base);
    for piece in url::form_urlencoded::byte_serialize(query.as_bytes()) {
        for c in piece.chars() {
            match c {
                '+' => out.push_str("%20"),
                c => out.push(c),
            }
        }
    }
    SecretText::from(out)
}

fn grant_stamp(stamped: &Option<(AgentId, Option<TaskStamp>)>) -> GrantStamp {
    match stamped {
        None => GrantStamp::Client,
        Some((agent, task)) => GrantStamp::Agent {
            agent: agent.clone(),
            task: task.clone(),
        },
    }
}

fn web_request(asker: &Asker, action: &str, target: String, sites: &[Site]) -> Request {
    let stamp = match &asker.stamped {
        None => Stamp::Client,
        Some((agent, task)) => Stamp::Agent {
            agent,
            task: task.as_ref(),
        },
    };
    let mut bag = Attributes::new();
    bag.insert(maknae_security::RESOURCE_WEB_TARGET, AttrValue::Str(target));
    bag.insert(
        maknae_security::RESOURCE_WEB_SITES,
        AttrValue::Set(sites.iter().map(Site::canonical).collect()),
    );
    Request {
        subject: crate::handler::stamp_subject(asker.uid, None, &stamp),
        resource: Resource(bag),
        action: Action(action.into()),
        context: Context(crate::handler::lane_context(asker.lane)),
    }
}

/// Decides one web verb on the installed policy and, on a permit, mints its identity.
pub(crate) fn handle<P: CatalogNow + ?Sized>(
    pdp: &P,
    web: Option<&WebConfig>,
    proxies: &ProxyIdentities,
    asker: &Asker,
    ask: WebAsk<'_>,
    stopped: &mut dyn FnMut() -> Option<Tripped>,
    now: SystemTime,
) -> Handled {
    let web_action = ask.web_action();
    let mut h = Handled::new(web_action.action());
    let Some(web) = web else {
        return h.refused("config", NOT_CONFIGURED);
    };
    if asker.lane != Lane::Local {
        return h.refused("lane", OFF_LANE);
    }
    if matches!(asker.stamped, Some((_, None))) {
        return h.refused("task", NO_TASK);
    }
    let (url, site, sites) = match ask {
        WebAsk::Fetch(text) => match fetch_target(text) {
            Ok((url, site)) => (url, site, web.sites.clone()),
            Err(why) => return h.refused("url", why),
        },
        WebAsk::Search(query) => {
            h.query_bytes = u64::try_from(query.len()).ok();
            let Some(backend) = &web.search else {
                return h.refused("config", NO_SEARCH);
            };
            let site = search_site(backend);
            (search_url(backend, query), site.clone(), vec![site])
        }
    };
    let target = host_port(&site_host(&site), site.port.unwrap_or(443));
    h.target = Some(target.clone());
    let req = web_request(asker, h.action, target, &sites);
    let mut decided = None;
    pdp.with_pinned_tools(&mut |pinned| decided = pinned.map(|p| p.0.decide(&req)));
    let Some(decided) = decided else {
        return h.refused(Stage::Policy.as_str(), NO_PIN);
    };
    h.role = decided.role;
    h.rule = decided.rule;
    let obligations = match finalize(combine(vec![decided.verdict])) {
        Decision::Deny { reason } => return h.refused(denied_at(&reason), reason),
        Decision::Permit { obligations } => obligations,
    };
    if let Err(u) = crate::handler::discharge_plan(&obligations) {
        let why = format!("unhonorable obligation: {}", u.0);
        return h.refused(Stage::Policy.as_str(), why);
    }
    if let Some(tripped) = stopped() {
        return h.refused("task", stopped_reason(tripped));
    }
    let mut id = [0u8; 16];
    if maknae_crypto::random::fill(&mut id).is_err() {
        return h.unavailable(NO_ID);
    }
    let Some(expires_at) = now.checked_add(Duration::from_millis(web.timeout_ms)) else {
        return h.unavailable(NO_EXPIRY);
    };
    let invocation = InvocationId(id);
    let grant = ProxyGrant {
        invocation,
        origin: GrantOrigin::Web(web_action),
        subject: asker.subject.clone(),
        role: h.role.unwrap_or_default().to_owned(),
        stamp: grant_stamp(&asker.stamped),
        lane: asker.lane,
        run_as_uid: asker.uid,
        since: asker.since,
        sites: vec![site],
        expires_at,
    };
    let identity = match proxies.mint(grant, now) {
        Ok(identity) => identity,
        Err(MintRefusal::Random) => return h.unavailable(NOT_MINTED),
        Err(MintRefusal::Full) => return h.unavailable(FULL),
    };
    h.outcome = Outcome::Permitted {
        payload: Box::new(Payload::WebPermitted {
            identity,
            proxy: web.proxy,
            url,
            max_bytes: web.max_bytes,
            deadline_ms: web.timeout_ms,
        }),
        invocation,
    };
    h
}

fn stopped_reason(tripped: Tripped) -> String {
    format!("stopped ({})", tripped.name())
}

/// `base` stamped with the outcome, role, rule, target and web block of `h`.
pub(crate) fn recorded(mut base: AuditRecord, h: &Handled) -> AuditRecord {
    let (result, reason, posture, stage, invocation) = match &h.outcome {
        Outcome::Permitted { invocation, .. } => (
            "permit",
            "authorized",
            "authorized",
            None,
            Some(invocation.to_hex()),
        ),
        Outcome::Refused {
            stage,
            reason,
            posture,
        } => ("deny", reason.as_str(), *posture, Some(*stage), None),
    };
    base.action = h.action.into();
    base.outcome.result = result.into();
    base.outcome.reason = reason.into();
    base.outcome.posture = posture.into();
    base.subject.role = h.role.map(str::to_owned);
    base.rule = h.rule.as_ref().map(rule_audit);
    base.object = h.target.clone();
    base.web = Some(WebAudit {
        invocation,
        stage: stage.map(str::to_owned),
        query_bytes: h.query_bytes,
    });
    base
}

/// The facts a web verb is decided on, owned so the decision can leave the runtime.
pub(crate) struct WebDeciding<P> {
    pub(crate) authorizer: Arc<P>,
    pub(crate) web: Option<Arc<WebConfig>>,
    pub(crate) proxies: Arc<ProxyIdentities>,
    pub(crate) lane: Lane,
    pub(crate) stamped: Option<(AgentId, Option<TaskStamp>)>,
    pub(crate) guard: Guard,
    pub(crate) timeout: Duration,
}

/// Every refusal is answered `Unauthorized` once its record is durable.
pub(crate) async fn serve_web_verb<S, E, P>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    verb: Verb,
    deciding: WebDeciding<P>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
    P: CatalogNow + Send + Sync + 'static,
{
    let (web_action, asked, conversation) = match verb {
        Verb::WebFetch { url, conversation } => (WebAction::Fetch, url, conversation),
        Verb::WebSearch {
            query,
            conversation,
        } => (WebAction::Search, query, conversation),
        other => {
            let action = crate::handler::verb_to_action(&other);
            let rec = trail.record(action, "deny", NOT_WEB, UNAUTHORIZED);
            return trail.unauthorized(stream, &rec).await;
        }
    };
    let action = web_action.action();
    let base = |conversation: Option<String>| {
        let mut rec = trail.record(action, "deny", "", UNAUTHORIZED);
        rec.conversation = conversation;
        rec
    };
    if conversation
        .as_deref()
        .is_some_and(|c| !maknae_proto::conversation_id_is_acceptable(c))
    {
        let h = Handled::new(action).refused("request", BAD_CONVERSATION);
        return trail.unauthorized(stream, &recorded(base(None), &h)).await;
    }
    let asker = Asker {
        uid: trail.uid,
        since: trail.since,
        subject: trail
            .peer_user
            .map_or_else(|| format!("uid:{}", trail.uid), str::to_owned),
        lane: deciding.lane,
        stamped: deciding.stamped,
    };
    let WebDeciding {
        authorizer,
        web,
        proxies,
        mut guard,
        timeout,
        ..
    } = deciding;
    let decided = crate::mutation::blocking(trail.uid, timeout, move || {
        let ask = match web_action {
            WebAction::Fetch => WebAsk::Fetch(asked.expose()),
            WebAction::Search => WebAsk::Search(asked.expose()),
        };
        let handled = handle(
            &*authorizer,
            web.as_deref(),
            &proxies,
            &asker,
            ask,
            &mut || guard.check(),
            SystemTime::now(),
        );
        (handled, guard)
    })
    .await;
    let Ok((handled, mut guard)) = decided else {
        let rec = recorded(base(conversation), &Handled::new(action));
        return trail.unauthorized(stream, &rec).await;
    };
    let rec = recorded(base(conversation.clone()), &handled);
    let (role, rule) = (handled.role, handled.rule.clone());
    let payload = match handled.outcome {
        Outcome::Refused { .. } => return trail.unauthorized(stream, &rec).await,
        Outcome::Permitted { payload, .. } => payload,
    };
    if !may_respond(trail.record_bounded(&rec).await) {
        return;
    }
    if let Some(tripped) = guard.check() {
        let stopped = Handled {
            outcome: Outcome::Refused {
                stage: "task",
                reason: stopped_reason(tripped),
                posture: UNAUTHORIZED,
            },
            ..handled
        };
        return trail
            .unauthorized(stream, &recorded(base(conversation), &stopped))
            .await;
    }
    trail
        .reply_recorded(stream, *payload, role, rule.as_ref(), action)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_socket::ProxyChannel;
    use crate::test_fixtures::{shipped_composition_with, DirGuard};
    use maknae_authz_basic::{Baseline, HermeticAuthorizer};
    use maknae_proto::{ProxyFrame, ProxyIdentityHex, ProxyMethod, ProxyReply, ScreenRule};
    use std::time::UNIX_EPOCH;

    type Pdp = crate::composition::Composition<HermeticAuthorizer>;

    const USER_BINDINGS: &str = "schema_version: 1\nbindings:\n  user: [\"nobody\"]\n";
    const SUBJECT: &str = "sentinel-566-web-subject";

    fn nobody() -> u32 {
        nix::unistd::User::from_name("nobody")
            .unwrap()
            .expect("the nobody account exists on every supported host")
            .uid
            .as_raw()
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_000)
    }

    fn site(text: &str) -> Site {
        Site::parse(text).unwrap()
    }

    fn web(search: Option<SearchBackend>) -> WebConfig {
        WebConfig {
            proxy: "127.0.0.1:8899".parse().unwrap(),
            sites: vec![site("example.com"), site("127.0.0.1:18080")],
            max_bytes: 65_536,
            timeout_ms: 15_000,
            search,
        }
    }

    fn searxng(url: &str) -> SearchBackend {
        SearchBackend::Searxng {
            url: url::Url::parse(url).unwrap(),
        }
    }

    fn client() -> Asker {
        Asker {
            uid: nobody(),
            since: 0,
            subject: SUBJECT.into(),
            lane: Lane::Local,
            stamped: None,
        }
    }

    fn pdp() -> (DirGuard, Arc<Pdp>) {
        let (guard, pdp) = shipped_composition_with("", Some(USER_BINDINGS));
        (guard, Arc::new(pdp))
    }

    fn pdp_without(term: &str) -> (DirGuard, DirGuard, Arc<Pdp>) {
        let (guard, pdp) = pdp();
        let shipped = include_str!("../../../packaging/common/authz.yaml");
        let line = format!("      - \"{term}\"\n");
        let at = shipped.rfind(&line).unwrap();
        let withdrawn = format!("{}{}", &shipped[..at], &shipped[at + line.len()..]);
        let tag = format!("web-566-without-{term}");
        let (other_guard, other) =
            crate::test_fixtures::fixture(&tag, &withdrawn, Some(USER_BINDINGS));
        other.install(other.compile_from_file().unwrap());
        pdp.baseline().install(other.snapshot());
        (guard, other_guard, pdp)
    }

    fn asked(
        pdp: &Pdp,
        web: Option<&WebConfig>,
        proxies: &ProxyIdentities,
        asker: &Asker,
        ask: WebAsk<'_>,
    ) -> Handled {
        handle(pdp, web, proxies, asker, ask, &mut || None, now())
    }

    fn permitted(h: Handled) -> (ProxyIdentityHex, std::net::SocketAddr, String, u64, u64) {
        let Outcome::Permitted { payload, .. } = h.outcome else {
            panic!("not permitted: {:?}", refusal(&h));
        };
        let Payload::WebPermitted {
            identity,
            proxy,
            url,
            max_bytes,
            deadline_ms,
        } = *payload
        else {
            panic!("not a web permit");
        };
        (
            identity,
            proxy,
            url.expose().to_owned(),
            max_bytes,
            deadline_ms,
        )
    }

    fn refusal(h: &Handled) -> Option<(&'static str, &str, &'static str)> {
        match &h.outcome {
            Outcome::Refused {
                stage,
                reason,
                posture,
            } => Some((*stage, reason.as_str(), *posture)),
            Outcome::Permitted { .. } => None,
        }
    }

    fn channel(pdp: &Arc<Pdp>, ids: &Arc<ProxyIdentities>, web: WebConfig) -> ProxyChannel<Pdp> {
        ProxyChannel::new(
            Arc::clone(pdp),
            Arc::clone(ids),
            Some(Arc::new(web)),
            Duration::from_secs(5),
            crate::desired::guard::Guards::unstopped(),
        )
    }

    async fn connect(
        channel: &ProxyChannel<Pdp>,
        identity: &ProxyIdentityHex,
        host: &str,
        port: u16,
    ) -> ProxyReply {
        let frame = ProxyFrame::Decide {
            identity: identity.clone(),
            host: host.into(),
            port,
            peer_uid: Some(nobody()),
            method: ProxyMethod::Connect,
        };
        channel.answer(frame, now()).await.reply
    }

    async fn refused_at(
        channel: &ProxyChannel<Pdp>,
        identity: &ProxyIdentityHex,
        host: &str,
        port: u16,
    ) -> (String, String) {
        let frame = ProxyFrame::Decide {
            identity: identity.clone(),
            host: host.into(),
            port,
            peer_uid: Some(nobody()),
            method: ProxyMethod::Connect,
        };
        let a = channel.answer(frame, now()).await;
        assert!(matches!(a.reply, ProxyReply::Refuse { .. }), "{a:?}");
        let audit = a.record.unwrap().audit;
        (audit.stage.unwrap(), audit.reason.unwrap())
    }

    #[test]
    fn fetch_permit_returns_identity_proxy_url_and_bounds() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let w = web(None);
        let h = asked(
            &pdp,
            Some(&w),
            &ids,
            &client(),
            WebAsk::Fetch("https://Example.com/a/b?c=d"),
        );
        assert_eq!(h.action, "web.fetch");
        assert_eq!(h.target.as_deref(), Some("example.com:443"));
        assert_eq!(h.role, Some("user"));
        assert_eq!(h.query_bytes, None);
        let (identity, proxy, url, max_bytes, deadline_ms) = permitted(h);
        assert_eq!(proxy, w.proxy);
        assert_eq!(url, "https://example.com/a/b?c=d");
        assert_eq!((max_bytes, deadline_ms), (65_536, 15_000));
        let grant = ids.resolve(&identity, now()).expect("minted");
        assert_eq!(grant.origin, GrantOrigin::Web(WebAction::Fetch));
        assert_eq!(grant.sites, [site("example.com:443")]);
        assert_eq!(grant.subject, SUBJECT);
        assert_eq!(grant.role, "user");
        assert_eq!(grant.stamp, GrantStamp::Client);
        assert_eq!(grant.lane, Lane::Local);
        assert_eq!(grant.run_as_uid, nobody());
        assert_eq!(grant.expires_at, now() + Duration::from_millis(15_000));
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn a_web_grant_carries_the_requests_since() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let asker = Asker {
            since: 23,
            ..client()
        };
        let h = asked(
            &pdp,
            Some(&web(None)),
            &ids,
            &asker,
            WebAsk::Fetch("https://example.com/"),
        );
        let (identity, ..) = permitted(h);
        assert_eq!(ids.resolve(&identity, now()).unwrap().since, 23);
    }

    #[test]
    fn an_agents_grant_carries_its_agent_and_task() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let task = TaskStamp {
            id: maknae_proto::TaskId([5; 16]),
            tasker: format!("users/{}", nobody()),
            root: format!("users/{}", nobody()),
            start: 0,
            run: 1,
        };
        let agent = AgentId::parse("hobi").unwrap();
        let asker = Asker {
            uid: 2001,
            stamped: Some((agent.clone(), Some(task.clone()))),
            ..client()
        };
        let h = asked(
            &pdp,
            Some(&web(None)),
            &ids,
            &asker,
            WebAsk::Fetch("https://example.com/"),
        );
        let req = web_request(&asker, "web.fetch", "example.com:443".into(), &[]);
        assert_eq!(
            req.subject.0.str(maknae_security::SUBJECT_AGENT),
            Some("hobi")
        );
        let (identity, ..) = permitted(h);
        let grant = ids.resolve(&identity, now()).unwrap();
        assert_eq!(
            grant.stamp,
            GrantStamp::Agent {
                agent,
                task: Some(task)
            }
        );
        assert_eq!(grant.run_as_uid, 2001);
    }

    #[tokio::test]
    async fn portless_web_site_connects_on_443() {
        let (_g, pdp) = pdp();
        let ids = Arc::new(ProxyIdentities::new(64, 64));
        let w = web(None);
        let h = asked(
            &pdp,
            Some(&w),
            &ids,
            &client(),
            WebAsk::Fetch("https://example.com/"),
        );
        let (identity, ..) = permitted(h);
        let ch = channel(&pdp, &ids, w);
        assert!(matches!(
            connect(&ch, &identity, "example.com", 443).await,
            ProxyReply::Admit {
                screen: ScreenRule::Named,
                ..
            }
        ));
        assert_eq!(
            refused_at(&ch, &identity, "example.com", 80).await,
            (
                "site".into(),
                "net.connect: example.com:80 is not one of the grant's sites".into()
            )
        );
    }

    #[tokio::test]
    async fn a_fetch_site_withdrawn_from_web_sites_refuses_the_connect() {
        let (_g, pdp) = pdp();
        let ids = Arc::new(ProxyIdentities::new(64, 64));
        let h = asked(
            &pdp,
            Some(&web(None)),
            &ids,
            &client(),
            WebAsk::Fetch("https://example.com/"),
        );
        let (identity, ..) = permitted(h);
        let mut narrowed = web(None);
        narrowed.sites = vec![site("example.com:8443")];
        let ch = channel(&pdp, &ids, narrowed);
        assert_eq!(
            refused_at(&ch, &identity, "example.com", 443).await.0,
            "site"
        );
        let unconfigured = ProxyChannel::new(
            Arc::clone(&pdp),
            Arc::clone(&ids),
            None,
            Duration::from_secs(5),
            crate::desired::guard::Guards::unstopped(),
        );
        assert_eq!(
            refused_at(&unconfigured, &identity, "example.com", 443)
                .await
                .0,
            "site"
        );
    }

    #[test]
    fn fetch_of_an_unlisted_site_is_denied_and_recorded() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let h = asked(
            &pdp,
            Some(&web(None)),
            &ids,
            &client(),
            WebAsk::Fetch("https://evil.example/x"),
        );
        assert_eq!(
            refusal(&h),
            Some((
                "site",
                "web.fetch: evil.example:443 is not one of the web sites",
                "unauthorized"
            ))
        );
        assert!(ids.is_empty());
        let rec = recorded(base(), &h);
        assert_eq!(rec.action, "web.fetch");
        assert_eq!(rec.outcome.result, "deny");
        assert_eq!(rec.outcome.posture, "unauthorized");
        assert_eq!(rec.object.as_deref(), Some("evil.example:443"));
        assert_eq!(
            rec.web,
            Some(WebAudit {
                invocation: None,
                stage: Some("site".into()),
                query_bytes: None
            })
        );
    }

    #[test]
    fn http_reaches_a_listed_site_and_nothing_else() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let w = web(None);
        for url in ["http://example.com/", "http://example.com:80/"] {
            let h = asked(&pdp, Some(&w), &ids, &client(), WebAsk::Fetch(url));
            assert_eq!(h.target.as_deref(), Some("example.com:80"), "{url}");
            let (identity, ..) = permitted(h);
            assert!(ids.resolve(&identity, now()).is_some(), "{url}");
        }
        for (url, target) in [
            ("http://evil.example/", "evil.example:80"),
            ("http://evil.example:18080/", "evil.example:18080"),
        ] {
            let h = asked(&pdp, Some(&w), &ids, &client(), WebAsk::Fetch(url));
            let reason = format!("web.fetch: {target} is not one of the web sites");
            assert_eq!(
                refusal(&h),
                Some(("site", reason.as_str(), "unauthorized")),
                "{url}"
            );
            assert_eq!(h.target.as_deref(), Some(target));
        }
        for url in ["http://127.0.0.1:18080/", "https://127.0.0.1:18080/"] {
            let h = asked(&pdp, Some(&w), &ids, &client(), WebAsk::Fetch(url));
            assert_eq!(h.target.as_deref(), Some("127.0.0.1:18080"));
            let (identity, ..) = permitted(h);
            let grant = ids.resolve(&identity, now()).unwrap();
            assert_eq!(grant.sites, [site("127.0.0.1:18080")], "{url}");
        }
    }

    #[test]
    fn a_url_with_userinfo_is_refused() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let w = web(None);
        for (url, why) in [
            ("https://user@example.com/", USERINFO),
            ("https://:pass@example.com/", USERINFO),
            ("ftp://example.com/", SCHEME),
            ("file:///etc/passwd", SCHEME),
            ("example.com/", NOT_A_URL),
            ("https://ex ample.com/", NOT_A_URL),
            ("https://under_score.example/", NOT_A_URL),
        ] {
            let h = asked(&pdp, Some(&w), &ids, &client(), WebAsk::Fetch(url));
            assert_eq!(refusal(&h), Some(("url", why, "unauthorized")), "{url}");
        }
        assert!(ids.is_empty());
    }

    #[test]
    fn a_url_whose_host_is_star_is_refused_under_a_star_site() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let mut w = web(None);
        w.sites = vec![site("*")];
        for url in ["http://*/", "https://*:8443/", "https://*/x"] {
            let h = asked(&pdp, Some(&w), &ids, &client(), WebAsk::Fetch(url));
            assert_eq!(
                refusal(&h),
                Some(("url", NOT_A_URL, "unauthorized")),
                "{url}"
            );
            assert_eq!(h.target, None, "{url}");
        }
        assert!(ids.is_empty());
        let (_, _, url, ..) = permitted(asked(
            &pdp,
            Some(&w),
            &ids,
            &client(),
            WebAsk::Fetch("http://example.com/"),
        ));
        assert_eq!(url, "http://example.com/");
    }

    #[test]
    fn an_address_target_is_bracketed_and_decided() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let mut w = web(None);
        w.sites.push(site("[2001:db8::1]"));
        let h = asked(
            &pdp,
            Some(&w),
            &ids,
            &client(),
            WebAsk::Fetch("https://[2001:db8::1]/"),
        );
        assert_eq!(h.target.as_deref(), Some("[2001:db8::1]:443"));
        let (identity, ..) = permitted(h);
        assert_eq!(
            ids.resolve(&identity, now()).unwrap().sites,
            [site("[2001:db8::1]:443")]
        );
    }

    #[tokio::test]
    async fn search_identity_reaches_only_the_backend() {
        let (_g, pdp) = pdp();
        let ids = Arc::new(ProxyIdentities::new(64, 64));
        let w = web(Some(SearchBackend::DuckDuckGo));
        let h = asked(&pdp, Some(&w), &ids, &client(), WebAsk::Search("rust lang"));
        assert_eq!(h.action, "web.search");
        assert_eq!(h.target.as_deref(), Some("html.duckduckgo.com:443"));
        assert_eq!(h.query_bytes, Some(9));
        let (identity, proxy, url, ..) = permitted(h);
        assert_eq!(proxy, w.proxy);
        assert_eq!(url, "https://html.duckduckgo.com/html/?q=rust%20lang");
        let grant = ids.resolve(&identity, now()).unwrap();
        assert_eq!(grant.origin, GrantOrigin::Web(WebAction::Search));
        assert_eq!(grant.sites, [site("html.duckduckgo.com:443")]);
        let ch = channel(&pdp, &ids, w);
        assert!(matches!(
            connect(&ch, &identity, "html.duckduckgo.com", 443).await,
            ProxyReply::Admit { .. }
        ));
        let other = channel(
            &pdp,
            &ids,
            web(Some(searxng("https://search.example.com/"))),
        );
        assert_eq!(
            refused_at(&other, &identity, "html.duckduckgo.com", 443)
                .await
                .0,
            "site"
        );
        let unsearched = channel(&pdp, &ids, web(None));
        assert_eq!(
            refused_at(&unsearched, &identity, "html.duckduckgo.com", 443)
                .await
                .0,
            "site"
        );
    }

    #[test]
    fn a_searxng_search_is_built_under_its_url_and_needs_no_web_sites_entry() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        for (base, built, target) in [
            (
                "https://search.example.com/",
                "https://search.example.com/search?format=json&q=a%2Bb%20c%26d%3D%C3%A9",
                "search.example.com:443",
            ),
            (
                "https://search.example.com:8443/searx/",
                "https://search.example.com:8443/searx/search?format=json&q=a%2Bb%20c%26d%3D%C3%A9",
                "search.example.com:8443",
            ),
            (
                "https://search.example.com/searx",
                "https://search.example.com/searx/search?format=json&q=a%2Bb%20c%26d%3D%C3%A9",
                "search.example.com:443",
            ),
        ] {
            let h = asked(
                &pdp,
                Some(&web(Some(searxng(base)))),
                &ids,
                &client(),
                WebAsk::Search("a+b c&d=é"),
            );
            assert_eq!(h.target.as_deref(), Some(target));
            assert_eq!(permitted(h).2, built, "{base}");
        }
    }

    #[tokio::test]
    async fn search_identity_for_a_fetch_site_is_refused_at_stage_site() {
        let (_g, pdp) = pdp();
        let ids = Arc::new(ProxyIdentities::new(64, 64));
        let w = web(Some(SearchBackend::DuckDuckGo));
        let h = asked(&pdp, Some(&w), &ids, &client(), WebAsk::Search("q"));
        let (identity, ..) = permitted(h);
        let ch = channel(&pdp, &ids, w);
        assert_eq!(
            refused_at(&ch, &identity, "example.com", 443).await,
            (
                "site".into(),
                "net.connect: example.com:443 is not one of the grant's sites".into()
            )
        );
    }

    #[tokio::test]
    async fn net_connect_without_web_fetch_is_stage_grant() {
        for (term, ask, host) in [
            (
                "web.fetch",
                WebAsk::Fetch("https://example.com/"),
                "example.com",
            ),
            ("web.search", WebAsk::Search("q"), "html.duckduckgo.com"),
        ] {
            let (_g, pdp) = pdp();
            let ids = Arc::new(ProxyIdentities::new(64, 64));
            let w = web(Some(SearchBackend::DuckDuckGo));
            let (identity, ..) = permitted(asked(&pdp, Some(&w), &ids, &client(), ask));
            let (_h, _o, without) = pdp_without(term);
            let ch = channel(&without, &ids, w.clone());
            assert_eq!(
                refused_at(&ch, &identity, host, 443).await,
                ("grant".into(), format!("role user: no rule for {term}")),
                "{term}"
            );
            let h = asked(&without, Some(&w), &ids, &client(), ask);
            assert_eq!(
                refusal(&h),
                Some((
                    "grant",
                    format!("role user: no rule for {term}").as_str(),
                    "unauthorized"
                ))
            );
        }
    }

    #[test]
    fn no_web_section_refuses_both_with_unauthorized() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        for ask in [WebAsk::Fetch("https://example.com/"), WebAsk::Search("q")] {
            let h = asked(&pdp, None, &ids, &client(), ask);
            assert_eq!(
                refusal(&h),
                Some(("config", NOT_CONFIGURED, "unauthorized"))
            );
        }
        let h = asked(&pdp, Some(&web(None)), &ids, &client(), WebAsk::Search("q"));
        assert_eq!(refusal(&h), Some(("config", NO_SEARCH, "unauthorized")));
        assert_eq!(h.query_bytes, Some(1));
        assert!(ids.is_empty());
    }

    #[test]
    fn remote_lane_is_refused() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let asker = Asker {
            lane: Lane::Remote,
            ..client()
        };
        let w = web(Some(SearchBackend::DuckDuckGo));
        for ask in [WebAsk::Fetch("https://example.com/"), WebAsk::Search("q")] {
            let h = asked(&pdp, Some(&w), &ids, &asker, ask);
            assert_eq!(refusal(&h), Some(("lane", OFF_LANE, "unauthorized")));
        }
        assert!(ids.is_empty());
    }

    #[test]
    fn agent_fetch_without_a_task_is_refused() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let asker = Asker {
            uid: 2001,
            stamped: Some((AgentId::parse("hobi").unwrap(), None)),
            ..client()
        };
        let h = asked(
            &pdp,
            Some(&web(None)),
            &ids,
            &asker,
            WebAsk::Fetch("https://example.com/"),
        );
        assert_eq!(refusal(&h), Some(("task", NO_TASK, "unauthorized")));
        assert!(ids.is_empty());
    }

    struct Stub(Option<maknae_security::Verdict>);

    impl crate::workspace::PinnedPolicy for Stub {
        fn tools(&self) -> &maknae_config::ToolsCatalog {
            unreachable!()
        }
        fn decide(&self, _: &Request) -> maknae_security::Decided {
            maknae_security::Decided {
                verdict: self.0.clone().unwrap(),
                role: Some("user"),
                rule: None,
            }
        }
        fn mount(
            &self,
            _: &crate::workspace::SubjectFacts<'_>,
            _: &str,
            _: crate::workspace::MountMode,
        ) -> crate::workspace::MountDecision {
            unreachable!()
        }
    }

    impl CatalogNow for Stub {
        fn catalog_now(
            &self,
            _: u32,
            _: &maknae_config::ForgeSet,
        ) -> Result<
            Arc<maknae_authz_basic::catalog::SubjectCatalog>,
            maknae_authz_basic::catalog::CatalogError,
        > {
            unreachable!()
        }
        fn catalog_stamp(
            &self,
            _: u32,
            _: &maknae_config::ForgeSet,
        ) -> Option<maknae_proto::CatalogDigest> {
            None
        }
        fn forge_credentials(&self, _: u32) -> Vec<maknae_proto::CredentialRef> {
            Vec::new()
        }
        fn with_pinned_tools(
            &self,
            f: &mut dyn FnMut(Option<&crate::composition::PinnedTools<'_>>),
        ) {
            match self.0 {
                Some(_) => f(Some(&crate::composition::PinnedTools(self))),
                None => f(None),
            }
        }
    }

    #[test]
    fn a_pdp_that_pins_nothing_or_asks_an_obligation_refuses() {
        let ids = ProxyIdentities::new(64, 64);
        let fetch = |pdp: &Stub| {
            handle(
                pdp,
                Some(&web(None)),
                &ids,
                &client(),
                WebAsk::Fetch("https://example.com/"),
                &mut || None,
                now(),
            )
        };
        assert_eq!(
            refusal(&fetch(&Stub(None))),
            Some(("policy", NO_PIN, "unauthorized"))
        );
        let mut params = Attributes::new();
        params.insert("k", AttrValue::Str("v".into()));
        let asks = maknae_security::Verdict::Permit {
            obligations: vec![maknae_security::Obligation {
                id: "sentinel-566-obligation".into(),
                params,
            }],
        };
        let h = fetch(&Stub(Some(asks)));
        assert_eq!(
            refusal(&h),
            Some((
                "policy",
                "unhonorable obligation: sentinel-566-obligation",
                "unauthorized"
            ))
        );
        assert_eq!(h.role, Some("user"));
        assert!(ids.is_empty());
        let plain = maknae_security::Verdict::Permit {
            obligations: Vec::new(),
        };
        assert!(refusal(&fetch(&Stub(Some(plain)))).is_none());
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn a_deadline_past_the_clocks_range_is_unavailable() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let mut w = web(None);
        w.timeout_ms = u64::MAX;
        let h = handle(
            &*pdp,
            Some(&w),
            &ids,
            &client(),
            WebAsk::Fetch("https://example.com/"),
            &mut || None,
            UNIX_EPOCH + Duration::from_secs(i64::MAX as u64 - 1),
        );
        assert_eq!(refusal(&h), Some(("unavailable", NO_EXPIRY, "unavailable")));
        assert!(ids.is_empty());
    }

    #[test]
    fn a_composition_refusal_names_its_stage() {
        for (reason, stage) in [
            (
                "web.fetch: a.example:443 is not one of the web sites",
                "site",
            ),
            (
                "web.search: a.example:443 is not one of the web sites",
                "site",
            ),
            ("role user: no rule for web.fetch", "grant"),
            ("role user: no rule for web.search", "grant"),
            ("denied by role grant web.fetch", "grant"),
            ("subject contained: role=adversary", "policy"),
            (
                "web.fetch: a.example:443 is not one of the web sites.",
                "policy",
            ),
        ] {
            assert_eq!(denied_at(reason), stage, "{reason}");
        }
    }

    fn base() -> AuditRecord {
        crate::run::request_outcome_record(
            "h",
            "s",
            nobody(),
            None,
            None,
            None,
            None,
            0,
            0,
            ("placeholder", None, None),
            ("placeholder", "placeholder", "placeholder"),
            &serde_json::json!({}),
        )
    }

    #[test]
    fn the_query_and_path_are_not_recorded() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let w = web(Some(SearchBackend::DuckDuckGo));
        for (ask, action, target, bytes) in [
            (
                WebAsk::Fetch("https://example.com/sentinel-566-path?sentinel-566-q=1"),
                "web.fetch",
                "example.com:443",
                None,
            ),
            (
                WebAsk::Search("sentinel-566-query"),
                "web.search",
                "html.duckduckgo.com:443",
                Some(18),
            ),
        ] {
            let h = asked(&pdp, Some(&w), &ids, &client(), ask);
            let Outcome::Permitted {
                payload,
                invocation,
            } = &h.outcome
            else {
                panic!("not permitted");
            };
            let Payload::WebPermitted { identity, .. } = &**payload else {
                panic!("not a web permit");
            };
            let identity = identity.as_str().to_owned();
            let rec = recorded(base(), &h);
            let text = maknae_audit_append::canonical_json(&rec).unwrap();
            assert!(!text.contains("sentinel-566"), "{text}");
            assert!(!text.contains(&identity), "{text}");
            assert!(!format!("{rec:?}").contains("sentinel-566"));
            assert_eq!(rec.action, action);
            assert_eq!(
                (
                    rec.outcome.result.as_str(),
                    rec.outcome.reason.as_str(),
                    rec.outcome.posture.as_str()
                ),
                ("permit", "authorized", "authorized")
            );
            assert_eq!(rec.subject.role.as_deref(), Some("user"));
            assert!(rec.rule.is_some());
            assert_eq!(rec.object.as_deref(), Some(target));
            assert_eq!(
                rec.web,
                Some(WebAudit {
                    invocation: Some(invocation.to_hex()),
                    stage: None,
                    query_bytes: bytes
                })
            );
        }
    }

    #[test]
    fn tool_origin_behaviour_is_unchanged() {
        let granted = [site("example.com"), site("192.0.2.7:8443")];
        let tools = maknae_config::ToolsCatalog::parse_with(
            "schema_version: 1\ntools:\n  t:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    network: { via: maknae-proxy, sites: [\"example.com\"] }\n    commands:\n      echo: { subcommands: [\"hi *\"] }\n",
            &maknae_config::GrammarSet::empty(),
        )
        .unwrap();
        let w = web(Some(SearchBackend::DuckDuckGo));
        for web in [None, Some(&w)] {
            assert_eq!(
                crate::proxy_socket::installed_sites(
                    &tools,
                    web,
                    &GrantOrigin::Tool("t".into()),
                    &granted
                ),
                [site("example.com")]
            );
        }
    }

    #[test]
    fn the_parsers_normal_forms_are_decided_as_their_normal_form() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let w = web(None);
        let fetch =
            |w: &WebConfig, url: &str| asked(&pdp, Some(w), &ids, &client(), WebAsk::Fetch(url));
        let h = fetch(&w, "https://0x7f.1/");
        assert_eq!(h.target.as_deref(), Some("127.0.0.1:443"));
        assert_eq!(
            refusal(&h),
            Some((
                "site",
                "web.fetch: 127.0.0.1:443 is not one of the web sites",
                "unauthorized"
            ))
        );
        let mut addressed = web(None);
        addressed.sites.push(site("127.0.0.1"));
        let (_, _, url, ..) = permitted(fetch(&addressed, "https://0x7f.1/"));
        assert_eq!(url, "https://127.0.0.1/");
        for (asked_url, normal) in [
            ("https://exa%6Dple.com/", "https://example.com/"),
            ("https:\\\\example.com\\x", "https://example.com/x"),
            ("https://EXAMPLE.com:443/", "https://example.com/"),
        ] {
            let h = fetch(&w, asked_url);
            assert_eq!(h.target.as_deref(), Some("example.com:443"), "{asked_url}");
            assert_eq!(permitted(h).2, normal, "{asked_url}");
        }
        for refused in [
            "https://example.com./",
            "https://*.example.com/",
            "https://example.com:0/",
        ] {
            let h = fetch(&w, refused);
            assert_eq!(
                refusal(&h),
                Some(("url", NOT_A_URL, "unauthorized")),
                "{refused}"
            );
            assert_eq!(h.target, None);
        }
        assert_eq!(ids.len(), 4);
    }

    #[test]
    fn a_task_stopped_before_the_decision_gets_no_identity() {
        let (_g, pdp) = pdp();
        let ids = ProxyIdentities::new(64, 64);
        let store = Arc::new(crate::task::TaskStore::new());
        let cited = crate::test_fixtures::cited_task_in(&store, "hobi", 2001, Vec::new());
        let hobi = AgentId::parse("hobi").unwrap();
        let desired = crate::desired::Desired::in_memory(1).unwrap();
        let view = crate::enrollment::FixedEnrollment([(hobi.clone(), 2001)].into());
        let guards =
            crate::desired::guard::Guards::new(desired, Arc::clone(&store), Arc::new(view));
        let mut guard = guards.guard(2001, Some(&hobi), Some(&TaskStamp::of(&cited)), 0);
        let asker = Asker {
            uid: 2001,
            stamped: Some((hobi.clone(), Some(TaskStamp::of(&cited)))),
            ..client()
        };
        let mut fetch = || {
            handle(
                &*pdp,
                Some(&web(None)),
                &ids,
                &asker,
                WebAsk::Fetch("https://example.com/"),
                &mut || guard.check(),
                now(),
            )
        };
        assert!(refusal(&fetch()).is_none());
        assert_eq!(ids.len(), 1);
        store
            .stop(&cited.signed.task.task_id, &maknae_proto::Tasker::Uid(1000))
            .unwrap();
        let h = fetch();
        assert_eq!(
            refusal(&h),
            Some(("task", "stopped (task-closed)", "unauthorized"))
        );
        assert_eq!(h.role, Some("user"));
        assert_eq!(ids.len(), 1);
    }

    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<AuditRecord>>);

    impl AuditEmit for Recorder {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            self.0.lock().unwrap().push(rec.clone());
            async { Ok(()) }
        }
    }

    #[tokio::test]
    async fn a_verb_that_is_not_a_web_verb_is_recorded_and_refused() {
        use tokio::io::AsyncReadExt;
        let (_g, pdp) = pdp();
        let emit = Arc::new(Recorder::default());
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let seq = maknae_audit_append::Seq::new();
        let au = serde_json::json!({});
        let trail = Trail {
            emit: &emit,
            cfg: &cfg,
            class: maknae_proto::FrameClass::Attempt,
            host: "h",
            socket: "s",
            uid: nobody(),
            peer_uri: None,
            peer_user: None,
            session_id: 1,
            seq: &seq,
            au3_1: &au,
            unseen: std::sync::Mutex::new(None),
            since: 0,
        };
        let ids = Arc::new(ProxyIdentities::new(64, 64));
        let deciding = WebDeciding {
            authorizer: Arc::clone(&pdp),
            web: Some(Arc::new(web(None))),
            proxies: Arc::clone(&ids),
            lane: Lane::Local,
            stamped: None,
            guard: crate::desired::guard::Guards::unstopped().guard(nobody(), None, None, 0),
            timeout: Duration::from_secs(5),
        };
        let (mut ours, mut theirs) = tokio::io::duplex(1 << 16);
        serve_web_verb(&mut ours, &trail, Verb::Ping, deciding).await;
        drop(ours);
        let mut written = Vec::new();
        theirs.read_to_end(&mut written).await.unwrap();
        assert!(!written.is_empty());
        let recs = emit.0.lock().unwrap().clone();
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(recs[0].action, "liveness.ping");
        assert_eq!(
            (
                recs[0].outcome.result.as_str(),
                recs[0].outcome.reason.as_str()
            ),
            ("deny", NOT_WEB)
        );
        assert!(ids.is_empty());
    }

    /// A recorder that runs `then` as it appends the permit record.
    struct HoldsThePermit {
        recs: Recorder,
        then: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl AuditEmit for HoldsThePermit {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            if rec.outcome.reason == "authorized" {
                if let Some(then) = self.then.lock().unwrap().take() {
                    then();
                }
            }
            self.recs.emit(rec)
        }
    }

    #[tokio::test]
    async fn a_web_identity_is_not_released_once_its_runs_cut_has_retired() {
        use tokio::io::AsyncReadExt;
        let (_g, pdp) = pdp();
        let desired = crate::desired::Desired::in_memory(1).unwrap();
        let store = Arc::new(crate::task::TaskStore::new().with_cut_log(desired.clone()));
        let cited = crate::test_fixtures::cited_task_in(&store, "hobi", 2001, Vec::new());
        let hobi = AgentId::parse("hobi").unwrap();
        let view = Arc::new(crate::enrollment::FixedEnrollment(
            [(hobi.clone(), 2001)].into(),
        ));
        let guards = crate::desired::guard::Guards::new(
            Arc::clone(&desired),
            Arc::clone(&store),
            view.clone(),
        );
        let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let then = {
            let (store, desired, retired) = (
                Arc::clone(&store),
                Arc::clone(&desired),
                Arc::clone(&retired),
            );
            let id = cited.signed.task.task_id;
            move || {
                store.stop(&id, &maknae_proto::Tasker::Uid(1000)).unwrap();
                desired.refresh(&store, &*view);
                let empty = desired.kernel().borrow().is_empty();
                retired.store(empty, std::sync::atomic::Ordering::SeqCst);
            }
        };
        let emit = Arc::new(HoldsThePermit {
            recs: Recorder::default(),
            then: std::sync::Mutex::new(Some(Box::new(then))),
        });
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let seq = maknae_audit_append::Seq::new();
        let au = serde_json::json!({});
        let trail = Trail {
            emit: &emit,
            cfg: &cfg,
            class: maknae_proto::FrameClass::Attempt,
            host: "h",
            socket: "s",
            uid: 2001,
            peer_uri: None,
            peer_user: None,
            session_id: 1,
            seq: &seq,
            au3_1: &au,
            unseen: std::sync::Mutex::new(None),
            since: 0,
        };
        let stamp = TaskStamp::of(&cited);
        let deciding = WebDeciding {
            authorizer: Arc::clone(&pdp),
            web: Some(Arc::new(web(None))),
            proxies: Arc::new(ProxyIdentities::new(64, 64)),
            lane: Lane::Local,
            stamped: Some((hobi.clone(), Some(stamp.clone()))),
            guard: guards.guard(2001, Some(&hobi), Some(&stamp), 0),
            timeout: Duration::from_secs(5),
        };
        let verb = Verb::WebFetch {
            url: SecretText::new("https://example.com/"),
            conversation: None,
        };
        let (mut ours, mut theirs) = tokio::io::duplex(1 << 16);
        serve_web_verb(&mut ours, &trail, verb, deciding).await;
        drop(ours);
        let mut written = Vec::new();
        theirs.read_to_end(&mut written).await.unwrap();
        assert!(
            retired.load(std::sync::atomic::Ordering::SeqCst),
            "the stop's cut has retired before the release"
        );
        let (_, body) = maknae_proto::read_frame_zeroizing(
            &mut written.as_slice(),
            &maknae_proto::FrameCaps::responses(1 << 16),
        )
        .await
        .unwrap();
        let answer = maknae_proto::decode_response(&body).unwrap();
        assert!(
            matches!(&answer.result, maknae_proto::RespResult::Err(e)
                if e.code == maknae_proto::ProtoErrCode::Unauthorized),
            "{answer:?}"
        );
        let said: Vec<_> = emit
            .recs
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|r| (r.outcome.result.clone(), r.outcome.reason.clone()))
            .collect();
        assert_eq!(
            said,
            [
                ("permit".to_owned(), "authorized".to_owned()),
                ("deny".to_owned(), "stopped (task-closed)".to_owned())
            ]
        );
    }
}
