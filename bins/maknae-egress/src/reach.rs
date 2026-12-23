//! Reach frames (ADR-0037 d7) wired to `maknae-deputy`'s driver: the loaded
//! `minting.yaml`, mint's signer and GitHub client, the forge opener and one
//! process-wide permit gate.

use crate::serve::ReachFrames;
use maknae_config::{EgressBounds, MintingFile};
use maknae_deputy::mint::github::GithubClient;
use maknae_deputy::mint::signer::{SignError, Signer};
use maknae_deputy::reach::admit::ReachConfig;
use maknae_deputy::reach::drive::{reach_unless_stopped, ReachDeps, ReachGate};
use maknae_deputy::unseal::ForgeOpener;
use maknae_proto::{ReachRefusal, ReachReply, ReachRequest};
use std::future::Future;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) struct EgressReach<S, O> {
    file: Option<MintingFile>,
    minter: Option<Arc<S>>,
    opener: Arc<O>,
    github: Option<GithubClient>,
    bounds: Arc<EgressBounds>,
    gate: ReachGate,
    rt: tokio::runtime::Handle,
    journal: fn(&str),
}

pub(crate) struct Parts<S, O> {
    pub(crate) file: Option<MintingFile>,
    pub(crate) minter: Option<Arc<S>>,
    pub(crate) opener: Arc<O>,
    pub(crate) github: Option<GithubClient>,
    pub(crate) bounds: Arc<EgressBounds>,
    pub(crate) rt: tokio::runtime::Handle,
    pub(crate) journal: fn(&str),
}

impl<S, O> EgressReach<S, O> {
    pub(crate) fn new(p: Parts<S, O>) -> Self {
        Self {
            file: p.file,
            minter: p.minter,
            opener: p.opener,
            github: p.github,
            bounds: p.bounds,
            gate: ReachGate::new(),
            rt: p.rt,
            journal: p.journal,
        }
    }
}

/// Mint's signer when the minter is up; otherwise every sign is refused,
/// though admission never reaches one without it.
struct MinterSigner<'a, S>(Option<&'a S>);

impl<S: Signer + Sync> Signer for MinterSigner<'_, S> {
    fn sign(
        &self,
        mount: &str,
        key: &str,
        input: &[u8],
    ) -> impl Future<Output = Result<Zeroizing<Vec<u8>>, SignError>> + Send {
        let signer = self.0;
        async move {
            match signer {
                Some(s) => s.sign(mount, key, input).await,
                None => Err(SignError),
            }
        }
    }
}

impl<S, O> ReachFrames for EgressReach<S, O>
where
    S: Signer + Send + Sync,
    O: ForgeOpener + Send + Sync,
{
    fn reach(&self, req: &ReachRequest, stopped: &dyn Fn() -> bool) -> ReachReply {
        let Some(github) = &self.github else {
            (self.journal)("reach is unavailable: the GitHub client could not be built");
            return ReachReply::Refused(ReachRefusal::Unanswered);
        };
        let cfg = ReachConfig {
            file: self.file.as_ref(),
            minter_ready: self.minter.is_some(),
            bounds: &self.bounds,
        };
        let signer = MinterSigner(self.minter.as_deref());
        let mut log = |l: &str| (self.journal)(l);
        let mut d = ReachDeps {
            signer: &signer,
            opener: &*self.opener,
            github,
            gate: &self.gate,
            clock: &crate::minting::unix_now,
            journal: &mut log,
        };
        crate::serve::block_on_connection(
            &self.rt,
            reach_unless_stopped(req, &cfg, &mut d, stopped),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_frames::{agent_reach, bounds, tasker_reach};
    use maknae_deputy::mint::signer::FakeSigner;
    use maknae_deputy::unseal::{ForgeOpenRequest, OpenFailure};
    use std::io::{Read, Write};
    use std::sync::Mutex;

    const REPO_PUSH: &str = r#"{"id":1,"full_name":"o/r","permissions":{"admin":false,"maintain":false,"push":true,"triage":true,"pull":true}}"#;
    const APIS: &str = concat!(
        "apis:\n",
        "  github.example:\n",
        "    provider: github\n",
        "    api: https://api.github.example\n",
    );

    thread_local! {
        static LINES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn record(line: &str) {
        LINES.with(|l| l.borrow_mut().push(line.to_owned()));
    }

    fn recorded() -> Vec<String> {
        LINES.with(|l| std::mem::take(&mut *l.borrow_mut()))
    }

    struct Opener(Mutex<Vec<String>>);

    impl ForgeOpener for Opener {
        async fn open(
            &self,
            _sealed: &[u8],
            req: &ForgeOpenRequest<'_>,
        ) -> Result<maknae_io::MaknaeSecret, OpenFailure> {
            self.0.lock().unwrap().push(req.expected_path().to_owned());
            Ok(maknae_io::MaknaeSecret::new(Zeroizing::new("ghp_TASKERSENTINEL".into())).unwrap())
        }
    }

    fn one_answer(body: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                seen.extend_from_slice(&buf[..n]);
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(reply.as_bytes()).unwrap();
            String::from_utf8_lossy(&seen)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned()
        });
        (base, h)
    }

    fn rig(
        github: Option<GithubClient>,
        minter: Option<Arc<FakeSigner>>,
        rt: &tokio::runtime::Runtime,
    ) -> EgressReach<FakeSigner, Opener> {
        EgressReach::new(Parts {
            file: Some(
                maknae_config::minting_from_document(&maknae_config::load_str(APIS).unwrap())
                    .unwrap(),
            ),
            minter,
            opener: Arc::new(Opener(Mutex::new(vec![]))),
            github,
            bounds: Arc::new(bounds()),
            rt: rt.handle().clone(),
            journal: record,
        })
    }

    fn fips() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| maknae_crypto::init().unwrap());
    }

    #[test]
    fn a_tasker_frame_is_observed_through_the_driver_with_the_opened_token() {
        fips();
        let rt = crate::test_frames::runtime();
        let (base, stub) = one_answer(REPO_PUSH);
        let r = rig(Some(GithubClient::loopback_for_tests(&base)), None, &rt);
        recorded();
        let reply = r.reach(&tasker_reach("github.example"), &|| false);
        assert!(matches!(reply, ReachReply::Observed(_)), "{reply:?}");
        assert_eq!(stub.join().unwrap(), "GET /repos/o/r HTTP/1.1");
        assert_eq!(
            *r.opener.0.lock().unwrap(),
            ["maknae/users/alice/forges/github.example"]
        );
        let lines = recorded();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].ends_with(": observed"), "{lines:?}");
        assert!(!lines[0].contains("SENTINEL"), "{lines:?}");
    }

    #[test]
    fn without_a_minter_the_agent_side_has_no_forge_credential_and_signs_nothing() {
        fips();
        let rt = crate::test_frames::runtime();
        let r = rig(
            Some(GithubClient::loopback_for_tests("http://127.0.0.1:1")),
            None,
            &rt,
        );
        assert_eq!(
            r.reach(&agent_reach("github.example", "deploy"), &|| false),
            ReachReply::NoForgeCredential
        );
        let signer = MinterSigner::<FakeSigner>(None);
        assert_eq!(
            rt.block_on(signer.sign("transit", "k", b"x")),
            Err(SignError)
        );
    }

    const INSTALLATION: &str = r#"{"id":77,"account":{"login":"o"},"app_id":5834363,"permissions":{"contents":"write","metadata":"read","pull_requests":"write","issues":"write"},"repository_selection":"selected","suspended_at":null}"#;
    const GRANT: &str = r#"{"token":"ghs_REACH_SENTINEL","expires_at":"2026-11-23T01:00:00Z","permissions":{"metadata":"read"},"repository_selection":"selected"}"#;
    const LISTING: &str = r#"{"total_count":1,"repositories":[{"id":1,"name":"r","full_name":"o/r","private":true}]}"#;

    /// An App's forge for one agent-side reach, which applies `stop` as the listing arrives,
    /// while the reach holds its token. Joined, the request lines and their bearers.
    fn stopping_forge(
        stop_at: &'static str,
        calls: usize,
        stop: impl FnOnce() + Send + 'static,
    ) -> (String, std::thread::JoinHandle<Vec<(String, String)>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            let mut stop = Some(stop);
            let mut seen = Vec::new();
            for _ in 0..calls {
                let (mut s, _) = l.accept().unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&got).to_string();
                let line = text.lines().next().unwrap_or_default().to_owned();
                let bearer = text
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("authorization: Bearer ")
                            .or_else(|| l.strip_prefix("Authorization: Bearer "))
                    })
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let path = line.split(' ').nth(1).unwrap_or_default();
                if path.starts_with(stop_at) {
                    if let Some(stop) = stop.take() {
                        stop();
                    }
                }
                let (status, body) = match path {
                    "/app/installations/77" => ("200 OK", INSTALLATION),
                    "/app/installations/77/access_tokens" => ("201 Created", GRANT),
                    p if p.starts_with("/installation/repositories") => ("200 OK", LISTING),
                    _ => ("204 No Content", ""),
                };
                seen.push((line, bearer));
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
            seen
        });
        (base, h)
    }

    #[test]
    fn a_reach_stopped_between_forge_calls_makes_no_further_call_and_revokes_its_token() {
        fips();
        let rt = crate::test_frames::runtime();
        let turns = crate::turns::Turns::default();
        let (base, forge) = {
            let turns = turns.clone();
            stopping_forge("/app/installations/77/access_tokens", 3, move || {
                let coder = maknae_proto::desired::Resource::Agent("coder".into());
                assert_eq!(turns.replace(vec![coder]), 1);
            })
        };
        let r = EgressReach::new(Parts {
            file: Some(
                maknae_config::minting_from_document(
                    &maknae_config::load_str(crate::test_frames::MINTING_YAML).unwrap(),
                )
                .unwrap(),
            ),
            minter: Some(Arc::new(FakeSigner::signing(b"sig"))),
            opener: Arc::new(Opener(Mutex::new(vec![]))),
            github: Some(GithubClient::loopback_for_tests(&base)),
            bounds: Arc::new(bounds()),
            rt: rt.handle().clone(),
            journal: record,
        });
        recorded();
        let (out, reply) = crate::test_frames::served_frame_in(
            &maknae_proto::EgressFrame::Reach(agent_reach("github.example", "deploy")),
            None,
            &r,
            &turns,
        );
        let seen = forge.join().unwrap();
        assert_eq!(
            seen.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            [
                "GET /app/installations/77 HTTP/1.1",
                "POST /app/installations/77/access_tokens HTTP/1.1",
                "DELETE /installation/token HTTP/1.1",
            ]
        );
        assert_eq!(seen[2].1, "ghs_REACH_SENTINEL");
        assert_eq!(out, Err(crate::serve::ServeError::Stopped));
        assert_eq!(
            reply,
            Some(maknae_proto::EgressSocketReply::StoppedInFlight)
        );
        let lines = recorded();
        assert!(
            lines
                .iter()
                .any(|l| l.ends_with("reach outcome unknown: stopped")),
            "{lines:?}"
        );
    }

    #[test]
    fn a_reach_in_flight_when_the_stop_lands_is_answered_stopped_after_its_own_revokes() {
        fips();
        let rt = crate::test_frames::runtime();
        let turns = crate::turns::Turns::default();
        let (base, forge) = {
            let turns = turns.clone();
            stopping_forge("/installation/repositories", 4, move || {
                let coder = maknae_proto::desired::Resource::Agent("coder".into());
                assert_eq!(
                    turns.replace(vec![coder]),
                    1,
                    "the stop found the reach running"
                );
            })
        };
        let r = EgressReach::new(Parts {
            file: Some(
                maknae_config::minting_from_document(
                    &maknae_config::load_str(crate::test_frames::MINTING_YAML).unwrap(),
                )
                .unwrap(),
            ),
            minter: Some(Arc::new(FakeSigner::signing(b"sig"))),
            opener: Arc::new(Opener(Mutex::new(vec![]))),
            github: Some(GithubClient::loopback_for_tests(&base)),
            bounds: Arc::new(bounds()),
            rt: rt.handle().clone(),
            journal: record,
        });
        recorded();
        let (out, reply) = crate::test_frames::served_frame_in(
            &maknae_proto::EgressFrame::Reach(agent_reach("github.example", "deploy")),
            None,
            &r,
            &turns,
        );
        let seen = forge.join().unwrap();
        assert_eq!(
            seen.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            [
                "GET /app/installations/77 HTTP/1.1",
                "POST /app/installations/77/access_tokens HTTP/1.1",
                "GET /installation/repositories?per_page=100&page=1 HTTP/1.1",
                "DELETE /installation/token HTTP/1.1",
            ]
        );
        assert_eq!(
            seen[3].1, "ghs_REACH_SENTINEL",
            "the reach revoked its own token"
        );
        assert_eq!(out, Err(crate::serve::ServeError::Stopped));
        assert_eq!(
            reply,
            Some(maknae_proto::EgressSocketReply::StoppedInFlight)
        );
        assert_eq!(turns.running_covered(), 0);
        let lines = recorded();
        assert!(
            lines.iter().all(|l| !l.contains("could not be revoked")),
            "{lines:?}"
        );
    }

    #[test]
    fn without_a_github_client_a_reach_frame_is_unanswered() {
        let rt = crate::test_frames::runtime();
        let r = rig(None, Some(Arc::new(FakeSigner::signing(b"sig"))), &rt);
        recorded();
        assert_eq!(
            r.reach(&tasker_reach("github.example"), &|| false),
            ReachReply::Refused(ReachRefusal::Unanswered)
        );
        assert_eq!(
            recorded(),
            ["reach is unavailable: the GitHub client could not be built"]
        );
    }
}
