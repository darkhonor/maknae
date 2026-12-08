//! #566 part 4: `web.fetch` and `web.search` are decided by `maknaed`, answered with a minted
//! identity on a permit, and refused with the one uniform `Unauthorized` otherwise.
mod common;
use common::{Fixture, Records};
use maknae_audit_append::AuditRecord;
use maknae_proto::{Payload, ProtoErrCode, RespResult, SecretText, Verb};
use std::sync::Arc;

const WEB_ROLE: &str = "roles:\n  user:\n    allow: [\"web.fetch\", \"web.search\"]\n";

fn web() -> maknae_config::WebConfig {
    maknae_config::WebConfig {
        proxy: "127.0.0.1:8899".parse().unwrap(),
        sites: vec![maknae_config::Site::parse("example.com").unwrap()],
        max_bytes: 65_536,
        timeout_ms: 15_000,
        search: Some(maknae_config::SearchBackend::DuckDuckGo),
    }
}

fn fetch(url: &str) -> Verb {
    Verb::WebFetch {
        url: SecretText::new(url),
        conversation: None,
    }
}

fn search(query: &str) -> Verb {
    Verb::WebSearch {
        query: SecretText::new(query),
        conversation: None,
    }
}

async fn answer(fx: &Fixture, verb: Verb) -> (maknae_proto::Response, Vec<AuditRecord>) {
    let records = Records::new(0);
    let (client, task, raw) = fx.start(verb, None, Arc::clone(&records));
    let bytes = Fixture::exchange_raw(client, task, &raw).await;
    let mut cursor = bytes.as_slice();
    let frame = common::read_frame(&mut cursor, 1 << 22)
        .await
        .expect("one frame");
    let recs = records
        .snapshot()
        .into_iter()
        .filter(|r| r.event == "request")
        .collect();
    (maknae_proto::decode_response(&frame).unwrap(), recs)
}

#[tokio::test]
async fn no_web_section_refuses_both_with_unauthorized() {
    let fx = Fixture::with_policy("web-566-off", "Read", WEB_ROLE);
    for verb in [fetch("https://example.com/"), search("sentinel-566-query")] {
        let (response, recs) = answer(&fx, verb).await;
        assert!(
            matches!(response.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
            "{response:?}"
        );
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(recs[0].outcome.reason, "web tools are not configured");
        assert_eq!(
            recs[0].web.as_ref().unwrap().stage.as_deref(),
            Some("config")
        );
    }
    assert!(fx.proxies().is_empty());
}

#[tokio::test]
async fn a_permitted_fetch_and_search_answer_web_permitted_and_are_recorded() {
    let fx = Fixture::with_policy("web-566-on", "Read", WEB_ROLE).with_web(web());
    for (verb, action, target, url) in [
        (
            fetch("https://example.com/sentinel-566-path"),
            "web.fetch",
            "example.com:443",
            "https://example.com/sentinel-566-path",
        ),
        (
            search("sentinel-566-query"),
            "web.search",
            "html.duckduckgo.com:443",
            "https://html.duckduckgo.com/html/?q=sentinel-566-query",
        ),
    ] {
        let (response, recs) = answer(&fx, verb).await;
        let RespResult::Ok(Payload::WebPermitted {
            identity,
            proxy,
            url: got,
            max_bytes,
            deadline_ms,
        }) = response.result
        else {
            panic!("{response:?} {recs:?}");
        };
        assert_eq!(proxy, web().proxy);
        assert_eq!(got.expose(), url);
        assert_eq!((max_bytes, deadline_ms), (65_536, 15_000));
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(recs[0].action, action);
        assert_eq!(recs[0].outcome.result, "permit");
        assert_eq!(recs[0].object.as_deref(), Some(target));
        let text = maknae_audit_append::canonical_json(&recs[0]).unwrap();
        assert!(!text.contains("sentinel-566"), "{text}");
        assert!(!text.contains(identity.as_str()), "{text}");
    }
    assert_eq!(fx.proxies().len(), 2);
}

#[tokio::test]
async fn an_unlisted_site_is_refused_with_unauthorized_and_its_stage_recorded() {
    let fx = Fixture::with_policy("web-566-unlisted", "Read", WEB_ROLE).with_web(web());
    let (response, recs) = answer(&fx, fetch("https://evil.example/")).await;
    assert!(
        matches!(response.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
        "{response:?}"
    );
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].outcome.result, "deny");
    assert_eq!(recs[0].object.as_deref(), Some("evil.example:443"));
    assert_eq!(recs[0].web.as_ref().unwrap().stage.as_deref(), Some("site"));
    assert!(fx.proxies().is_empty());
}

#[tokio::test]
async fn a_malformed_conversation_is_refused_before_any_decision() {
    let fx = Fixture::with_policy("web-566-conv", "Read", WEB_ROLE).with_web(web());
    let verb = Verb::WebFetch {
        url: SecretText::new("https://example.com/"),
        conversation: Some("not a conversation".into()),
    };
    let (response, recs) = answer(&fx, verb).await;
    assert!(
        matches!(response.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
        "{response:?}"
    );
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        recs[0].outcome.reason,
        "web: malformed request: conversation id"
    );
    assert_eq!(recs[0].object, None);
    assert!(fx.proxies().is_empty());
}

#[tokio::test]
async fn a_full_identity_map_refuses_web_fetch_unavailable_and_records_the_full_reason_once() {
    let fx = Fixture::with_policy("web-784-full", "Read", WEB_ROLE)
        .with_web(web())
        .with_proxy_caps(1, 1);
    let (response, _) = answer(&fx, fetch("https://example.com/")).await;
    assert!(
        matches!(
            response.result,
            RespResult::Ok(Payload::WebPermitted { .. })
        ),
        "{response:?}"
    );
    let (response, recs) = answer(&fx, fetch("https://example.com/")).await;
    assert!(
        matches!(response.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
        "{response:?}"
    );
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].action, "web.fetch");
    assert_eq!(recs[0].outcome.result, "deny");
    assert_eq!(
        recs[0].outcome.reason,
        "web: the proxy identity map is full"
    );
    assert_eq!(recs[0].outcome.posture, "unavailable");
    assert_eq!(fx.proxies().len(), 1);
}
