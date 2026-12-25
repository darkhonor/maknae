//! The `web` section: the sites the web tools may reach, the proxy they go through
//! and the byte and time bounds on one call. Absent means the web tools are off.

use crate::{ConfigError, Site, SiteHost, Value};
use crate::{Decision, Disclose, Field};
use std::net::SocketAddr;
use url::{Host, Url};

pub const WEB_SECTION: &str = "web";

pub(crate) const WEB_KEYS: [&str; 5] = ["proxy", "sites", "max_bytes", "timeout_ms", "search"];
const SEARCH_KEYS: [&str; 2] = ["engine", "url"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebConfig {
    pub proxy: SocketAddr,
    pub sites: Vec<Site>,
    pub max_bytes: u64,
    pub timeout_ms: u64,
    pub search: Option<SearchBackend>,
}

impl Disclose for WebConfig {
    const FIELDS: &'static [Field] = {
        let _ = |Self {
                     proxy,
                     sites,
                     max_bytes,
                     timeout_ms,
                     search,
                 }: &Self| {
            let _: &&SocketAddr = &proxy;
            let _: &&Vec<Site> = &sites;
            let _: &&u64 = &max_bytes;
            let _: &&u64 = &timeout_ms;
            let _: &&Option<SearchBackend> = &search;
        };
        &[
            // The loopback address of the proxy the web tools go through; deployment shape (#566).
            Field::Leaf("proxy", Decision::Disclose),
            // The sites the web tools may reach, each a host, optionally with a port (#566).
            Field::Each("sites", Decision::Disclose),
            // The most bytes one web call reads (#566).
            Field::Leaf("max_bytes", Decision::Disclose),
            // The bound on one web call (#566).
            Field::Leaf("timeout_ms", Decision::Disclose),
            // The search engine is an enum, not a leaf set; a SearXNG URL path can itself be a
            // deployment secret, so deny-by-default holds it back.
            Field::Leaf("search", Decision::Omit),
        ]
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchBackend {
    Searxng { url: Url },
    DuckDuckGo,
}

pub fn search_site(b: &SearchBackend) -> Site {
    match b {
        SearchBackend::DuckDuckGo => Site {
            host: SiteHost::Name("html.duckduckgo.com".to_string()),
            port: Some(443),
        },
        SearchBackend::Searxng { url } => Site {
            host: match url.host() {
                Some(Host::Domain(d)) => SiteHost::Name(d.to_string()),
                Some(Host::Ipv4(a)) => SiteHost::Addr(a.into()),
                Some(Host::Ipv6(a)) => SiteHost::Addr(a.into()),
                None => SiteHost::Name(String::new()),
            },
            port: Some(url.port_or_known_default().unwrap_or(443)),
        },
    }
}

fn invalid(reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidWeb(reason.into())
}

fn bound(entries: &[(String, Value)], key: &str) -> Result<u64, ConfigError> {
    match entries.iter().find(|(k, _)| k == key) {
        None => Err(invalid(format!("web.{key}: required"))),
        Some((_, Value::Int(n))) if *n > 0 => Ok(*n as u64),
        Some((_, Value::Int(_))) => Err(invalid(format!("web.{key}: must be positive"))),
        Some(_) => Err(invalid(format!("web.{key}: not an integer"))),
    }
}

fn proxy(entries: &[(String, Value)]) -> Result<SocketAddr, ConfigError> {
    match entries.iter().find(|(k, _)| k == "proxy") {
        None => Err(invalid("web.proxy: required")),
        Some((_, v)) => {
            crate::proxy_cfg::loopback_proxy_addr(v, "web.proxy", false, ConfigError::InvalidWeb)
        }
    }
}

fn sites(entries: &[(String, Value)]) -> Result<Vec<Site>, ConfigError> {
    let items = match entries.iter().find(|(k, _)| k == "sites") {
        None => return Err(invalid("web.sites: required")),
        Some((_, Value::Seq(items))) => items,
        Some(_) => return Err(invalid("web.sites: not a list")),
    };
    if items.is_empty() {
        return Err(invalid("web.sites: empty"));
    }
    items
        .iter()
        .map(|item| match item {
            Value::Str(s) => Site::parse(s).map_err(|e| invalid(format!("web.sites: {e}"))),
            _ => Err(invalid("web.sites: entry is not a string")),
        })
        .collect()
}

fn searxng_url(entries: &[(String, Value)]) -> Result<Url, ConfigError> {
    let text = match entries.iter().find(|(k, _)| k == "url") {
        None => return Err(invalid("web.search.url: required for searxng")),
        Some((_, Value::Str(s))) => s,
        Some(_) => return Err(invalid("web.search.url: not a string")),
    };
    let url = Url::parse(text).map_err(|_| invalid("web.search.url: not a URL"))?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return Err(invalid("web.search.url: not http or https"));
    }
    match url.host() {
        None => return Err(invalid("web.search.url: no host")),
        Some(Host::Domain(d)) if Site::parse(d).is_ok_and(|s| s.host == SiteHost::Any) => {
            return Err(invalid("web.search.url: the host is not a site"))
        }
        Some(_) => {}
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("web.search.url: carries userinfo"));
    }
    if url.query().is_some() {
        return Err(invalid("web.search.url: carries a query"));
    }
    if url.fragment().is_some() {
        return Err(invalid("web.search.url: carries a fragment"));
    }
    Ok(url)
}

fn search(v: &Value) -> Result<SearchBackend, ConfigError> {
    let entries = match v {
        Value::Map(entries) => entries,
        _ => return Err(invalid("web.search: not a map")),
    };
    crate::reject_unknown_keys("web.search", entries, &SEARCH_KEYS)?;
    let engine = match entries.iter().find(|(k, _)| k == "engine") {
        None => return Err(invalid("web.search.engine: required")),
        Some((_, Value::Str(s))) => s.as_str(),
        Some(_) => return Err(invalid("web.search.engine: not a string")),
    };
    match engine {
        "searxng" => Ok(SearchBackend::Searxng {
            url: searxng_url(entries)?,
        }),
        "duckduckgo" => {
            if entries.iter().any(|(k, _)| k == "url") {
                return Err(invalid("web.search.url: duckduckgo takes no url"));
            }
            Ok(SearchBackend::DuckDuckGo)
        }
        _ => Err(invalid("web.search.engine: not searxng or duckduckgo")),
    }
}

pub fn web_from_section(v: Option<&Value>) -> Result<Option<WebConfig>, ConfigError> {
    let entries = match v {
        None => return Ok(None),
        Some(Value::Map(entries)) => entries,
        Some(_) => return Err(invalid("web: not a map")),
    };
    crate::reject_unknown_keys(WEB_SECTION, entries, &WEB_KEYS)?;
    let search = entries
        .iter()
        .find(|(k, _)| k == "search")
        .map(|(_, v)| search(v))
        .transpose()?;
    Ok(Some(WebConfig {
        proxy: proxy(entries)?,
        sites: sites(entries)?,
        max_bytes: bound(entries, "max_bytes")?,
        timeout_ms: bound(entries, "timeout_ms")?,
        search,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(t: &str) -> Value {
        Value::Str(t.to_string())
    }

    fn map(pairs: Vec<(&str, Value)>) -> Value {
        Value::Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    fn base() -> Vec<(&'static str, Value)> {
        vec![
            ("proxy", s("127.0.0.1:8899")),
            ("sites", Value::Seq(vec![s("example.com")])),
            ("max_bytes", Value::Int(65536)),
            ("timeout_ms", Value::Int(15000)),
        ]
    }

    fn with(key: &str, v: Option<Value>) -> Value {
        let mut pairs: Vec<_> = base().into_iter().filter(|(k, _)| *k != key).collect();
        if let Some(v) = v {
            pairs.push((Box::leak(key.to_string().into_boxed_str()), v));
        }
        map(pairs)
    }

    fn refusal(v: &Value) -> String {
        match web_from_section(Some(v)) {
            Err(ConfigError::InvalidWeb(m)) => m,
            other => panic!("expected InvalidWeb, got {other:?}"),
        }
    }

    fn searched(search: Value) -> Result<Option<WebConfig>, ConfigError> {
        let mut pairs = base();
        pairs.push(("search", search));
        web_from_section(Some(&map(pairs)))
    }

    fn searxng(url: &str) -> Value {
        map(vec![("engine", s("searxng")), ("url", s(url))])
    }

    #[test]
    fn absent_section_is_none() {
        assert_eq!(web_from_section(None), Ok(None));
    }

    #[test]
    fn a_non_map_section_is_refused() {
        for v in [Value::Bool(true), Value::Null, s("on"), Value::Seq(vec![])] {
            assert_eq!(refusal(&v), "web: not a map", "{v:?}");
        }
    }

    #[test]
    fn a_full_section_is_carried() {
        let got = web_from_section(Some(&map(base()))).unwrap().unwrap();
        assert_eq!(got.proxy, "127.0.0.1:8899".parse().unwrap());
        assert_eq!((got.max_bytes, got.timeout_ms), (65536, 15000));
        assert_eq!(got.search, None);
        let v6 = with("proxy", Some(s("[::1]:8899")));
        assert_eq!(
            web_from_section(Some(&v6)).unwrap().unwrap().proxy,
            "[::1]:8899".parse().unwrap()
        );
    }

    #[test]
    fn sites_parse_with_the_tools_grammar() {
        let v = with(
            "sites",
            Some(Value::Seq(vec![
                s("Example.com"),
                s("docs.rs:8080"),
                s("10.0.0.1"),
            ])),
        );
        let got = web_from_section(Some(&v)).unwrap().unwrap();
        let want: Vec<Site> = ["example.com", "docs.rs:8080", "10.0.0.1"]
            .iter()
            .map(|t| Site::parse(t).unwrap())
            .collect();
        assert_eq!(got.sites, want);
        for bad in ["a b", "https://x.com", "x.com:0", "x.com:99999", ""] {
            let v = with("sites", Some(Value::Seq(vec![s(bad)])));
            assert!(refusal(&v).starts_with("web.sites: "), "{bad}");
        }
        let v = with("sites", Some(Value::Seq(vec![Value::Int(1)])));
        assert_eq!(refusal(&v), "web.sites: entry is not a string");
        assert_eq!(
            refusal(&with("sites", Some(s("example.com")))),
            "web.sites: not a list"
        );
        assert_eq!(refusal(&with("sites", None)), "web.sites: required");
    }

    #[test]
    fn empty_sites_is_refused() {
        let v = with("sites", Some(Value::Seq(vec![])));
        assert_eq!(refusal(&v), "web.sites: empty");
    }

    #[test]
    fn a_star_parses_and_every_other_wildcard_is_refused() {
        for star in ["*", "*:443"] {
            let v = with("sites", Some(Value::Seq(vec![s(star)])));
            let got = web_from_section(Some(&v)).unwrap().unwrap();
            assert_eq!(got.sites, [Site::parse(star).unwrap()], "{star}");
            assert_eq!(got.sites[0].host, SiteHost::Any, "{star}");
        }
        for star in ["*.example.com", "example.*", "a*b", "**"] {
            let v = with("sites", Some(Value::Seq(vec![s(star)])));
            assert!(refusal(&v).starts_with("web.sites: "), "{star}");
        }
    }

    #[test]
    fn a_quoted_star_loads_in_web_sites_and_an_unquoted_one_does_not() {
        let section = |sites: &str| {
            format!("web:\n  proxy: \"127.0.0.1:8899\"\n  sites: {sites}\n  max_bytes: 1\n  timeout_ms: 1\n")
        };
        let Value::Map(top) = crate::load_str(&section("[\"*\"]")).unwrap() else {
            panic!("not a map");
        };
        let web = top.iter().find(|(k, _)| k == WEB_SECTION).map(|(_, v)| v);
        assert_eq!(
            web_from_section(web).unwrap().unwrap().sites,
            [Site::parse("*").unwrap()]
        );
        assert!(crate::load_str(&section("[*]")).is_err());
        assert!(crate::load_str(&section("\n    - *")).is_err());
    }

    #[test]
    fn zero_or_missing_max_bytes_is_refused() {
        assert_eq!(refusal(&with("max_bytes", None)), "web.max_bytes: required");
        assert_eq!(
            refusal(&with("max_bytes", Some(Value::Int(0)))),
            "web.max_bytes: must be positive"
        );
        assert_eq!(
            refusal(&with("max_bytes", Some(Value::Int(-1)))),
            "web.max_bytes: must be positive"
        );
        assert_eq!(
            refusal(&with("max_bytes", Some(s("10")))),
            "web.max_bytes: not an integer"
        );
        let one = with("max_bytes", Some(Value::Int(1)));
        assert_eq!(web_from_section(Some(&one)).unwrap().unwrap().max_bytes, 1);
    }

    #[test]
    fn zero_or_missing_timeout_is_refused() {
        assert_eq!(
            refusal(&with("timeout_ms", None)),
            "web.timeout_ms: required"
        );
        assert_eq!(
            refusal(&with("timeout_ms", Some(Value::Int(0)))),
            "web.timeout_ms: must be positive"
        );
        assert_eq!(
            refusal(&with("timeout_ms", Some(Value::Bool(true)))),
            "web.timeout_ms: not an integer"
        );
        let one = with("timeout_ms", Some(Value::Int(1)));
        assert_eq!(web_from_section(Some(&one)).unwrap().unwrap().timeout_ms, 1);
    }

    #[test]
    fn web_proxy_still_accepts_ipv6_loopback() {
        let v6 = with("proxy", Some(s("[::1]:8899")));
        assert_eq!(
            web_from_section(Some(&v6)).unwrap().unwrap().proxy,
            "[::1]:8899".parse().unwrap()
        );
        let other = with("proxy", Some(s("127.0.0.2:8899")));
        assert_eq!(
            web_from_section(Some(&other)).unwrap().unwrap().proxy,
            "127.0.0.2:8899".parse().unwrap()
        );
    }

    #[test]
    fn proxy_must_be_loopback() {
        assert_eq!(refusal(&with("proxy", None)), "web.proxy: required");
        for (bad, why) in [
            ("0.0.0.0:8899", "web.proxy: not a loopback address"),
            ("10.0.0.5:8899", "web.proxy: not a loopback address"),
            ("[::]:8899", "web.proxy: not a loopback address"),
            ("127.0.0.1:0", "web.proxy: port is zero"),
            ("127.0.0.1", "web.proxy: not an ip:port"),
            ("localhost:8899", "web.proxy: not an ip:port"),
        ] {
            assert_eq!(refusal(&with("proxy", Some(s(bad)))), why, "{bad}");
        }
        assert_eq!(
            refusal(&with("proxy", Some(Value::Int(8899)))),
            "web.proxy: not a string"
        );
    }

    #[test]
    fn unknown_key_is_refused() {
        let mut pairs = base();
        pairs.push(("sitess", Value::Seq(vec![])));
        assert_eq!(
            web_from_section(Some(&map(pairs))),
            Err(ConfigError::UnknownKey {
                section: "web".into(),
                key: "sitess".into(),
            })
        );
        let bad = map(vec![("engine", s("duckduckgo")), ("extra", s("x"))]);
        assert_eq!(
            searched(bad),
            Err(ConfigError::UnknownKey {
                section: "web.search".into(),
                key: "extra".into(),
            })
        );
    }

    #[test]
    fn a_searxng_url_whose_host_is_star_is_refused() {
        for bad in ["https://*/", "http://*:8080/searx"] {
            match searched(searxng(bad)) {
                Err(ConfigError::InvalidWeb(m)) => {
                    assert_eq!(m, "web.search.url: the host is not a site", "{bad}")
                }
                other => panic!("{bad}: {other:?}"),
            }
        }
    }

    #[test]
    fn searxng_needs_an_http_or_https_url_without_query() {
        for good in [
            "https://search.example.com/searx",
            "http://searxng.lan:8080",
        ] {
            let ok = searched(searxng(good)).unwrap().unwrap();
            assert!(
                matches!(ok.search, Some(SearchBackend::Searxng { .. })),
                "{good}"
            );
        }
        for (bad, why) in [
            (
                "ftp://search.example.com",
                "web.search.url: not http or https",
            ),
            ("not a url", "web.search.url: not a URL"),
            (
                "https://u:p@search.example.com",
                "web.search.url: carries userinfo",
            ),
            (
                "https://u@search.example.com",
                "web.search.url: carries userinfo",
            ),
            (
                "https://:p@search.example.com",
                "web.search.url: carries userinfo",
            ),
            (
                "https://search.example.com/?q=1",
                "web.search.url: carries a query",
            ),
            (
                "https://search.example.com/?",
                "web.search.url: carries a query",
            ),
            (
                "https://search.example.com/#f",
                "web.search.url: carries a fragment",
            ),
        ] {
            match searched(searxng(bad)) {
                Err(ConfigError::InvalidWeb(m)) => assert_eq!(m, why, "{bad}"),
                other => panic!("{bad}: {other:?}"),
            }
        }
        let no_url = map(vec![("engine", s("searxng"))]);
        assert_eq!(
            searched(no_url),
            Err(ConfigError::InvalidWeb(
                "web.search.url: required for searxng".into()
            ))
        );
        let url_int = map(vec![("engine", s("searxng")), ("url", Value::Int(1))]);
        assert_eq!(
            searched(url_int),
            Err(ConfigError::InvalidWeb(
                "web.search.url: not a string".into()
            ))
        );
    }

    #[test]
    fn duckduckgo_takes_no_url() {
        let ok = searched(map(vec![("engine", s("duckduckgo"))]))
            .unwrap()
            .unwrap();
        assert_eq!(ok.search, Some(SearchBackend::DuckDuckGo));
        let with_url = map(vec![
            ("engine", s("duckduckgo")),
            ("url", s("https://html.duckduckgo.com")),
        ]);
        assert_eq!(
            searched(with_url),
            Err(ConfigError::InvalidWeb(
                "web.search.url: duckduckgo takes no url".into()
            ))
        );
    }

    #[test]
    fn a_malformed_search_is_refused() {
        for (v, why) in [
            (s("searxng"), "web.search: not a map"),
            (map(vec![]), "web.search.engine: required"),
            (
                map(vec![("engine", Value::Int(1))]),
                "web.search.engine: not a string",
            ),
            (
                map(vec![("engine", s("google"))]),
                "web.search.engine: not searxng or duckduckgo",
            ),
        ] {
            assert_eq!(
                searched(v),
                Err(ConfigError::InvalidWeb(why.to_string())),
                "{why}"
            );
        }
    }

    #[test]
    fn search_site_is_the_engine_host() {
        let site = |t: &str| Site::parse(t).unwrap();
        assert_eq!(
            search_site(&SearchBackend::DuckDuckGo),
            site("html.duckduckgo.com:443")
        );
        let url = |t: &str| SearchBackend::Searxng {
            url: Url::parse(t).unwrap(),
        };
        assert_eq!(
            search_site(&url("https://Search.Example.com/x")),
            site("search.example.com:443")
        );
        assert_eq!(
            search_site(&url("https://search.example.com:8443/")),
            site("search.example.com:8443")
        );
        assert_eq!(search_site(&url("https://10.1.2.3:9/")), site("10.1.2.3:9"));
        assert_eq!(search_site(&url("https://[::1]:9/")), site("[::1]:9"));
        let hostless = search_site(&url("mailto:a@b.c"));
        assert!(!hostless.allows("b.c", 443));
        assert_eq!(hostless.port, Some(443));
        assert_eq!(
            search_site(&url("https://search.example.com:443/")),
            site("search.example.com:443")
        );
    }
}
