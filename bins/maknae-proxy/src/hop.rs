//! The engine's hop seam: `Via` on every forwarded request, and on a chained route the
//! configured attribution header with the value `maknaed` sent for the ticket.

use std::sync::Arc;

use http::{HeaderName, HeaderValue};
use maknae_config::PROXY_FILE;
use microkosmos_proxy_engine::{Hop, Ticket};

use crate::tickets::Tickets;

pub(crate) struct ProxyHop {
    pub(crate) tickets: Arc<Tickets>,
    pub(crate) header: Option<HeaderName>,
}

impl ProxyHop {
    /// Refuses a configured name that is not a header name; the engine refuses a reserved one.
    pub(crate) fn new(tickets: Arc<Tickets>, header: Option<&str>) -> Result<Self, String> {
        let header = header
            .map(|name| {
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    format!(
                        "{PROXY_FILE}: 'upstream.attribution_header' '{name}' is not a header name"
                    )
                })
            })
            .transpose()?;
        Ok(Self { tickets, header })
    }
}

impl Hop for ProxyHop {
    fn via(&self) -> HeaderValue {
        HeaderValue::from_static("1.1 maknae-proxy")
    }

    fn forwarded_for(&self) -> Option<HeaderValue> {
        None
    }

    fn attribution_name(&self) -> Option<HeaderName> {
        self.header.clone()
    }

    fn attribution(&self, ticket: &Ticket) -> Option<HeaderValue> {
        let value = self.tickets.attribution_of(ticket.as_str())?;
        value
            .is_ascii()
            .then(|| HeaderValue::from_str(&value).ok())
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use maknae_proto::ScreenRule;

    use super::*;

    fn held(attribution: &str) -> Arc<Tickets> {
        let t = Arc::new(Tickets::default());
        let _ = t
            .admit(
                "t1".into(),
                ScreenRule::Named,
                1,
                Duration::from_secs(60),
                attribution.into(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        t
    }

    #[tokio::test]
    async fn hop_names_the_configured_header_and_returns_the_tickets_attribution() {
        let value = "subject=alice; invocation=5656";
        let hop = ProxyHop::new(held(value), Some("X-Maknae-Attribution")).unwrap();
        assert_eq!(hop.via(), "1.1 maknae-proxy");
        assert_eq!(hop.forwarded_for(), None);
        assert_eq!(
            hop.attribution_name(),
            Some(HeaderName::from_static("x-maknae-attribution"))
        );
        assert_eq!(
            hop.attribution(&Ticket::new("t1")),
            Some(HeaderValue::from_static(value))
        );
        assert_eq!(hop.attribution(&Ticket::new("t2")), None);
    }

    #[tokio::test]
    async fn hop_returns_no_header_without_a_configured_name() {
        let hop = ProxyHop::new(held("subject=alice; invocation=5656"), None).unwrap();
        assert_eq!(hop.attribution_name(), None);
    }

    #[tokio::test]
    async fn an_attribution_that_is_not_a_header_value_is_omitted() {
        for bad in [
            "subject=alice\nX-Injected: 1; invocation=5656",
            "subject=jos\u{e9}; invocation=5656",
        ] {
            let hop = ProxyHop::new(held(bad), Some("X-Maknae-Attribution")).unwrap();
            assert_eq!(hop.attribution(&Ticket::new("t1")), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn a_configured_name_that_is_not_a_header_name_is_refused() {
        for bad in ["X Maknae", "X-Maknae:", "X-Maknäe"] {
            assert_eq!(
                ProxyHop::new(held(""), Some(bad)).map(|_| ()),
                Err(format!(
                    "{PROXY_FILE}: 'upstream.attribution_header' '{bad}' is not a header name"
                ))
            );
        }
    }
}
