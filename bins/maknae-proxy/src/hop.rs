//! The engine's hop seam: `Via` on every forwarded request, and no attribution header.

use http::{HeaderName, HeaderValue};
use microkosmos_proxy_engine::{Hop, Ticket};

pub(crate) struct ProxyHop;

impl Hop for ProxyHop {
    fn via(&self) -> HeaderValue {
        HeaderValue::from_static("1.1 maknae-proxy")
    }

    fn forwarded_for(&self) -> Option<HeaderValue> {
        None
    }

    fn attribution_name(&self) -> Option<HeaderName> {
        None
    }

    fn attribution(&self, _ticket: &Ticket) -> Option<HeaderValue> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn via_names_the_proxy_and_nothing_attributes() {
        assert_eq!(ProxyHop.via(), "1.1 maknae-proxy");
        assert_eq!(ProxyHop.forwarded_for(), None);
        assert_eq!(ProxyHop.attribution_name(), None);
        assert_eq!(ProxyHop.attribution(&Ticket::new("t")), None);
    }
}
