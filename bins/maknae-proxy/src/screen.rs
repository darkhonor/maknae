//! The address screen: a literal site reaches exactly its address, a named site any address
//! the engine's `PublicOnly` admits or classes as private, shared or unique-local.

use std::net::IpAddr;
use std::sync::Arc;

use maknae_proto::ScreenRule;
use microkosmos_proxy_engine::{PublicOnly, Screen, Ticket};

use crate::tickets::Tickets;

const NAMED_ADMITS: [&str; 3] = [
    "address is private",
    "address is shared",
    "address is unique-local",
];

pub(crate) fn screen(rule: &ScreenRule, addr: IpAddr) -> Result<(), String> {
    match rule {
        ScreenRule::Literal(site) if *site == addr => Ok(()),
        ScreenRule::Literal(site) => {
            Err(format!("address {addr} is not the site's address {site}"))
        }
        ScreenRule::Named => match PublicOnly.check(&Ticket::new(""), "", addr) {
            Err(class) if !NAMED_ADMITS.contains(&class.as_str()) => Err(class),
            _ => Ok(()),
        },
    }
}

/// The engine's screen seam: the rule `maknaed` returned with the ticket.
pub(crate) struct TicketScreen {
    pub(crate) tickets: Arc<Tickets>,
}

impl Screen for TicketScreen {
    fn check(&self, ticket: &Ticket, _host: &str, addr: IpAddr) -> Result<(), String> {
        match self.tickets.screen_of(ticket.as_str()) {
            Some(rule) => screen(&rule, addr),
            None => Err("no such ticket".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_engine_class_strings_named_admits_are_pinned_at_the_rev() {
        let t = Ticket::new("t");
        for (addr, class) in [
            ("10.0.0.1", "address is private"),
            ("100.64.0.1", "address is shared"),
            ("fd12::1", "address is unique-local"),
        ] {
            assert_eq!(
                PublicOnly.check(&t, "h", ip(addr)),
                Err(class.to_owned()),
                "{addr}"
            );
        }
        assert_eq!(NAMED_ADMITS.len(), 3);
    }

    #[test]
    fn named_admits_public_private_shared_and_unique_local() {
        for addr in [
            "1.1.1.1",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fc00::1",
            "fd12::1",
            "::ffff:10.1.1.1",
            "64:ff9b::a00:1",
            "2002:c0a8:0101::",
        ] {
            assert_eq!(screen(&ScreenRule::Named, ip(addr)), Ok(()), "{addr}");
        }
    }

    #[test]
    fn named_refuses_every_other_engine_class() {
        for (addr, class) in [
            ("0.0.0.0", "unspecified"),
            ("::", "unspecified"),
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("169.254.169.254", "link-local"),
            ("fe80::1", "link-local"),
            ("192.0.0.1", "protocol"),
            ("2001:2::1", "protocol"),
            ("198.18.0.1", "benchmarking"),
            ("192.0.2.1", "documentation"),
            ("2001:db8::1", "documentation"),
            ("240.0.0.1", "reserved"),
            ("5f00::1", "reserved"),
            ("224.0.0.1", "multicast"),
            ("ff02::1", "multicast"),
            ("fec0::1", "site-local"),
            ("100::1", "discard"),
            ("64:ff9b::a9fe:a9fe", "link-local"),
            ("2002:7f00:1::", "loopback"),
            ("::ffff:127.0.0.1", "loopback"),
            ("::ffff:169.254.169.254", "link-local"),
            ("::127.0.0.1", "loopback"),
        ] {
            assert_eq!(
                screen(&ScreenRule::Named, ip(addr)),
                Err(format!("address is {class}")),
                "{addr}"
            );
        }
    }

    #[test]
    fn a_literal_reaches_exactly_its_address() {
        for (site, addr) in [
            ("2001:db8::1", "2001:db8::1"),
            ("192.0.2.7", "192.0.2.7"),
            ("127.0.0.1", "127.0.0.1"),
            ("10.0.0.1", "10.0.0.1"),
            ("1.1.1.1", "1.1.1.1"),
        ] {
            assert_eq!(screen(&ScreenRule::Literal(ip(site)), ip(addr)), Ok(()));
        }
        for (site, addr) in [
            ("2001:db8::1", "2001:db8::2"),
            ("192.0.2.7", "192.0.2.8"),
            ("192.0.2.7", "::ffff:192.0.2.7"),
            ("::ffff:192.0.2.7", "192.0.2.7"),
            ("1.1.1.1", "1.1.1.2"),
            ("10.0.0.1", "64:ff9b::a00:1"),
        ] {
            assert_eq!(
                screen(&ScreenRule::Literal(ip(site)), ip(addr)),
                Err(format!("address {addr} is not the site's address {site}")),
                "{site} {addr}"
            );
        }
    }

    #[test]
    fn the_seam_screens_by_the_tickets_rule_and_refuses_an_unknown_ticket() {
        let tickets = Arc::new(Tickets::default());
        tickets.hold_for_test("lit", ScreenRule::Literal(ip("192.0.2.7")));
        tickets.hold_for_test("named", ScreenRule::Named);
        let s = TicketScreen { tickets };
        assert_eq!(s.check(&Ticket::new("lit"), "h", ip("192.0.2.7")), Ok(()));
        assert!(s.check(&Ticket::new("lit"), "h", ip("1.1.1.1")).is_err());
        assert_eq!(s.check(&Ticket::new("named"), "h", ip("1.1.1.1")), Ok(()));
        assert_eq!(
            s.check(&Ticket::new("none"), "h", ip("1.1.1.1")),
            Err("no such ticket".into())
        );
    }
}
