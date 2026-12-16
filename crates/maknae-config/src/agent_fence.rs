use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;

use crate::AgentId;

#[derive(Clone, Debug)]
pub struct FenceInputs {
    pub agent: AgentId,
    pub uid: u32,
    pub subuids: Vec<RangeInclusive<u32>>,
    pub proxy: Vec<SocketAddr>,
    pub vault: Vec<SocketAddr>,
    pub resolvers: Vec<IpAddr>,
}

const ROOT_LOOPBACK_MARK: &str =
    "oifname \"lo\" meta skuid 0 ct state 0x8 ct mark set ct mark | 0x00800000";

pub fn table_name(uid: u32) -> String {
    format!("maknae_agent_{uid}")
}

fn merged_uids(f: &FenceInputs) -> Vec<RangeInclusive<u32>> {
    let mut all: Vec<RangeInclusive<u32>> = f.subuids.clone();
    all.push(f.uid..=f.uid);
    all.sort_by_key(|r| (*r.start(), *r.end()));
    let mut out: Vec<RangeInclusive<u32>> = Vec::new();
    for r in all {
        match out.last_mut() {
            Some(last) if u64::from(*r.start()) <= u64::from(*last.end()) + 1 => {
                *last = *last.start()..=(*last.end()).max(*r.end());
            }
            _ => out.push(r),
        }
    }
    out
}

fn skuid_match(f: &FenceInputs) -> String {
    let elements: Vec<String> = merged_uids(f)
        .iter()
        .map(|r| {
            if r.start() == r.end() {
                r.start().to_string()
            } else {
                format!("{}-{}", r.start(), r.end())
            }
        })
        .collect();
    match elements.as_slice() {
        [one] => one.clone(),
        _ => format!("{{ {} }}", elements.join(", ")),
    }
}

fn family(ip: &IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ip6",
    }
}

fn sorted<T: Ord + Clone>(items: &[T]) -> Vec<T> {
    let mut v = items.to_vec();
    v.sort();
    v.dedup();
    v
}

fn agent_rules(f: &FenceInputs) -> Vec<String> {
    let endpoints = |addrs: &[SocketAddr]| {
        sorted(
            &addrs
                .iter()
                .map(|a| (a.ip().to_canonical(), a.port()))
                .collect::<Vec<_>>(),
        )
    };
    let mut rules =
        vec!["oifname \"lo\" ct direction 1 ct mark & 0x00800000 == 0x00800000 accept".to_string()];
    for (ip, port) in endpoints(&f.proxy).into_iter().chain(endpoints(&f.vault)) {
        rules.push(format!(
            "{} daddr {ip} tcp dport {port} accept",
            family(&ip)
        ));
    }
    let resolvers: Vec<IpAddr> = f.resolvers.iter().map(IpAddr::to_canonical).collect();
    for r in sorted(&resolvers) {
        for proto in ["udp", "tcp"] {
            rules.push(format!("{} daddr {r} {proto} dport 53 accept", family(&r)));
        }
    }
    rules.push("counter drop".to_string());
    rules
}

pub fn transaction(f: &FenceInputs) -> String {
    let t = format!("inet {}", table_name(f.uid));
    let mut parts = vec![
        format!(
            "add table {t} {{ comment \"maknae agent {}\"; }}",
            f.agent.as_str()
        ),
        format!("flush table {t}"),
        format!(
            "add chain {t} output {{ type filter hook output priority filter; policy accept; }}"
        ),
        format!("add chain {t} agent"),
        format!("add rule {t} output {ROOT_LOOPBACK_MARK}"),
        format!(
            "add rule {t} output meta skuid {} jump agent",
            skuid_match(f)
        ),
    ];
    parts.extend(
        agent_rules(f)
            .into_iter()
            .map(|r| format!("add rule {t} agent {r}")),
    );
    parts.join("; ")
}

pub fn unit_drop_in(f: &FenceInputs) -> String {
    let t = transaction(f);
    format!(
        "[Service]\nExecStart=\nExecStart=/usr/sbin/nft '{t}'\nExecReload=\nExecReload=/usr/sbin/nft '{t}'\n"
    )
}

pub fn user_manager_drop_in(agent: &AgentId) -> String {
    let unit = format!("maknae-agent-fence@{}.service", agent.as_str());
    format!("[Unit]\nRequires={unit}\nAfter={unit}\n")
}

pub fn normalize_listing(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let mut out: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < words.len() {
                let is_counter = words[i] == "counter"
                    && words.get(i + 1) == Some(&"packets")
                    && words.get(i + 3) == Some(&"bytes")
                    && words.get(i + 4).is_some();
                out.push(words[i]);
                i += if is_counter { 5 } else { 1 };
            }
            out.join(" ")
        })
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn expected_listing(f: &FenceInputs) -> Vec<String> {
    let mut lines = vec![
        format!("table inet {} {{", table_name(f.uid)),
        format!("comment \"maknae agent {}\"", f.agent.as_str()),
        "chain output {".to_string(),
        "type filter hook output priority 0; policy accept;".to_string(),
        ROOT_LOOPBACK_MARK.to_string(),
        format!("meta skuid {} jump agent", skuid_match(f)),
        "}".to_string(),
        "chain agent {".to_string(),
    ];
    lines.extend(agent_rules(f));
    lines.push("}".to_string());
    lines.push("}".to_string());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(lo: u32, hi: u32) -> Vec<RangeInclusive<u32>> {
        std::iter::once(lo..=hi).collect()
    }

    fn inputs() -> FenceInputs {
        FenceInputs {
            agent: AgentId::parse("coder").unwrap(),
            uid: 990,
            subuids: one(100000, 165535),
            proxy: vec![
                "127.0.0.1:9797".parse().unwrap(),
                "[::1]:9797".parse().unwrap(),
            ],
            vault: vec!["192.0.2.10:8200".parse().unwrap()],
            resolvers: vec!["127.0.0.53".parse().unwrap()],
        }
    }

    fn pos(t: &str, needle: &str) -> usize {
        t.find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?} in {t}"))
    }

    #[test]
    fn the_output_chain_matches_by_jump_never_by_negation() {
        let t = transaction(&inputs());
        assert!(t.contains("meta skuid { 990, 100000-165535 } jump agent"));
        assert!(!t.contains("!="));
        assert!(t.contains("type filter hook output priority filter; policy accept;"));
        assert_eq!(
            t.matches("add rule inet maknae_agent_990 output ").count(),
            2
        );
        assert_eq!(t.matches("jump agent").count(), 1);
    }

    #[test]
    fn the_agent_chain_ends_in_counter_drop() {
        let t = transaction(&inputs());
        assert!(t.ends_with("add rule inet maknae_agent_990 agent counter drop"));
        assert_eq!(t.matches("drop").count(), 1);
    }

    #[test]
    fn proxy_vault_and_resolver_rules_precede_the_drop() {
        let t = transaction(&inputs());
        let proxy = pos(&t, "ip daddr 127.0.0.1 tcp dport 9797 accept");
        let vault = pos(&t, "ip daddr 192.0.2.10 tcp dport 8200 accept");
        let udp = pos(&t, "ip daddr 127.0.0.53 udp dport 53 accept");
        let tcp = pos(&t, "ip daddr 127.0.0.53 tcp dport 53 accept");
        let drop = pos(&t, "counter drop");
        assert!(proxy < vault && vault < udp && udp < tcp && tcp < drop);
    }

    #[test]
    fn only_a_reply_on_a_loopback_connection_root_opened_needs_no_endpoint() {
        let t = transaction(&inputs());
        let mark = pos(
            &t,
            "add rule inet maknae_agent_990 output oifname \"lo\" meta skuid 0 ct state 0x8 ct mark set ct mark | 0x00800000",
        );
        assert!(mark < pos(&t, "output meta skuid { 990"));
        let reply = pos(
            &t,
            "add rule inet maknae_agent_990 agent oifname \"lo\" ct direction 1 ct mark & 0x00800000 == 0x00800000 accept",
        );
        assert!(reply < pos(&t, "ip daddr 127.0.0.1 tcp dport 9797 accept"));
        assert_eq!(t.matches("ct direction").count(), 1);
        assert_eq!(t.matches("ct mark set").count(), 1);
        let listed = expected_listing(&inputs());
        assert!(listed.contains(
            &"oifname \"lo\" meta skuid 0 ct state 0x8 ct mark set ct mark | 0x00800000"
                .to_string()
        ));
        assert!(listed.contains(
            &"oifname \"lo\" ct direction 1 ct mark & 0x00800000 == 0x00800000 accept".to_string()
        ));
    }

    #[test]
    fn addresses_are_sorted_and_deduplicated() {
        let mut f = inputs();
        f.proxy = vec![
            "127.0.0.2:9797".parse().unwrap(),
            "127.0.0.1:9797".parse().unwrap(),
            "127.0.0.2:9797".parse().unwrap(),
        ];
        f.resolvers = vec![
            "10.0.0.9".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.9".parse().unwrap(),
        ];
        let t = transaction(&f);
        assert_eq!(t.matches("ip daddr 127.0.0.1 tcp dport 9797").count(), 1);
        assert_eq!(t.matches("ip daddr 127.0.0.2 tcp dport 9797").count(), 1);
        assert!(pos(&t, "127.0.0.1 tcp") < pos(&t, "127.0.0.2 tcp"));
        assert_eq!(t.matches("ip daddr 10.0.0.9 udp dport 53").count(), 1);
        assert!(pos(&t, "10.0.0.1 udp") < pos(&t, "10.0.0.9 udp"));
    }

    #[test]
    fn v4_and_v6_use_ip_and_ip6() {
        let t = transaction(&inputs());
        assert!(t.contains("ip6 daddr ::1 tcp dport 9797 accept"));
        assert!(t.contains("ip daddr 127.0.0.1 tcp dport 9797 accept"));
        let mut f = inputs();
        f.resolvers = vec!["2001:db8::53".parse().unwrap()];
        let t = transaction(&f);
        assert!(t.contains("ip6 daddr 2001:db8::53 udp dport 53 accept"));
        assert!(t.contains("ip6 daddr 2001:db8::53 tcp dport 53 accept"));
    }

    #[test]
    fn subordinate_ranges_join_the_uid_set() {
        let mut f = inputs();
        f.subuids = vec![100000..=165535, 300000..=300000];
        let t = transaction(&f);
        assert!(t.contains("meta skuid { 990, 100000-165535, 300000 } jump agent"));
    }

    #[test]
    fn overlapping_and_duplicate_ranges_are_merged() {
        let mut f = inputs();
        f.subuids = vec![200..=300, 100..=250, 100..=250, 301..=400, 900..=900];
        let t = transaction(&f);
        assert!(
            t.contains("meta skuid { 100-400, 900, 990 } jump agent"),
            "{t}"
        );
    }

    #[test]
    fn a_range_containing_the_uid_still_renders_a_valid_set() {
        let mut f = inputs();
        f.subuids = one(900, 1000);
        let t = transaction(&f);
        assert!(t.contains("meta skuid 900-1000 jump agent"), "{t}");
        f.subuids = one(0, u32::MAX);
        let t = transaction(&f);
        assert!(
            t.contains(&format!("meta skuid 0-{} jump agent", u32::MAX)),
            "{t}"
        );
    }

    #[test]
    fn no_subordinate_ranges_gives_the_uid_alone() {
        let mut f = inputs();
        f.subuids = vec![];
        assert!(transaction(&f)
            .contains("add rule inet maknae_agent_990 output meta skuid 990 jump agent;"));
    }

    #[test]
    fn the_table_is_flushed_before_rules_are_added() {
        let t = transaction(&inputs());
        let add = pos(
            &t,
            "add table inet maknae_agent_990 { comment \"maknae agent coder\"; }",
        );
        let flush = pos(&t, "flush table inet maknae_agent_990");
        let chain = pos(&t, "add chain");
        let rule = pos(&t, "add rule");
        assert!(add < flush && flush < chain && chain < rule);
        assert!(t.starts_with("add table"));
    }

    #[test]
    fn the_transaction_holds_no_single_quote_percent_dollar_or_backslash() {
        let t = transaction(&inputs());
        for c in ['\'', '%', '$', '\\'] {
            assert!(!t.contains(c), "{c:?}");
        }
    }

    #[test]
    fn the_drop_in_resets_exec_start_and_exec_reload() {
        let f = inputs();
        let t = transaction(&f);
        let want = format!(
            "[Service]\nExecStart=\nExecStart=/usr/sbin/nft '{t}'\nExecReload=\nExecReload=/usr/sbin/nft '{t}'\n"
        );
        assert_eq!(unit_drop_in(&f), want);
    }

    #[test]
    fn the_user_manager_drop_in_requires_and_orders_after_the_fence() {
        assert_eq!(
            user_manager_drop_in(&AgentId::parse("coder").unwrap()),
            "[Unit]\nRequires=maknae-agent-fence@coder.service\nAfter=maknae-agent-fence@coder.service\n"
        );
    }

    #[test]
    fn the_table_name_carries_the_uid() {
        assert_eq!(table_name(990), "maknae_agent_990");
    }

    #[test]
    fn normalizing_collapses_whitespace_drops_blanks_and_counter_values() {
        let raw = "table inet x {\n\tchain agent {\n\t\tip  daddr 1.2.3.4   accept\n\n\t\tcounter packets 12 bytes 3456 drop\n\t}\n}\n";
        assert_eq!(
            normalize_listing(raw),
            vec![
                "table inet x {",
                "chain agent {",
                "ip daddr 1.2.3.4 accept",
                "counter drop",
                "}",
                "}"
            ]
        );
    }

    const REAL_SINGLE: &str = "\
        table inet maknae_agent_990 {\n\
        \tcomment \"maknae agent coder\"\n\
        \tchain output {\n\
        \t\ttype filter hook output priority 0; policy accept;\n\
        \t\toifname \"lo\" meta skuid 0 ct state 0x8 ct mark set ct mark | 0x00800000\n\
        \t\tmeta skuid { 990, 100000-165535 } jump agent\n\
        \t}\n\
        \n\
        \tchain agent {\n\
        \t\toifname \"lo\" ct direction 1 ct mark & 0x00800000 == 0x00800000 accept\n\
        \t\tip daddr 127.0.0.1 tcp dport 9797 accept\n\
        \t\tip6 daddr ::1 tcp dport 9797 accept\n\
        \t\tip daddr 192.0.2.10 tcp dport 8200 accept\n\
        \t\tip daddr 127.0.0.53 udp dport 53 accept\n\
        \t\tip daddr 127.0.0.53 tcp dport 53 accept\n\
        \t\tcounter packets 0 bytes 0 drop\n\
        \t}\n\
        }\n";

    const REAL_MERGED: &str = "\
        table inet maknae_agent_990 {\n\
        \tcomment \"maknae agent coder\"\n\
        \tchain output {\n\
        \t\ttype filter hook output priority 0; policy accept;\n\
        \t\toifname \"lo\" meta skuid 0 ct state 0x8 ct mark set ct mark | 0x00800000\n\
        \t\tmeta skuid { 990, 100000-165600, 300000 } jump agent\n\
        \t}\n\
        \n\
        \tchain agent {\n\
        \t\toifname \"lo\" ct direction 1 ct mark & 0x00800000 == 0x00800000 accept\n\
        \t\tip daddr 127.0.0.1 tcp dport 9797 accept\n\
        \t\tip6 daddr ::1 tcp dport 9797 accept\n\
        \t\tip daddr 192.0.2.10 tcp dport 8200 accept\n\
        \t\tip daddr 127.0.0.53 udp dport 53 accept\n\
        \t\tip daddr 127.0.0.53 tcp dport 53 accept\n\
        \t\tcounter packets 0 bytes 0 drop\n\
        \t}\n\
        }\n";

    const REAL_ONE_UID: &str = "\
        table inet maknae_agent_990 {\n\
        \tcomment \"maknae agent coder\"\n\
        \tchain output {\n\
        \t\ttype filter hook output priority 0; policy accept;\n\
        \t\toifname \"lo\" meta skuid 0 ct state 0x8 ct mark set ct mark | 0x00800000\n\
        \t\tmeta skuid 990 jump agent\n\
        \t}\n\
        \n\
        \tchain agent {\n\
        \t\toifname \"lo\" ct direction 1 ct mark & 0x00800000 == 0x00800000 accept\n\
        \t\tip daddr 127.0.0.1 tcp dport 9797 accept\n\
        \t\tip6 daddr ::1 tcp dport 9797 accept\n\
        \t\tip daddr 192.0.2.10 tcp dport 8200 accept\n\
        \t\tip daddr 127.0.0.53 udp dport 53 accept\n\
        \t\tip daddr 127.0.0.53 tcp dport 53 accept\n\
        \t\tcounter packets 0 bytes 0 drop\n\
        \t}\n\
        }\n";

    const REAL_ONE_RANGE: &str = "\
        table inet maknae_agent_100000 {\n\
        \tcomment \"maknae agent coder\"\n\
        \tchain output {\n\
        \t\ttype filter hook output priority 0; policy accept;\n\
        \t\toifname \"lo\" meta skuid 0 ct state 0x8 ct mark set ct mark | 0x00800000\n\
        \t\tmeta skuid 100000-165535 jump agent\n\
        \t}\n\
        \n\
        \tchain agent {\n\
        \t\toifname \"lo\" ct direction 1 ct mark & 0x00800000 == 0x00800000 accept\n\
        \t\tip daddr 127.0.0.1 tcp dport 9797 accept\n\
        \t\tip6 daddr ::1 tcp dport 9797 accept\n\
        \t\tip daddr 192.0.2.10 tcp dport 8200 accept\n\
        \t\tip daddr 127.0.0.53 udp dport 53 accept\n\
        \t\tip daddr 127.0.0.53 tcp dport 53 accept\n\
        \t\tcounter packets 0 bytes 0 drop\n\
        \t}\n\
        }\n";

    #[test]
    fn expected_listing_matches_real_nft_output_for_the_uid_alone() {
        let mut f = inputs();
        f.subuids = vec![];
        assert_eq!(expected_listing(&f), normalize_listing(REAL_ONE_UID));
    }

    #[test]
    fn expected_listing_matches_real_nft_output_for_a_uid_inside_its_only_range() {
        let mut f = inputs();
        f.uid = 100000;
        assert_eq!(expected_listing(&f), normalize_listing(REAL_ONE_RANGE));
    }

    #[test]
    fn a_one_element_set_renders_bare_in_the_transaction() {
        let mut f = inputs();
        f.subuids = vec![];
        assert!(transaction(&f).contains("output meta skuid 990 jump agent;"));
        f.uid = 100000;
        f.subuids = one(100000, 165535);
        assert!(transaction(&f).contains("output meta skuid 100000-165535 jump agent;"));
        f.subuids = one(100001, 165535);
        assert!(transaction(&f).contains("output meta skuid 100000-165535 jump agent;"));
    }

    #[test]
    fn a_counter_in_mid_line_is_rewritten() {
        assert_eq!(
            normalize_listing("tcp dport 22 counter packets 5 bytes 300 accept"),
            vec!["tcp dport 22 counter accept"]
        );
        assert_eq!(
            normalize_listing("counter packets 5 bytes"),
            vec!["counter packets 5 bytes"]
        );
    }

    #[test]
    fn ipv4_mapped_addresses_render_as_ipv4_and_deduplicate() {
        let mut f = inputs();
        f.proxy = vec![
            "[::ffff:127.0.0.1]:9797".parse().unwrap(),
            "127.0.0.1:9797".parse().unwrap(),
        ];
        f.vault = vec!["[::ffff:192.0.2.10]:8200".parse().unwrap()];
        f.resolvers = vec!["::ffff:127.0.0.53".parse().unwrap()];
        let t = transaction(&f);
        assert!(!t.contains("ffff"));
        assert_eq!(
            t.matches("ip daddr 127.0.0.1 tcp dport 9797 accept")
                .count(),
            1
        );
        assert!(t.contains("ip daddr 192.0.2.10 tcp dport 8200 accept"));
        assert!(t.contains("ip daddr 127.0.0.53 udp dport 53 accept"));
    }

    #[test]
    fn a_known_agent_renders_exactly() {
        const WANT: &str = "add table inet maknae_agent_990 { comment \"maknae agent coder\"; }; flush table inet maknae_agent_990; add chain inet maknae_agent_990 output { type filter hook output priority filter; policy accept; }; add chain inet maknae_agent_990 agent; add rule inet maknae_agent_990 output oifname \"lo\" meta skuid 0 ct state 0x8 ct mark set ct mark | 0x00800000; add rule inet maknae_agent_990 output meta skuid { 990, 100000-165535 } jump agent; add rule inet maknae_agent_990 agent oifname \"lo\" ct direction 1 ct mark & 0x00800000 == 0x00800000 accept; add rule inet maknae_agent_990 agent ip daddr 127.0.0.1 tcp dport 9797 accept; add rule inet maknae_agent_990 agent ip6 daddr ::1 tcp dport 9797 accept; add rule inet maknae_agent_990 agent ip daddr 192.0.2.10 tcp dport 8200 accept; add rule inet maknae_agent_990 agent ip daddr 127.0.0.53 udp dport 53 accept; add rule inet maknae_agent_990 agent ip daddr 127.0.0.53 tcp dport 53 accept; add rule inet maknae_agent_990 agent counter drop";
        assert_eq!(transaction(&inputs()), WANT);
    }

    #[test]
    fn expected_listing_matches_real_nft_output() {
        assert_eq!(expected_listing(&inputs()), normalize_listing(REAL_SINGLE));
    }

    #[test]
    fn expected_listing_matches_real_nft_output_for_a_merged_set() {
        let mut f = inputs();
        f.subuids = vec![
            100000..=165535,
            100000..=120000,
            165536..=165600,
            300000..=300000,
        ];
        assert_eq!(expected_listing(&f), normalize_listing(REAL_MERGED));
    }
}
