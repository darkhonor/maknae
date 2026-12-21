//! How a member or runner binary exits (#874): a stop by signal is clean, anything else a refusal.
use std::io::Write;

/// 0 when `ended` is a stop; otherwise 1, with `name`'s refusal written to `err`.
pub fn status(name: &str, ended: Result<(), String>, err: &mut impl Write) -> u8 {
    match ended {
        Ok(()) => 0,
        Err(why) => {
            let _ = writeln!(err, "{name}: refusing to start: {why}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_exits_zero_silently_and_a_refusal_exits_one_with_its_line() {
        let mut said = Vec::new();
        assert_eq!(status("sentinel-874", Ok(()), &mut said), 0);
        assert!(said.is_empty());
        assert_eq!(status("sentinel-874", Err("why".into()), &mut said), 1);
        assert_eq!(said, b"sentinel-874: refusing to start: why\n");
    }

    #[test]
    fn every_member_units_stop_timeout_covers_its_leafs_retire() {
        const SLACK: std::time::Duration = std::time::Duration::from_secs(15);
        let chain = maknae_vault::PLANE_SHUTDOWN_BOUND;
        for (name, unit) in [
            (
                "maknae-tool-run.service",
                include_str!("../../../packaging/launch/maknae-tool-run.service"),
            ),
            (
                "maknae-tool-run-agent.service",
                include_str!("../../../packaging/launch/maknae-tool-run-agent.service"),
            ),
            (
                "maknae-launch@.service",
                include_str!("../../../packaging/launch/maknae-launch@.service"),
            ),
        ] {
            let stops: Vec<&str> = unit
                .lines()
                .filter_map(|l| l.strip_prefix("TimeoutStopSec="))
                .collect();
            let [stop] = stops[..] else {
                panic!("{name} states TimeoutStopSec= once: {stops:?}");
            };
            let stop = std::time::Duration::from_secs(stop.parse().unwrap());
            assert!(stop > chain, "{name}: {stop:?} does not cover {chain:?}");
            assert!(
                stop <= chain + SLACK,
                "{name}: {stop:?} is past {chain:?} + {SLACK:?}"
            );
        }
    }
}
