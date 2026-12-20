//! Test-only helpers shared across the crate's module test suites.
use maknae_agent::plane::ConfiguredOutcome;
use maknae_proto::{InvocationId, LaunchResultMeta, MetaExit, Withheld};

pub(crate) fn status_only(invocation: &str, code: i32) -> ConfiguredOutcome {
    ConfiguredOutcome::Exited {
        code,
        released: None,
        meta: LaunchResultMeta {
            invocation: InvocationId::parse_hex(invocation).unwrap(),
            exit: MetaExit::Code(code),
            captured: 0,
            released: 0,
            cut: false,
            withheld: Withheld::StatusOnly,
        },
    }
}
