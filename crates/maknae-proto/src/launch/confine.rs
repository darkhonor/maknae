//! The Landlock and seccomp ruleset `maknae-confine` applies inside a rootful tool container (#811).
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const CONFINE_PATH: &str = "/.maknae/maknae-confine";
pub const RULESET_PATH: &str = "/.maknae/confine";
pub const PROXY_SOCKET: &str = "/.maknae/proxy.sock";
pub const STATUS_PATH: &str = "/.maknae/status";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LandlockMode {
    #[default]
    Required,
    Recorded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub listen_port: u16,
    pub socket: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetSpec {
    pub read_exec: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub read: Vec<PathBuf>,
    pub devices: Vec<PathBuf>,
    pub tcp_connect: Vec<u16>,
    pub landlock: LandlockMode,
    pub forward: Option<Forward>,
    pub abi_floor: u32,
    pub status: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ruleset_round_trips_through_cbor() {
        let spec = RulesetSpec {
            read_exec: vec!["/".into()],
            write: vec!["/tmp".into(), "/sentinel-811-ws".into()],
            read: vec!["/sentinel-811-ro".into()],
            devices: vec!["/dev/null".into()],
            tcp_connect: vec![9798],
            landlock: LandlockMode::Recorded,
            forward: Some(Forward {
                listen_port: 9798,
                socket: PROXY_SOCKET.into(),
            }),
            abi_floor: 4,
            status: true,
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&spec, &mut bytes).unwrap();
        let back: RulesetSpec = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(back, spec);
        let none = RulesetSpec {
            forward: None,
            landlock: LandlockMode::Required,
            status: false,
            ..spec
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&none, &mut bytes).unwrap();
        let back: RulesetSpec = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(back, none);
    }
}
