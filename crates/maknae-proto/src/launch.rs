//! The signed launch (#771): the bytes the kernel signs, and the frame that carries them to the helper.
use crate::{ProtoCodecError, WireObligation};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

pub mod confine;

pub const CONTAINER_HOME: &str = "/home/maknae";
/// Container paths no tool mount may overlap: `tools.yaml` refuses them at load and the helper
/// at render.
pub const RESERVED_CONTAINER_PATHS: [&str; 8] = [
    "/proc",
    "/sys",
    "/dev",
    "/tmp",
    CONTAINER_HOME,
    "/run/maknae",
    "/var/run",
    "/.maknae",
];

pub const RUNNER_SOCKET: &str = "/run/maknae-tool/run.sock";
pub const RUNNER_AGENT_SOCKET: &str = "/run/maknae-tool/run-agents.sock";
pub const RUNNER_RELAY_SOCKET: &str = "/run/maknae-tool/relay.sock";
pub const RUNNER_AGENT_RELAY_SOCKET: &str = "/run/maknae-tool/relay-agents.sock";

pub const LAUNCH_SIGNING_CONTEXT: &[u8] = b"maknae.tool.launch.v1\0";
pub const LAUNCH_FRAME_MAX: usize = 1 << 20;
/// The longest a signed launch may live, from its `issued` to its `deadline`.
pub const MAX_OBLIGATION_SPAN: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

pub const CREDENTIAL_SOURCE: &str = "credential.source";
pub const CREDENTIAL_SERVER: &str = "credential.server";
pub const CREDENTIAL_DELIVERY: &str = "credential.delivery";
pub const OWN_FORGE: &str = "own-forge";
pub const IMAGE_CREDENTIAL: &str = "image.credential";
pub const IMAGE_CREDENTIAL_DELIVERY: &str = "image.credential.delivery";
pub const PULL: &str = "pull";
pub const OUTPUT_TO_MODEL: &str = "output_to_model";
pub const NETWORK_VIA: &str = "network.via";
pub const VIA_PROXY: &str = "maknae-proxy";
pub const VIA_NONE: &str = "none";
pub const STDIN_SHA384: &str = "stdin.sha384";
pub const FILES_SHA384: &str = "files.sha384";
pub const INVOCATION_ID: &str = "invocation.id";
pub const DEADLINE: &str = "deadline";
pub const ISSUED: &str = "issued";
pub const TASK: &str = "task";
pub const SUBJECT_UID: &str = "subject.uid";
/// The kernel graph revision the launch's work was stamped at, which a person's stop compares.
pub const SINCE: &str = "since";
/// The caller's SELinux context, read from its own connection and stamped by the kernel.
pub const SUBJECT_CONTEXT: &str = "subject.context";
pub const WORKSPACE_ROOT: &str = "workspace.root";
pub const WORKSPACE_DEV: &str = "workspace.dev";
pub const WORKSPACE_INO: &str = "workspace.ino";
pub const FILES_PATH: &str = "files.path";

/// A front end's control connection to its launch helper, chosen at random by the front end.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct LauncherId(pub [u8; 16]);

/// A launch's place in its launcher's order, assigned before the launch's first await.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct LaunchSeq(pub u64);

impl Serialize for LauncherId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for LauncherId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = LauncherId;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 16-byte launcher id")
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<LauncherId, E> {
                <[u8; 16]>::try_from(v.as_slice())
                    .map(LauncherId)
                    .map_err(|_| E::invalid_length(v.len(), &self))
            }
        }
        d.deserialize_byte_buf(V)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct InvocationId(pub [u8; 16]);

impl InvocationId {
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn parse_hex(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() != 32 {
            return None;
        }
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let mut id = [0u8; 16];
        for (out, pair) in id.iter_mut().zip(bytes.as_chunks::<2>().0) {
            *out = (nibble(pair[0])? << 4) + nibble(pair[1])?;
        }
        Some(Self(id))
    }
}

impl Serialize for InvocationId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for InvocationId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = InvocationId;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 16-byte byte string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<InvocationId, E> {
                <[u8; 16]>::try_from(v)
                    .map(InvocationId)
                    .map_err(|_| E::invalid_length(v.len(), &self))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<InvocationId, E> {
                self.visit_bytes(&v)
            }
        }
        d.deserialize_byte_buf(V)
    }
}

/// The context, then the CBOR of the obligation's `(id, params)`; the signature is not part of it.
pub fn launch_signing_bytes(
    ob: &WireObligation,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtoCodecError> {
    crate::task::signing_bytes(
        LAUNCH_SIGNING_CONTEXT,
        &(&ob.id, &ob.params),
        LAUNCH_FRAME_MAX,
    )
}

/// A big-endian `u32` length, then the obligation's CBOR, in one buffer of exactly that size.
pub fn encode_launch_frame(
    ob: &WireObligation,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtoCodecError> {
    crate::launch_wire::encode_frame(ob)
}

pub fn decode_launch_frame(b: &[u8]) -> Result<WireObligation, ProtoCodecError> {
    crate::launch_wire::decode_frame(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WireAttr, WireObligation};
    use std::collections::BTreeMap;

    fn obligation() -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::from([
                ("deadline".to_owned(), WireAttr::Int(1_700_000_000_000)),
                ("invocation.id".to_owned(), WireAttr::Str("ab".repeat(16))),
                (
                    "workspace.mask".to_owned(),
                    WireAttr::List(vec!["*.key".into()]),
                ),
            ]),
            signature: None,
        }
    }

    fn signed(mut ob: WireObligation, byte: u8) -> WireObligation {
        ob.signature = Some(crate::TaskSignature {
            alg: "a".into(),
            leaf: crate::Bytes::new(zeroize::Zeroizing::new(vec![byte; 4])),
            chain: vec![],
            sig: crate::Bytes::new(zeroize::Zeroizing::new(vec![byte; 4])),
        });
        ob
    }

    #[test]
    fn each_runner_has_an_order_socket_and_a_relay_socket() {
        assert_eq!(RUNNER_SOCKET, "/run/maknae-tool/run.sock");
        assert_eq!(RUNNER_AGENT_SOCKET, "/run/maknae-tool/run-agents.sock");
        assert_eq!(RUNNER_RELAY_SOCKET, "/run/maknae-tool/relay.sock");
        assert_eq!(
            RUNNER_AGENT_RELAY_SOCKET,
            "/run/maknae-tool/relay-agents.sock"
        );
        assert_eq!(SUBJECT_CONTEXT, "subject.context");
    }

    #[test]
    fn signing_bytes_exclude_the_signature() {
        let bare = launch_signing_bytes(&obligation()).unwrap();
        let one = launch_signing_bytes(&signed(obligation(), 1)).unwrap();
        let two = launch_signing_bytes(&signed(obligation(), 2)).unwrap();
        assert_eq!(*bare, *one);
        assert_eq!(*one, *two);
    }

    #[test]
    fn signing_bytes_change_with_every_param() {
        let base = launch_signing_bytes(&obligation()).unwrap();
        let mut other_id = obligation();
        other_id.id = "tool.launcX".into();
        let mut other_key = obligation();
        let value = other_key.params.remove("deadline").unwrap();
        other_key.params.insert("deadlinX".into(), value);
        let mut other_value = obligation();
        other_value
            .params
            .insert("deadline".into(), WireAttr::Int(1_700_000_000_001));
        let mut extra = obligation();
        extra.params.insert("extra".into(), WireAttr::Bool(true));
        let mut fewer = obligation();
        fewer.params.remove("workspace.mask");
        for edited in [other_id, other_key, other_value, extra, fewer] {
            assert_ne!(*launch_signing_bytes(&edited).unwrap(), *base, "{edited:?}");
        }
    }

    #[test]
    fn signing_bytes_start_with_the_context() {
        let bytes = launch_signing_bytes(&obligation()).unwrap();
        assert_eq!(
            &bytes[..LAUNCH_SIGNING_CONTEXT.len()],
            LAUNCH_SIGNING_CONTEXT
        );
        assert!(bytes.len() > LAUNCH_SIGNING_CONTEXT.len());
    }

    #[test]
    fn a_launch_frame_round_trips_and_refuses_a_short_or_oversized_frame() {
        let sent = signed(obligation(), 3);
        let frame = encode_launch_frame(&sent).unwrap();
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4);
        assert_eq!(decode_launch_frame(&frame).unwrap(), sent);

        assert!(decode_launch_frame(&frame[..3]).is_err());
        assert!(decode_launch_frame(&frame[..frame.len() - 1]).is_err());
        let mut long = frame.clone();
        long.push(0);
        assert!(decode_launch_frame(&long).is_err());
        let mut inside = Vec::new();
        ciborium::into_writer(&sent, &mut inside).unwrap();
        inside.push(0);
        let mut padded = (inside.len() as u32).to_be_bytes().to_vec();
        padded.extend(&inside);
        assert!(decode_launch_frame(&padded).is_err());
        let mut over = vec![0u8; 4];
        over.copy_from_slice(&((LAUNCH_FRAME_MAX + 1) as u32).to_be_bytes());
        over.extend(vec![0u8; LAUNCH_FRAME_MAX + 1]);
        assert!(decode_launch_frame(&over).is_err());

        let mut huge = obligation();
        huge.params
            .insert("pad".into(), WireAttr::Str("x".repeat(LAUNCH_FRAME_MAX)));
        assert!(encode_launch_frame(&huge).is_err());
    }

    #[test]
    fn a_launch_frame_is_encoded_once_at_its_exact_size_and_zeroizing() {
        let sent = signed(obligation(), 3);
        let frame: zeroize::Zeroizing<Vec<u8>> = encode_launch_frame(&sent).unwrap();
        assert_eq!(frame.capacity(), frame.len(), "allocated once, never grown");
        assert_eq!(frame.len(), 4 + crate::wire::enc(&sent).unwrap().len());
        assert_eq!(decode_launch_frame(&frame).unwrap(), sent);
    }

    #[test]
    fn the_longest_launch_span_is_a_day() {
        assert_eq!(MAX_OBLIGATION_SPAN.as_millis(), 86_400_000);
    }

    #[test]
    fn an_invocation_id_hex_round_trips_and_refuses_bad_text() {
        let id = InvocationId([0xab; 16]);
        assert_eq!(id.to_hex(), "ab".repeat(16));
        assert_eq!(InvocationId::parse_hex(&id.to_hex()), Some(id));
        assert_eq!(InvocationId::parse_hex(&"a".repeat(31)), None);
        assert_eq!(InvocationId::parse_hex(&"a".repeat(33)), None);
        assert_eq!(InvocationId::parse_hex(&"AB".repeat(16)), None);
        assert_eq!(
            InvocationId::parse_hex(&format!("{}g", "a".repeat(31))),
            None
        );
        assert_eq!(
            InvocationId::parse_hex(&format!("{}+", "a".repeat(31))),
            None
        );
    }

    #[test]
    fn parse_hex_reads_every_digit_and_letter_in_both_nibble_positions() {
        let text = "0123456789abcdeffedcba9876543210";
        let want = InvocationId([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        assert_eq!(InvocationId::parse_hex(text), Some(want));
        assert_eq!(want.to_hex(), text);
        for b in 0..=255u8 {
            let id = InvocationId([b; 16]);
            assert_eq!(InvocationId::parse_hex(&id.to_hex()), Some(id), "{b:#04x}");
        }
    }

    #[test]
    fn a_wrong_type_names_what_an_invocation_id_expects() {
        use serde::de::value::{Error, StrDeserializer};
        let e = InvocationId::deserialize(StrDeserializer::<Error>::new("x")).unwrap_err();
        assert!(e.to_string().contains("a 16-byte byte string"), "{e}");
    }

    fn frame_of_body_len(len: usize) -> Vec<u8> {
        let body_of = |n: usize| {
            let mut ob = obligation();
            ob.params.insert("pad".into(), WireAttr::Str("x".repeat(n)));
            crate::wire::enc(&ob).unwrap()
        };
        let probe = 1 << 17;
        let body = body_of(probe + len - body_of(probe).len());
        assert_eq!(body.len(), len);
        let mut frame = (len as u32).to_be_bytes().to_vec();
        frame.extend(body);
        frame
    }

    #[test]
    fn a_launch_frame_at_its_cap_decodes_and_one_byte_over_does_not() {
        let at = frame_of_body_len(LAUNCH_FRAME_MAX);
        assert!(decode_launch_frame(&at).is_ok());
        assert_eq!(
            *encode_launch_frame(&decode_launch_frame(&at).unwrap()).unwrap(),
            at
        );
        let over = frame_of_body_len(LAUNCH_FRAME_MAX + 1);
        let e = decode_launch_frame(&over).unwrap_err();
        assert!(e.to_string().contains("launch frame over its cap"), "{e}");
    }

    #[test]
    fn an_invocation_id_is_a_16_byte_string_on_the_wire() {
        let id = InvocationId([7; 16]);
        let mut b = Vec::new();
        ciborium::into_writer(&id, &mut b).unwrap();
        let value: ciborium::Value = ciborium::from_reader(b.as_slice()).unwrap();
        assert_eq!(value, ciborium::Value::Bytes(vec![7; 16]));
        assert_eq!(
            ciborium::from_reader::<InvocationId, _>(b.as_slice()).unwrap(),
            id
        );
        let from_slice: InvocationId = ciborium::from_reader(b.as_slice()).unwrap();
        assert_eq!(from_slice, id);
        let mut short = Vec::new();
        ciborium::into_writer(&ciborium::Value::Bytes(vec![1; 15]), &mut short).unwrap();
        assert!(ciborium::from_reader::<InvocationId, _>(short.as_slice()).is_err());
    }
}
