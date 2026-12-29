//! The `maknae-proxy` ↔ `maknaed` socket frames (#566).
//!
//! Not a subject `Verb`: the proxy daemon is the only peer on this socket.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::desired::WorkScope;
use crate::ProtoCodecError;

pub const PROXY_FRAME_MAX: usize = 4096;

const IDENTITY_HEX_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMethod {
    Connect,
    Forward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenRule {
    Named,
    Literal(std::net::IpAddr),
}

/// The bearer identity a client presents: exactly 64 lowercase hex characters.
pub struct ProxyIdentityHex(Zeroizing<String>);

pub fn is_identity_hex(s: &str) -> bool {
    s.len() == IDENTITY_HEX_LEN && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl ProxyIdentityHex {
    pub fn new(hex: Zeroizing<String>) -> Result<Self, ProtoCodecError> {
        if is_identity_hex(&hex) {
            Ok(Self(hex))
        } else {
            Err(ProtoCodecError::Decode(
                "proxy identity is not 64 lowercase hex characters".into(),
            ))
        }
    }

    /// Callers must not copy this into a non-zeroizing buffer.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Clone for ProxyIdentityHex {
    fn clone(&self) -> Self {
        let mut copy = Zeroizing::new(String::with_capacity(IDENTITY_HEX_LEN));
        copy.push_str(self.as_str());
        Self(copy)
    }
}

impl PartialEq for ProxyIdentityHex {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for ProxyIdentityHex {}

impl std::fmt::Debug for ProxyIdentityHex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyIdentityHex(<redacted>)")
    }
}

impl Serialize for ProxyIdentityHex {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ProxyIdentityHex {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = ProxyIdentityHex;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("64 lowercase hex characters")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if !is_identity_hex(v) {
                    return Err(E::custom(
                        "proxy identity is not 64 lowercase hex characters",
                    ));
                }
                let mut s = Zeroizing::new(String::with_capacity(IDENTITY_HEX_LEN));
                s.push_str(v);
                Ok(ProxyIdentityHex(s))
            }
        }
        d.deserialize_any(V)
    }
}

/// One frame on the proxy → `maknaed` socket.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyFrame {
    Decide {
        identity: ProxyIdentityHex,
        host: String,
        port: u16,
        peer_uid: Option<u32>,
        method: ProxyMethod,
    },
    Closed {
        ticket: String,
        reason: String,
        bytes_up: u64,
        bytes_down: u64,
        duration_ms: u64,
    },
}

/// One reply on the `maknaed` → proxy socket.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyReply {
    Admit {
        ticket: String,
        capacity_key: String,
        expires_at_unix_ms: u64,
        screen: ScreenRule,
        attribution: String,
        scope: WorkScope,
    },
    Challenge,
    Refuse {
        status: u16,
        reason: String,
    },
    Recorded,
}

fn encode_bounded<T: Serialize>(v: &T) -> Result<Zeroizing<Vec<u8>>, ProtoCodecError> {
    let mut buf = Zeroizing::new(vec![0; PROXY_FRAME_MAX]);
    let mut writer = std::io::Cursor::new(buf.as_mut_slice());
    ciborium::into_writer(v, &mut writer).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    let len = writer.position() as usize;
    buf.truncate(len);
    Ok(buf)
}

fn decode_bounded<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ProtoCodecError> {
    if bytes.len() > PROXY_FRAME_MAX {
        return Err(ProtoCodecError::Decode(format!(
            "proxy frame is {} bytes, over the {PROXY_FRAME_MAX}-byte cap",
            bytes.len()
        )));
    }
    let mut scratch = Zeroizing::new(vec![0u8; PROXY_FRAME_MAX]);
    let mut rest = bytes;
    let item = ciborium::from_reader_with_buffer(&mut rest, scratch.as_mut_slice())
        .map_err(|e| ProtoCodecError::Decode(e.to_string()))?;
    if !rest.is_empty() {
        return Err(ProtoCodecError::Decode(
            "proxy frame has bytes after the item".into(),
        ));
    }
    Ok(item)
}

pub fn encode_proxy(frame: &ProxyFrame) -> Result<Zeroizing<Vec<u8>>, ProtoCodecError> {
    encode_bounded(frame)
}

pub fn encode_proxy_reply(reply: &ProxyReply) -> Result<Zeroizing<Vec<u8>>, ProtoCodecError> {
    encode_bounded(reply)
}

pub fn decode_proxy_frame(bytes: &[u8]) -> Result<ProxyFrame, ProtoCodecError> {
    decode_bounded(bytes)
}

pub fn decode_proxy_reply(bytes: &[u8]) -> Result<ProxyReply, ProtoCodecError> {
    decode_bounded(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENTINEL: &str = "5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0001";

    fn ident(s: &str) -> ProxyIdentityHex {
        ProxyIdentityHex::new(Zeroizing::new(s.to_string())).unwrap()
    }

    fn scope() -> WorkScope {
        WorkScope {
            uid: 501,
            agent: Some("hobi".into()),
            task: Some(crate::desired::TaskRun {
                task: crate::TaskId([7; 16]),
                run: 2,
            }),
            since: 7,
        }
    }

    fn decide(host: &str) -> ProxyFrame {
        ProxyFrame::Decide {
            identity: ident(SENTINEL),
            host: host.into(),
            port: 443,
            peer_uid: Some(501),
            method: ProxyMethod::Connect,
        }
    }

    #[test]
    fn a_clone_is_equal_and_exactly_sized() {
        let a = ident(SENTINEL);
        let b = a.clone();
        assert_eq!(a, b);
        assert_eq!(b.as_str(), SENTINEL);
        assert_eq!(b.0.capacity(), IDENTITY_HEX_LEN);
    }

    #[test]
    fn decide_round_trips_for_both_methods_and_peer_uid_shapes() {
        for (method, peer_uid) in [
            (ProxyMethod::Connect, Some(7)),
            (ProxyMethod::Forward, None),
        ] {
            let f = ProxyFrame::Decide {
                identity: ident(SENTINEL),
                host: "example.com".into(),
                port: 80,
                peer_uid,
                method,
            };
            assert_eq!(decode_proxy_frame(&encode_proxy(&f).unwrap()).unwrap(), f);
        }
    }

    #[test]
    fn closed_round_trips() {
        let f = ProxyFrame::Closed {
            ticket: "t-1".into(),
            reason: "client-eof".into(),
            bytes_up: 1,
            bytes_down: u64::MAX,
            duration_ms: 42,
        };
        assert_eq!(decode_proxy_frame(&encode_proxy(&f).unwrap()).unwrap(), f);
    }

    #[test]
    fn every_reply_round_trips_with_both_screen_rules() {
        let literal = ScreenRule::Literal("2001:db8::1".parse().unwrap());
        let v4 = ScreenRule::Literal("192.0.2.7".parse().unwrap());
        for screen in [ScreenRule::Named, literal, v4] {
            let r = ProxyReply::Admit {
                ticket: "t".into(),
                capacity_key: "k".into(),
                expires_at_unix_ms: 1_700_000_000_000,
                screen,
                attribution: "subject=alice; invocation=56".into(),
                scope: scope(),
            };
            let bytes = encode_proxy_reply(&r).unwrap();
            assert_eq!(decode_proxy_reply(&bytes).unwrap(), r);
        }
        for r in [
            ProxyReply::Challenge,
            ProxyReply::Recorded,
            ProxyReply::Refuse {
                status: 503,
                reason: "maknaed unavailable".into(),
            },
        ] {
            let bytes = encode_proxy_reply(&r).unwrap();
            assert_eq!(decode_proxy_reply(&bytes).unwrap(), r);
        }
    }

    #[test]
    fn an_admit_carries_its_attribution_on_the_wire() {
        let r = ProxyReply::Admit {
            ticket: "t".into(),
            capacity_key: "k".into(),
            expires_at_unix_ms: 1,
            screen: ScreenRule::Named,
            attribution: "subject=bob; invocation=0a".into(),
            scope: scope(),
        };
        let bytes = encode_proxy_reply(&r).unwrap();
        let ProxyReply::Admit { attribution, .. } = decode_proxy_reply(&bytes).unwrap() else {
            panic!("not an admit")
        };
        assert_eq!(attribution, "subject=bob; invocation=0a");
        assert!(bytes
            .windows(b"attribution".len())
            .any(|w| w == b"attribution"));
    }

    #[test]
    fn an_oversize_frame_is_refused_on_encode_and_on_decode() {
        let big = decide(&"a".repeat(PROXY_FRAME_MAX));
        assert!(matches!(
            encode_proxy(&big),
            Err(ProtoCodecError::Encode(_))
        ));
        let mut bytes = encode_proxy(&decide("example.com")).unwrap().to_vec();
        bytes.resize(PROXY_FRAME_MAX + 1, 0);
        assert!(matches!(
            decode_proxy_frame(&bytes),
            Err(ProtoCodecError::Decode(_))
        ));
        let reply = ProxyReply::Refuse {
            status: 400,
            reason: "r".repeat(PROXY_FRAME_MAX),
        };
        assert!(encode_proxy_reply(&reply).is_err());
        let mut rb = encode_proxy_reply(&ProxyReply::Challenge).unwrap().to_vec();
        rb.resize(PROXY_FRAME_MAX + 1, 0);
        assert!(decode_proxy_reply(&rb).is_err());
    }

    #[test]
    fn an_admission_without_a_scope_does_not_decode() {
        let r = ProxyReply::Admit {
            ticket: "t".into(),
            capacity_key: "k".into(),
            expires_at_unix_ms: 1,
            screen: ScreenRule::Named,
            attribution: "subject=bob; invocation=0a".into(),
            scope: scope(),
        };
        let bytes = encode_proxy_reply(&r).unwrap();
        let mut v: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let ciborium::Value::Map(outer) = &mut v else {
            panic!("not a map: {v:?}");
        };
        let ciborium::Value::Map(fields) = &mut outer[0].1 else {
            panic!("not a map: {outer:?}");
        };
        fields.retain(|(k, _)| k.as_text() != Some("scope"));
        let mut without = Vec::new();
        ciborium::into_writer(&v, &mut without).unwrap();
        let refused = decode_proxy_reply(&without).unwrap_err().to_string();
        assert!(refused.contains("scope"), "{refused}");
    }

    fn reason_of_len(n: usize) -> ProxyReply {
        ProxyReply::Refuse {
            status: 400,
            reason: "r".repeat(n),
        }
    }

    #[test]
    fn a_frame_of_exactly_the_cap_encodes_and_decodes() {
        let base = encode_proxy_reply(&reason_of_len(0)).unwrap().len();
        let n = PROXY_FRAME_MAX - base - 2;
        let at_cap = encode_proxy_reply(&reason_of_len(n)).unwrap();
        assert_eq!(at_cap.len(), PROXY_FRAME_MAX);
        assert_eq!(decode_proxy_reply(&at_cap).unwrap(), reason_of_len(n));
        assert!(encode_proxy_reply(&reason_of_len(n + 1)).is_err());
    }

    #[test]
    fn trailing_bytes_after_the_item_are_refused() {
        let mut f = encode_proxy(&decide("example.com")).unwrap().to_vec();
        f.push(0);
        assert!(decode_proxy_frame(&f).is_err());
        let mut r = encode_proxy_reply(&ProxyReply::Challenge).unwrap().to_vec();
        r.push(0);
        assert!(decode_proxy_reply(&r).is_err());
    }

    #[test]
    fn a_literal_screen_rule_round_trips_directly() {
        for ip in ["192.0.2.7", "2001:db8::1"] {
            let s = ScreenRule::Literal(ip.parse().unwrap());
            let mut out = Vec::new();
            ciborium::into_writer(&s, &mut out).unwrap();
            assert_eq!(ciborium::from_reader::<ScreenRule, _>(&out[..]).unwrap(), s);
        }
    }

    #[test]
    fn a_malformed_identity_is_refused_at_construction() {
        let good = SENTINEL;
        for bad in [
            &good[..63],
            &format!("{good}0"),
            &good.to_uppercase(),
            &format!("{}g", &good[..63]),
            "",
        ] {
            assert!(
                ProxyIdentityHex::new(Zeroizing::new(bad.to_string())).is_err(),
                "{bad:?}"
            );
        }
        assert!(ProxyIdentityHex::new(Zeroizing::new(good.to_string())).is_ok());
    }

    #[derive(Serialize)]
    #[serde(rename_all = "snake_case")]
    enum RawFrame {
        Decide {
            identity: String,
            host: String,
            port: u16,
            peer_uid: Option<u32>,
            method: ProxyMethod,
        },
    }

    fn raw_decide(identity: String) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(
            &RawFrame::Decide {
                identity,
                host: "h".into(),
                port: 1,
                peer_uid: None,
                method: ProxyMethod::Forward,
            },
            &mut out,
        )
        .unwrap();
        out
    }

    #[test]
    fn a_malformed_identity_is_refused_at_decode() {
        assert!(decode_proxy_frame(&raw_decide(SENTINEL.into())).is_ok());
        for bad in [
            SENTINEL[..63].to_string(),
            format!("{SENTINEL}0"),
            SENTINEL.to_uppercase(),
            format!("{}g", &SENTINEL[..63]),
        ] {
            assert!(decode_proxy_frame(&raw_decide(bad)).is_err());
        }
    }

    #[test]
    fn identities_compare_by_value() {
        let other = format!("{}2", &SENTINEL[..63]);
        assert_eq!(ident(SENTINEL), ident(SENTINEL));
        assert_ne!(ident(SENTINEL), ident(&other));
    }

    #[test]
    fn debug_never_shows_the_identity() {
        let shown = format!("{:?}", decide("example.com"));
        assert!(!shown.contains(SENTINEL), "{shown}");
        assert!(shown.contains("ProxyIdentityHex(<redacted>)"), "{shown}");
        assert_eq!(
            format!("{:?}", ident(SENTINEL)),
            "ProxyIdentityHex(<redacted>)"
        );
    }

    #[test]
    fn an_identity_that_is_not_text_is_refused() {
        #[derive(Serialize)]
        #[serde(rename_all = "snake_case")]
        enum Raw {
            Decide {
                identity: u64,
                host: String,
                port: u16,
                peer_uid: Option<u32>,
                method: ProxyMethod,
            },
        }
        let mut out = Vec::new();
        let f = Raw::Decide {
            identity: 7,
            host: "h".into(),
            port: 1,
            peer_uid: None,
            method: ProxyMethod::Forward,
        };
        ciborium::into_writer(&f, &mut out).unwrap();
        let err = decode_proxy_frame(&out).unwrap_err().to_string();
        assert!(err.contains("64 lowercase hex"), "{err}");
    }

    #[test]
    fn an_unknown_variant_is_refused() {
        let mut out = Vec::new();
        ciborium::into_writer("bogus", &mut out).unwrap();
        assert!(decode_proxy_frame(&out).is_err());
        assert!(decode_proxy_reply(&out).is_err());
    }
}
