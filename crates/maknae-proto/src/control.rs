//! The agent control channel's wire types (#746): one verb, one closed notice set, no task and no credential.
use crate::{ProtoCodecError, ProtoError, TaskId, PROTOCOL_VERSION};
use serde::de::DeserializeOwned;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

pub const NOTICES_MAX: usize = 8;

/// How often the agent polls its held control session; the kernel's idle floor for a seated
/// session is three of these.
pub const CONTROL_POLL_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
pub const CONTROL_REPLY_ENVELOPE: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct NoticeId(pub [u8; 16]);

impl Serialize for NoticeId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for NoticeId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = NoticeId;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 16-byte byte string")
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<NoticeId, E> {
                <[u8; 16]>::try_from(v.as_slice())
                    .map(NoticeId)
                    .map_err(|_| E::invalid_length(v.len(), &self))
            }
        }
        d.deserialize_byte_buf(V)
    }
}

impl std::fmt::Display for NoticeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A closed set of notice bodies. Sealed: only this crate defines one.
///
/// ```compile_fail,E0277
/// #[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
/// struct Outside;
/// impl maknae_proto::NoticeBody for Outside {
///     const NOTICE_MAX_BYTES: usize = 1;
///     fn kind(&self) -> &'static str { "outside" }
/// }
/// ```
pub trait NoticeBody:
    sealed::Sealed
    + Serialize
    + DeserializeOwned
    + Clone
    + PartialEq
    + std::fmt::Debug
    + Send
    + Sync
    + 'static
{
    const NOTICE_MAX_BYTES: usize;
    fn kind(&self) -> &'static str;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentNotice {
    Stop,
}

impl sealed::Sealed for AgentNotice {}

impl NoticeBody for AgentNotice {
    const NOTICE_MAX_BYTES: usize = 96;
    fn kind(&self) -> &'static str {
        match self {
            AgentNotice::Stop => "stop",
        }
    }
}

/// An agent's name under `maknae_config::AgentId::parse`'s rule, which this crate cannot name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AgentName(String);

impl AgentName {
    pub fn parse(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
        let inner = |b: u8| edge(b) || b == b'.' || b == b'-';
        let ok = (1..=32).contains(&bytes.len())
            && edge(bytes[0])
            && edge(bytes[bytes.len() - 1])
            && bytes.iter().all(|&b| inner(b))
            && !["data", "list"].contains(&s);
        ok.then(|| Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for AgentName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        AgentName::parse(&raw).ok_or_else(|| de::Error::custom("not an agent name"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopScope {
    Task(TaskId),
    Agent(AgentName),
    User(u32),
    Site,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelperNotice {
    Stop(StopScope),
    Release(StopScope),
}

impl sealed::Sealed for HelperNotice {}

impl NoticeBody for HelperNotice {
    const NOTICE_MAX_BYTES: usize = 160;
    fn kind(&self) -> &'static str {
        match self {
            HelperNotice::Stop(_) => "stop",
            HelperNotice::Release(_) => "release",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ControlVerb {
    NoticePoll {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub protocol_version: u16,
    pub verb: ControlVerb,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Notice<B: NoticeBody> {
    pub id: NoticeId,
    pub task: Option<TaskId>,
    pub body: B,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct ControlResponse<B: NoticeBody> {
    pub protocol_version: u16,
    pub result: Result<Vec<Notice<B>>, ProtoError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound = "")]
pub enum ControlDown<B: NoticeBody> {
    Reply(ControlResponse<B>),
    Ring,
}

const CONTROL_DOWN_TAG: usize = 8;

pub const fn control_reply_cap<B: NoticeBody>() -> usize {
    NOTICES_MAX * B::NOTICE_MAX_BYTES + CONTROL_REPLY_ENVELOPE + CONTROL_DOWN_TAG
}

pub fn encode_control_request(r: &ControlRequest) -> Result<Vec<u8>, ProtoCodecError> {
    crate::wire::enc(r)
}

pub fn decode_control_request(b: &[u8]) -> Result<ControlRequest, ProtoCodecError> {
    let r: ControlRequest =
        ciborium::from_reader(b).map_err(|e| ProtoCodecError::Decode(e.to_string()))?;
    if r.protocol_version != PROTOCOL_VERSION {
        return Err(ProtoCodecError::UnsupportedVersion(r.protocol_version));
    }
    Ok(r)
}

fn over_notices<B: NoticeBody>(d: &ControlDown<B>) -> bool {
    matches!(d, ControlDown::Reply(r) if matches!(&r.result, Ok(n) if n.len() > NOTICES_MAX))
}

pub fn encode_control_down<B: NoticeBody>(d: &ControlDown<B>) -> Result<Vec<u8>, ProtoCodecError> {
    if over_notices(d) {
        return Err(ProtoCodecError::Encode("too many notices".into()));
    }
    let buf = crate::wire::enc(d)?;
    if buf.len() > control_reply_cap::<B>() {
        return Err(ProtoCodecError::Encode("control reply over its cap".into()));
    }
    Ok(buf)
}

pub fn decode_control_down<B: NoticeBody>(b: &[u8]) -> Result<ControlDown<B>, ProtoCodecError> {
    let d: ControlDown<B> =
        ciborium::from_reader(b).map_err(|e| ProtoCodecError::Decode(e.to_string()))?;
    if let ControlDown::Reply(r) = &d {
        if r.protocol_version != PROTOCOL_VERSION {
            return Err(ProtoCodecError::UnsupportedVersion(r.protocol_version));
        }
    }
    if over_notices(&d) {
        return Err(ProtoCodecError::Decode("too many notices".into()));
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        decode_request, decode_response, encode_request, encode_response, ProtoErrCode, Request,
        RespResult, Response, Verb, CONTROL_REQUEST_MAX, CONTROL_RESPONSE_MAX,
    };

    fn poll() -> ControlRequest {
        ControlRequest {
            protocol_version: PROTOCOL_VERSION,
            verb: ControlVerb::NoticePoll {},
        }
    }

    fn widest() -> Notice<AgentNotice> {
        Notice {
            id: NoticeId([0xff; 16]),
            task: Some(TaskId([0xff; 16])),
            body: AgentNotice::Stop,
        }
    }

    fn refusal() -> ProtoError {
        ProtoError {
            code: ProtoErrCode::Unauthorized,
            message: "not authorized".into(),
        }
    }

    fn reply(n: usize) -> ControlResponse<AgentNotice> {
        ControlResponse {
            protocol_version: PROTOCOL_VERSION,
            result: Ok(vec![widest(); n]),
        }
    }

    fn down(n: usize) -> ControlDown<AgentNotice> {
        ControlDown::Reply(reply(n))
    }

    #[test]
    fn a_notice_poll_request_fits_the_control_request_cap() {
        assert!(encode_control_request(&poll()).unwrap().len() <= CONTROL_REQUEST_MAX);
    }

    #[test]
    fn a_control_request_round_trips() {
        let b = encode_control_request(&poll()).unwrap();
        assert_eq!(decode_control_request(&b).unwrap(), poll());
    }

    #[test]
    fn a_control_request_is_not_a_data_plane_request() {
        let b = encode_control_request(&poll()).unwrap();
        assert!(matches!(
            decode_request(&b),
            Err(ProtoCodecError::Decode(_))
        ));
    }

    #[test]
    fn a_data_plane_request_is_not_a_control_request() {
        for verb in [
            Verb::Ping,
            Verb::Whoami,
            Verb::ToolCatalog {},
            Verb::TaskClaim {
                seen_follow_ups: None,
            },
        ] {
            let b = encode_request(&Request {
                protocol_version: PROTOCOL_VERSION,
                verb,
                task: None,
            })
            .unwrap();
            assert!(matches!(
                decode_control_request(&b),
                Err(ProtoCodecError::Decode(_))
            ));
        }
    }

    #[test]
    fn a_data_plane_request_of_another_version_is_still_a_decode_error() {
        let b = encode_request(&Request {
            protocol_version: 2,
            verb: Verb::Ping,
            task: None,
        })
        .unwrap();
        assert!(matches!(
            decode_control_request(&b),
            Err(ProtoCodecError::Decode(_))
        ));
    }

    #[test]
    fn a_poll_carrying_an_extra_key_is_refused() {
        use ciborium::Value::{Map, Text};
        let verb = |inner: Vec<(ciborium::Value, ciborium::Value)>| {
            Map(vec![(Text("NoticePoll".into()), Map(inner))])
        };
        let req = |verb, extra: bool| {
            let mut m = vec![
                (Text("protocol_version".into()), 1u16.into()),
                (Text("verb".into()), verb),
            ];
            if extra {
                m.push((Text("task".into()), Text("x".into())));
            }
            let mut b = Vec::new();
            ciborium::into_writer(&Map(m), &mut b).unwrap();
            decode_control_request(&b)
        };
        assert!(req(verb(vec![]), false).is_ok());
        assert!(matches!(
            req(verb(vec![]), true),
            Err(ProtoCodecError::Decode(_))
        ));
        let inner = vec![(Text("task".into()), Text("x".into()))];
        assert!(matches!(
            req(verb(inner), false),
            Err(ProtoCodecError::Decode(_))
        ));
    }

    #[test]
    fn a_control_request_of_another_version_is_refused() {
        let mut r = poll();
        r.protocol_version = 2;
        let b = encode_control_request(&r).unwrap();
        assert!(matches!(
            decode_control_request(&b),
            Err(ProtoCodecError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn an_undecodable_control_response_is_a_decode_error() {
        for b in [
            &[][..],
            &[0xff, 0x00][..],
            &encode_control_request(&poll()).unwrap()[..],
        ] {
            assert!(
                matches!(
                    decode_control_down::<AgentNotice>(b),
                    Err(ProtoCodecError::Decode(_))
                ),
                "{b:?}"
            );
        }
    }

    #[test]
    fn a_control_response_of_another_version_is_refused() {
        let mut r = reply(1);
        r.protocol_version = 2;
        let b = encode_control_down(&ControlDown::Reply(r)).unwrap();
        assert!(matches!(
            decode_control_down::<AgentNotice>(&b),
            Err(ProtoCodecError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn the_widest_stop_notice_fits_its_bound() {
        let mut b = Vec::new();
        ciborium::into_writer(&widest(), &mut b).unwrap();
        assert!(b.len() <= AgentNotice::NOTICE_MAX_BYTES);
    }

    #[test]
    fn a_full_reply_fits_the_reply_cap() {
        let b = encode_control_down(&down(NOTICES_MAX)).unwrap();
        assert!(b.len() <= control_reply_cap::<AgentNotice>());
        assert_eq!(control_reply_cap::<AgentNotice>(), 1032);
    }

    #[test]
    fn the_refusal_reply_fits_the_reply_cap() {
        let b = encode_control_down(&ControlDown::Reply(ControlResponse::<AgentNotice> {
            protocol_version: PROTOCOL_VERSION,
            result: Err(refusal()),
        }))
        .unwrap();
        assert!(b.len() <= control_reply_cap::<AgentNotice>());
    }

    #[test]
    fn the_reply_cap_is_within_the_control_response_cap() {
        assert!(control_reply_cap::<AgentNotice>() <= CONTROL_RESPONSE_MAX);
    }

    #[test]
    fn a_reply_with_more_than_eight_notices_is_refused_both_ways() {
        assert!(matches!(
            encode_control_down(&down(NOTICES_MAX + 1)),
            Err(ProtoCodecError::Encode(_))
        ));
        let mut b = Vec::new();
        ciborium::into_writer(&down(NOTICES_MAX + 1), &mut b).unwrap();
        assert!(matches!(
            decode_control_down::<AgentNotice>(&b),
            Err(ProtoCodecError::Decode(_))
        ));
    }

    #[test]
    fn eight_notices_decode() {
        let b = encode_control_down(&down(NOTICES_MAX)).unwrap();
        assert_eq!(
            decode_control_down::<AgentNotice>(&b).unwrap(),
            down(NOTICES_MAX)
        );
    }

    #[test]
    fn a_control_response_round_trips_and_is_not_a_data_plane_response() {
        let b = encode_control_down(&down(2)).unwrap();
        assert_eq!(decode_control_down::<AgentNotice>(&b).unwrap(), down(2));
        assert!(decode_response(&b).is_err());
    }

    #[test]
    fn a_data_plane_refusal_and_a_control_refusal_encode_identically() {
        let data = encode_response(&Response::new(
            PROTOCOL_VERSION,
            RespResult::Err(refusal()),
            None,
        ))
        .unwrap();
        let control = crate::wire::enc(&ControlResponse::<AgentNotice> {
            protocol_version: PROTOCOL_VERSION,
            result: Err(refusal()),
        })
        .unwrap();
        assert_eq!(data, control);
    }

    #[test]
    fn a_ring_round_trips_and_carries_nothing() {
        let b = encode_control_down::<AgentNotice>(&ControlDown::Ring).unwrap();
        let mut bare = Vec::new();
        ciborium::into_writer(&ciborium::Value::Text("Ring".into()), &mut bare).unwrap();
        assert_eq!(b, bare);
        assert_eq!(
            decode_control_down::<AgentNotice>(&b).unwrap(),
            ControlDown::Ring
        );
        assert!(decode_control_down::<HelperNotice>(&b).is_ok());
    }

    #[test]
    fn a_ring_is_neither_a_reply_nor_a_request() {
        let b = encode_control_down::<AgentNotice>(&ControlDown::Ring).unwrap();
        assert!(decode_control_request(&b).is_err());
        assert!(decode_response(&b).is_err());
    }

    #[test]
    fn the_down_tag_covers_the_reply_wrapper() {
        for n in [0, 1, NOTICES_MAX] {
            let wrapped = encode_control_down(&down(n)).unwrap().len();
            let bare = crate::wire::enc(&reply(n)).unwrap().len();
            assert!(wrapped > bare);
            assert!(wrapped - bare <= CONTROL_DOWN_TAG, "{n}");
        }
    }

    #[test]
    fn the_notice_id_prints_as_32_hex() {
        assert_eq!(NoticeId([0xab; 16]).to_string(), "ab".repeat(16));
    }

    #[test]
    fn a_notice_id_of_another_length_does_not_decode() {
        let mut b = Vec::new();
        ciborium::into_writer(&ciborium::Value::Bytes(vec![1u8; 15]), &mut b).unwrap();
        let e = ciborium::from_reader::<NoticeId, _>(b.as_slice()).unwrap_err();
        assert!(e.to_string().contains("16-byte"));
    }

    #[test]
    fn a_reply_of_exactly_the_cap_encodes_and_one_over_does_not() {
        let cap = control_reply_cap::<AgentNotice>();
        let sized = |m: usize| {
            ControlDown::Reply(ControlResponse::<AgentNotice> {
                protocol_version: PROTOCOL_VERSION,
                result: Err(ProtoError {
                    code: ProtoErrCode::Unauthorized,
                    message: "x".repeat(m),
                }),
            })
        };
        let raw = |m: usize| {
            let mut b = Vec::new();
            ciborium::into_writer(&sized(m), &mut b).unwrap();
            b.len()
        };
        let m = (0..cap)
            .find(|m| raw(*m) == cap)
            .expect("a message length hits the cap exactly");
        assert_eq!(encode_control_down(&sized(m)).unwrap().len(), cap);
        assert!(encode_control_down(&sized(m + 1)).is_err());
    }

    #[test]
    fn the_stop_kind_is_stop() {
        assert_eq!(AgentNotice::Stop.kind(), "stop");
    }

    fn all_scopes() -> [StopScope; 4] {
        [
            StopScope::Task(TaskId([0xff; 16])),
            StopScope::Agent(AgentName::parse(&"a".repeat(32)).unwrap()),
            StopScope::User(u32::MAX),
            StopScope::Site,
        ]
    }

    fn all_orders() -> Vec<(HelperNotice, &'static str)> {
        all_scopes()
            .into_iter()
            .flat_map(|scope| {
                [
                    (HelperNotice::Stop(scope.clone()), "stop"),
                    (HelperNotice::Release(scope), "release"),
                ]
            })
            .collect()
    }

    #[test]
    fn a_helper_order_round_trips_for_every_scope() {
        for (order, kind) in all_orders() {
            let response = ControlDown::Reply(ControlResponse::<HelperNotice> {
                protocol_version: PROTOCOL_VERSION,
                result: Ok(vec![Notice {
                    id: NoticeId([1; 16]),
                    task: None,
                    body: order.clone(),
                }]),
            });
            let b = encode_control_down(&response).unwrap();
            assert_eq!(decode_control_down::<HelperNotice>(&b).unwrap(), response);
            assert_eq!(order.kind(), kind);
        }
    }

    #[test]
    fn a_helper_order_fits_its_notice_cap() {
        for (order, _) in all_orders() {
            let mut b = Vec::new();
            ciborium::into_writer(
                &Notice {
                    id: NoticeId([0xff; 16]),
                    task: Some(TaskId([0xff; 16])),
                    body: order,
                },
                &mut b,
            )
            .unwrap();
            assert!(b.len() <= HelperNotice::NOTICE_MAX_BYTES, "{}", b.len());
        }
        assert_eq!(HelperNotice::NOTICE_MAX_BYTES, 160);
    }

    #[test]
    fn an_agent_name_the_agent_rule_refuses_does_not_decode() {
        let decode = |name: &str| {
            let mut b = Vec::new();
            ciborium::into_writer(&ciborium::Value::Text(name.into()), &mut b).unwrap();
            ciborium::from_reader::<AgentName, _>(b.as_slice())
        };
        assert_eq!(decode("hobi").unwrap().as_str(), "hobi");
        assert_eq!(decode("a.b-c_d").unwrap().as_str(), "a.b-c_d");
        assert_eq!(AgentName::parse("suga").unwrap().as_str(), "suga");
        for refused in [
            "",
            &"a".repeat(33),
            "-a",
            "a-",
            ".a",
            "A",
            "a b",
            "data",
            "list",
        ] {
            assert!(decode(refused).is_err(), "{refused:?}");
            assert_eq!(AgentName::parse(refused), None, "{refused:?}");
        }
    }
}
