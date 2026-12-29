//! The agent control channel's wire types (#746, #875): the state poll, with no task object
//! and no credential.
use crate::desired::{
    AgentResource, Applied, CrlPart, State, AGENT_STOPPED_MAX, STOPPED_ENTRY_MAX,
};
use crate::{ProtoCodecError, ProtoError, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};

/// How often the agent polls its held control session.
pub const CONTROL_POLL_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
pub const CONTROL_REPLY_ENVELOPE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ControlVerb {
    /// The member's [`crate::desired::Ack`], asking for the state it must hold.
    StatePoll {
        epoch: u64,
        received: u64,
        applied: Applied,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub protocol_version: u16,
    pub verb: ControlVerb,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateResponse {
    pub protocol_version: u16,
    pub result: Result<State<AgentResource>, ProtoError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlDown {
    State(StateResponse),
    Ring,
    CrlPart(CrlPart),
}

const CONTROL_DOWN_TAG: usize = 8;

pub const fn control_state_cap() -> usize {
    AGENT_STOPPED_MAX * STOPPED_ENTRY_MAX + CONTROL_REPLY_ENVELOPE + CONTROL_DOWN_TAG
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

fn over_bound(d: &ControlDown) -> Option<&'static str> {
    match d {
        ControlDown::State(r) => matches!(&r.result, Ok(s) if s.stopped.len() > AGENT_STOPPED_MAX)
            .then_some("too many stopped entries"),
        ControlDown::Ring => None,
        ControlDown::CrlPart(part) => part.over_bound(),
    }
}

pub fn encode_control_down(d: &ControlDown) -> Result<Vec<u8>, ProtoCodecError> {
    if let Some(why) = over_bound(d) {
        return Err(ProtoCodecError::Encode(why.into()));
    }
    let buf = crate::wire::enc(d)?;
    if buf.len() > control_state_cap() {
        return Err(ProtoCodecError::Encode("control reply over its cap".into()));
    }
    Ok(buf)
}

pub fn decode_control_down(b: &[u8]) -> Result<ControlDown, ProtoCodecError> {
    let d: ControlDown =
        ciborium::from_reader(b).map_err(|e| ProtoCodecError::Decode(e.to_string()))?;
    let version = match &d {
        ControlDown::State(r) => Some(r.protocol_version),
        ControlDown::Ring | ControlDown::CrlPart(_) => None,
    };
    if let Some(other) = version.filter(|v| *v != PROTOCOL_VERSION) {
        return Err(ProtoCodecError::UnsupportedVersion(other));
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired::{ApplyFailure, TaskRun};
    use crate::{
        decode_request, decode_response, encode_request, encode_response, ProtoErrCode, Request,
        RespResult, Response, Verb, CONTROL_REQUEST_MAX, CONTROL_RESPONSE_MAX,
    };

    fn poll() -> ControlRequest {
        ControlRequest {
            protocol_version: PROTOCOL_VERSION,
            verb: ControlVerb::StatePoll {
                epoch: 3,
                received: 4,
                applied: Applied::Through(4),
            },
        }
    }

    fn refusal() -> ProtoError {
        ProtoError {
            code: ProtoErrCode::Unauthorized,
            message: "not authorized".into(),
        }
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
        let ack = || {
            vec![
                (Text("epoch".into()), 3u64.into()),
                (Text("received".into()), 4u64.into()),
                (
                    Text("applied".into()),
                    ciborium::Value::serialized(&Applied::Nothing).unwrap(),
                ),
            ]
        };
        let verb = |inner: Vec<(ciborium::Value, ciborium::Value)>| {
            Map(vec![(Text("StatePoll".into()), Map(inner))])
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
        assert!(req(verb(ack()), false).is_ok());
        assert!(matches!(
            req(verb(ack()), true),
            Err(ProtoCodecError::Decode(_))
        ));
        let mut inner = ack();
        inner.push((Text("task".into()), Text("x".into())));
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
                matches!(decode_control_down(b), Err(ProtoCodecError::Decode(_))),
                "{b:?}"
            );
        }
    }

    #[test]
    fn a_data_plane_refusal_and_a_control_refusal_encode_identically() {
        let data = encode_response(&Response::new(
            PROTOCOL_VERSION,
            RespResult::Err(refusal()),
            None,
        ))
        .unwrap();
        let control = crate::wire::enc(&StateResponse {
            protocol_version: PROTOCOL_VERSION,
            result: Err(refusal()),
        })
        .unwrap();
        assert_eq!(data, control);
    }

    #[test]
    fn a_ring_round_trips_and_carries_nothing() {
        let b = encode_control_down(&ControlDown::Ring).unwrap();
        let mut bare = Vec::new();
        ciborium::into_writer(&ciborium::Value::Text("Ring".into()), &mut bare).unwrap();
        assert_eq!(b, bare);
        assert_eq!(decode_control_down(&b).unwrap(), ControlDown::Ring);
    }

    #[test]
    fn a_ring_is_neither_a_reply_nor_a_request() {
        let b = encode_control_down(&ControlDown::Ring).unwrap();
        assert!(decode_control_request(&b).is_err());
        assert!(decode_response(&b).is_err());
    }

    fn state_reply(result: Result<State<AgentResource>, ProtoError>) -> StateResponse {
        StateResponse {
            protocol_version: PROTOCOL_VERSION,
            result,
        }
    }

    fn state() -> State<AgentResource> {
        State {
            epoch: 3,
            generation: 4,
            stopped: vec![AgentResource::Agent, AgentResource::Site],
        }
    }

    #[test]
    fn the_down_tag_covers_the_state_wrapper() {
        for result in [Ok(state()), Err(refusal())] {
            let reply = state_reply(result);
            let bare = crate::wire::enc(&reply).unwrap().len();
            let wrapped = encode_control_down(&ControlDown::State(reply))
                .unwrap()
                .len();
            assert!(wrapped > bare);
            assert!(wrapped - bare <= CONTROL_DOWN_TAG);
        }
    }

    #[test]
    fn a_state_poll_and_a_state_reply_round_trip() {
        let poll = ControlRequest {
            protocol_version: PROTOCOL_VERSION,
            verb: ControlVerb::StatePoll {
                epoch: u64::MAX,
                received: u64::MAX,
                applied: Applied::Failed {
                    generation: u64::MAX,
                    code: ApplyFailure::StillRunning,
                    task: Some(TaskRun {
                        task: crate::TaskId([0xff; 16]),
                        run: u64::MAX,
                    }),
                },
            },
        };
        let b = encode_control_request(&poll).unwrap();
        assert!(b.len() <= CONTROL_REQUEST_MAX);
        assert_eq!(decode_control_request(&b).unwrap(), poll);
        for result in [Ok(state()), Err(refusal())] {
            let down = ControlDown::State(state_reply(result));
            let b = encode_control_down(&down).unwrap();
            assert_eq!(decode_control_down(&b).unwrap(), down);
            assert!(decode_control_request(&b).is_err());
            assert!(decode_response(&b).is_err());
        }
    }

    #[test]
    fn the_old_poll_no_longer_decodes() {
        use ciborium::Value::{Map, Text};
        let mut b = Vec::new();
        ciborium::into_writer(
            &Map(vec![
                (Text("protocol_version".into()), 1u16.into()),
                (
                    Text("verb".into()),
                    Map(vec![(Text("NoticePoll".into()), Map(vec![]))]),
                ),
            ]),
            &mut b,
        )
        .unwrap();
        assert!(matches!(
            decode_control_request(&b),
            Err(ProtoCodecError::Decode(_))
        ));
    }

    #[test]
    fn a_state_reply_of_another_version_is_refused() {
        let mut reply = state_reply(Ok(state()));
        reply.protocol_version = 2;
        let b = encode_control_down(&ControlDown::State(reply)).unwrap();
        assert!(matches!(
            decode_control_down(&b),
            Err(ProtoCodecError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn a_state_reply_of_exactly_its_cap_encodes_and_one_over_does_not() {
        let cap = control_state_cap();
        assert_eq!(cap, 11_100);
        assert!(cap <= CONTROL_RESPONSE_MAX);
        let sized = |m: usize| {
            ControlDown::State(state_reply(Err(ProtoError {
                code: ProtoErrCode::Unauthorized,
                message: "x".repeat(m),
            })))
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
}
