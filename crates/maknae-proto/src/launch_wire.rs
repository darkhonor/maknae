//! The launch helper's protocol (#806). A control connection per launcher carries `ControlUp`
//! and `ControlDown`; a launch connection per launch carries `LaunchOpen`, the launch frame, the
//! credential frame, `LaunchInputsWire` and one workspace marker byte, and is answered with
//! `LaunchDown`. Each frame is a big-endian `u32` length, then exactly that much CBOR.
use crate::launch::{LaunchSeq, LauncherId, LAUNCH_FRAME_MAX};
use crate::{Bytes, ProtoCodecError, WireObligation};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const CONTROL_FRAME_MAX: usize = 256;
pub const OUTPUT_CHUNK_MAX: usize = 64 * 1024;
pub const OUTPUT_FRAME_MAX: usize = OUTPUT_CHUNK_MAX + 64;
pub const OPEN_FRAME_MAX: usize = 64;
/// The exit `maknae-confine` refuses with; Podman uses 125 to 127.
pub const CONFINE_REFUSED_EXIT: u8 = 122;
pub const NO_WORKSPACE: u8 = 0;
pub const WORKSPACE_ATTACHED: u8 = 1;
const SCRATCH: usize = 4096;

pub trait Framed: Serialize + DeserializeOwned {
    const NAME: &'static str;
    const MAX: usize;
    /// Why the reader would refuse this value on a bound `MAX` does not enforce.
    fn over_bound(&self) -> Option<&'static str> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ControlUp {
    Hello { launcher: LauncherId },
    StopAll { through: LaunchSeq },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlDown {
    Ready,
    Done,
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchOpen {
    pub launcher: LauncherId,
    pub seq: LaunchSeq,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[serde(deny_unknown_fields)]
pub struct LaunchInputsWire {
    pub stdin: Option<Bytes>,
    pub files: Vec<(String, Bytes)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// `Output` frames and `Cut` come between `Accepted` and `Exit`; `Cut` says the helper dropped
/// output past its capture cap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LaunchDown {
    Accepted,
    Refused { code: LaunchRefusalCode },
    Exit { exit: WireExit },
    Output { stream: OutputStream, bytes: Bytes },
    Cut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireExit {
    Code(i32),
    Stopped,
    NotStarted { code: LaunchRefusalCode },
}

/// The gate's refusals, without their detail, the helper's own, and why an accepted launch's
/// runtime did not start it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchRefusalCode {
    BadSignature,
    Replayed,
    Expired,
    Issued,
    Seen,
    Frame,
    Credentials,
    NotMine,
    WorkspaceMismatch,
    Inputs,
    UnknownLauncher,
    NoRuntime,
    Busy,
    Clock,
    Full,
    Render,
    Placement,
    Mask,
    Image,
    Mount,
    Runtime,
    Confine,
    Unhardened,
    /// The member holds the order's resource stopped.
    Stopped,
}

impl LaunchRefusalCode {
    /// The code's stable name, for audit records and the renderer.
    pub fn as_str(self) -> &'static str {
        match self {
            LaunchRefusalCode::BadSignature => "bad-signature",
            LaunchRefusalCode::Replayed => "replayed",
            LaunchRefusalCode::Expired => "expired",
            LaunchRefusalCode::Issued => "issued",
            LaunchRefusalCode::Seen => "seen",
            LaunchRefusalCode::Frame => "frame",
            LaunchRefusalCode::Credentials => "credentials",
            LaunchRefusalCode::NotMine => "not-mine",
            LaunchRefusalCode::WorkspaceMismatch => "workspace-mismatch",
            LaunchRefusalCode::Inputs => "inputs",
            LaunchRefusalCode::UnknownLauncher => "unknown-launcher",
            LaunchRefusalCode::NoRuntime => "no-runtime",
            LaunchRefusalCode::Busy => "busy",
            LaunchRefusalCode::Clock => "clock",
            LaunchRefusalCode::Full => "full",
            LaunchRefusalCode::Render => "render",
            LaunchRefusalCode::Placement => "placement",
            LaunchRefusalCode::Mask => "mask",
            LaunchRefusalCode::Image => "image",
            LaunchRefusalCode::Mount => "mount",
            LaunchRefusalCode::Runtime => "runtime",
            LaunchRefusalCode::Confine => "confine",
            LaunchRefusalCode::Unhardened => "unhardened",
            LaunchRefusalCode::Stopped => "stopped",
        }
    }
}

impl Framed for ControlUp {
    const NAME: &'static str = "control";
    const MAX: usize = CONTROL_FRAME_MAX;
}

impl Framed for ControlDown {
    const NAME: &'static str = "control reply";
    const MAX: usize = CONTROL_FRAME_MAX;
}

impl Framed for LaunchOpen {
    const NAME: &'static str = "launch open";
    const MAX: usize = OPEN_FRAME_MAX;
}

impl Framed for WireObligation {
    const NAME: &'static str = "launch";
    const MAX: usize = LAUNCH_FRAME_MAX;
}

impl Framed for LaunchInputsWire {
    const NAME: &'static str = "inputs";
    const MAX: usize = LAUNCH_FRAME_MAX;
}

impl Framed for LaunchDown {
    const NAME: &'static str = "launch reply";
    const MAX: usize = OUTPUT_FRAME_MAX;
}

/// The body length a frame's prefix declares, refused over `T`'s cap before anything is read.
pub fn frame_len<T: Framed>(prefix: [u8; 4]) -> Result<usize, ProtoCodecError> {
    let len = u32::from_be_bytes(prefix) as usize;
    if len > T::MAX {
        return Err(ProtoCodecError::Decode(format!(
            "{} frame over its cap",
            T::NAME
        )));
    }
    Ok(len)
}

/// A big-endian `u32` length, then the CBOR, in one buffer of exactly that size.
pub fn encode_frame<T: Framed>(v: &T) -> Result<Zeroizing<Vec<u8>>, ProtoCodecError> {
    if let Some(why) = v.over_bound() {
        return Err(ProtoCodecError::Encode(why.into()));
    }
    let len =
        crate::task::try_encoded_len(v).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    let prefix = u32::try_from(len)
        .ok()
        .filter(|_| len <= T::MAX)
        .ok_or_else(|| ProtoCodecError::Encode(format!("{} frame over its cap", T::NAME)))?;
    let mut frame = Zeroizing::new(vec![0; 4 + len]);
    let (head, body) = frame.split_at_mut(4);
    head.copy_from_slice(&prefix.to_be_bytes());
    let mut writer = std::io::Cursor::new(body);
    ciborium::into_writer(v, &mut writer).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    if writer.position() as usize != len {
        return Err(ProtoCodecError::Encode(format!(
            "{} frame changed size",
            T::NAME
        )));
    }
    Ok(frame)
}

pub fn decode_frame<T: Framed>(b: &[u8]) -> Result<T, ProtoCodecError> {
    let bad = |why: &str| ProtoCodecError::Decode(format!("{} {why}", T::NAME));
    let (prefix, body) = b
        .split_first_chunk::<4>()
        .ok_or_else(|| bad("frame has no length prefix"))?;
    if body.len() != frame_len::<T>(*prefix)? {
        return Err(bad("frame length does not match its body"));
    }
    let mut scratch = Zeroizing::new(vec![0u8; SCRATCH]);
    let mut rest = body;
    let v = ciborium::from_reader_with_buffer(&mut rest, scratch.as_mut_slice())
        .map_err(|e| ProtoCodecError::Decode(e.to_string()))?;
    if !rest.is_empty() {
        return Err(bad("frame has trailing data"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WireAttr, WireObligation};
    use std::collections::BTreeMap;

    fn after(code: LaunchRefusalCode) -> Option<LaunchRefusalCode> {
        use LaunchRefusalCode::*;
        match code {
            BadSignature => Some(Replayed),
            Replayed => Some(Expired),
            Expired => Some(Issued),
            Issued => Some(Seen),
            Seen => Some(Frame),
            Frame => Some(Credentials),
            Credentials => Some(NotMine),
            NotMine => Some(WorkspaceMismatch),
            WorkspaceMismatch => Some(Inputs),
            Inputs => Some(UnknownLauncher),
            UnknownLauncher => Some(NoRuntime),
            NoRuntime => Some(Busy),
            Busy => Some(Clock),
            Clock => Some(Full),
            Full => Some(Render),
            Render => Some(Placement),
            Placement => Some(Mask),
            Mask => Some(Image),
            Image => Some(Mount),
            Mount => Some(Runtime),
            Runtime => Some(Confine),
            Confine => Some(Unhardened),
            Unhardened => Some(Stopped),
            Stopped => None,
        }
    }

    fn codes() -> Vec<LaunchRefusalCode> {
        std::iter::successors(Some(LaunchRefusalCode::BadSignature), |c| after(*c)).collect()
    }

    #[test]
    fn every_refusal_code_is_listed_once() {
        let all = codes();
        assert_eq!(all.len(), 24);
        for (i, a) in all.iter().enumerate() {
            assert!(!all[i + 1..].contains(a), "{a:?}");
        }
    }

    #[test]
    fn each_refusal_code_has_its_stable_name() {
        let names: Vec<&str> = codes().into_iter().map(LaunchRefusalCode::as_str).collect();
        assert_eq!(
            names,
            [
                "bad-signature",
                "replayed",
                "expired",
                "issued",
                "seen",
                "frame",
                "credentials",
                "not-mine",
                "workspace-mismatch",
                "inputs",
                "unknown-launcher",
                "no-runtime",
                "busy",
                "clock",
                "full",
                "render",
                "placement",
                "mask",
                "image",
                "mount",
                "runtime",
                "confine",
                "unhardened",
                "stopped",
            ]
        );
    }

    fn launcher() -> LauncherId {
        LauncherId([0xa5; 16])
    }

    fn bytes(b: &[u8]) -> Bytes {
        Bytes::new(Zeroizing::new(b.to_vec()))
    }

    fn inputs() -> LaunchInputsWire {
        LaunchInputsWire {
            stdin: Some(bytes(b"sentinel-806-stdin")),
            files: vec![
                ("a.txt".into(), bytes(b"sentinel-806-a")),
                ("b.bin".into(), bytes(&[0, 0xff, 0x80])),
            ],
        }
    }

    fn obligation() -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::from([("deadline".to_owned(), WireAttr::Int(1_700_000_000_000))]),
            signature: None,
        }
    }

    fn round_trip<T: Framed + PartialEq + std::fmt::Debug>(v: T) {
        let frame = encode_frame(&v).unwrap();
        assert_eq!(frame.capacity(), frame.len(), "{v:?}");
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4, "{v:?}");
        assert_eq!(decode_frame::<T>(&frame).unwrap(), v);
    }

    fn up() -> [ControlUp; 2] {
        [
            ControlUp::Hello {
                launcher: launcher(),
            },
            ControlUp::StopAll {
                through: LaunchSeq(u64::MAX),
            },
        ]
    }

    fn down() -> Vec<LaunchDown> {
        let mut all = vec![
            LaunchDown::Accepted,
            LaunchDown::Exit {
                exit: WireExit::Code(-1),
            },
            LaunchDown::Exit {
                exit: WireExit::Code(i32::MAX),
            },
            LaunchDown::Exit {
                exit: WireExit::Stopped,
            },
        ];
        all.push(LaunchDown::Cut);
        all.extend(codes().into_iter().map(|code| LaunchDown::Refused { code }));
        all.extend(codes().into_iter().map(|code| LaunchDown::Exit {
            exit: WireExit::NotStarted { code },
        }));
        all
    }

    fn output(stream: OutputStream, n: usize) -> LaunchDown {
        LaunchDown::Output {
            stream,
            bytes: bytes(&vec![b'o'; n]),
        }
    }

    #[test]
    fn output_frames_round_trip_under_their_cap() {
        round_trip(output(OutputStream::Stdout, 0));
        round_trip(output(OutputStream::Stderr, 17));
        round_trip(output(OutputStream::Stdout, OUTPUT_CHUNK_MAX));
        round_trip(LaunchDown::Cut);
        let at_cap = encode_frame(&output(OutputStream::Stderr, OUTPUT_CHUNK_MAX)).unwrap();
        assert!(at_cap.len() - 4 <= OUTPUT_FRAME_MAX);
        assert_eq!(OUTPUT_FRAME_MAX, OUTPUT_CHUNK_MAX + 64);
        assert_eq!((OUTPUT_CHUNK_MAX, OUTPUT_FRAME_MAX), (65_536, 65_600));
    }

    #[test]
    fn an_output_frame_over_its_cap_is_refused() {
        let over = output(OutputStream::Stdout, OUTPUT_FRAME_MAX);
        assert!(encode_frame(&over).is_err());
        let mut body = crate::wire::enc(&over).unwrap();
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.append(&mut body);
        assert!(decode_frame::<LaunchDown>(&frame).is_err());
        assert!(frame_len::<LaunchDown>(frame[..4].try_into().unwrap()).is_err());
    }

    #[test]
    fn control_frames_still_encode_within_256_bytes() {
        for m in up() {
            assert!(
                encode_frame(&m).unwrap().len() - 4 <= CONTROL_FRAME_MAX,
                "{m:?}"
            );
        }
        for m in [ControlDown::Ready, ControlDown::Done, ControlDown::Refused] {
            assert!(
                encode_frame(&m).unwrap().len() - 4 <= CONTROL_FRAME_MAX,
                "{m:?}"
            );
        }
        for m in down() {
            assert!(
                encode_frame(&m).unwrap().len() - 4 <= CONTROL_FRAME_MAX,
                "{m:?}"
            );
        }
    }

    #[test]
    fn every_message_round_trips() {
        for m in up() {
            round_trip(m);
        }
        for m in [ControlDown::Ready, ControlDown::Done, ControlDown::Refused] {
            round_trip(m);
        }
        round_trip(LaunchOpen {
            launcher: launcher(),
            seq: LaunchSeq(u64::MAX),
        });
        round_trip(inputs());
        round_trip(LaunchInputsWire::default());
        for m in down() {
            round_trip(m);
        }
        round_trip(obligation());
    }

    #[test]
    fn decoded_inputs_are_the_sent_bytes_in_zeroizing_buffers() {
        let got = decode_frame::<LaunchInputsWire>(&encode_frame(&inputs()).unwrap()).unwrap();
        let stdin: &Zeroizing<Vec<u8>> = &got.stdin.as_ref().unwrap().0;
        assert_eq!(stdin.as_slice(), b"sentinel-806-stdin");
        assert_eq!(got.files[1].1 .0.as_slice(), [0, 0xff, 0x80]);
        assert!(!format!("{got:?}").contains("sentinel-806"));
    }

    fn padded<T: Framed>(v: &T) -> Vec<u8> {
        let mut body = crate::wire::enc(v).unwrap();
        body.push(0);
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend(body);
        frame
    }

    fn refuses_trailing<T: Framed>(v: &T) {
        let mut long = encode_frame(v).unwrap().to_vec();
        long.push(0);
        assert!(decode_frame::<T>(&long).is_err());
        assert!(decode_frame::<T>(&padded(v)).is_err());
    }

    #[test]
    fn a_frame_with_trailing_bytes_is_refused() {
        for m in up() {
            refuses_trailing(&m);
        }
        refuses_trailing(&ControlDown::Done);
        refuses_trailing(&LaunchOpen {
            launcher: launcher(),
            seq: LaunchSeq(1),
        });
        refuses_trailing(&inputs());
        for m in down() {
            refuses_trailing(&m);
        }
        refuses_trailing(&obligation());
    }

    #[test]
    fn a_short_frame_or_one_with_no_prefix_is_refused() {
        let frame = encode_frame(&inputs()).unwrap();
        for cut in 0..frame.len() {
            assert!(
                decode_frame::<LaunchInputsWire>(&frame[..cut]).is_err(),
                "{cut}"
            );
        }
    }

    fn inputs_of_body_len(len: usize) -> LaunchInputsWire {
        let of = |n: usize| LaunchInputsWire {
            stdin: Some(Bytes::new(Zeroizing::new(vec![b's'; n]))),
            files: vec![],
        };
        let probe = 1 << 17;
        let v = of(probe + len - crate::wire::enc(&of(probe)).unwrap().len());
        assert_eq!(crate::wire::enc(&v).unwrap().len(), len);
        v
    }

    #[test]
    fn an_inputs_frame_over_the_cap_is_refused() {
        let at_cap = inputs_of_body_len(LAUNCH_FRAME_MAX);
        let frame = encode_frame(&at_cap).unwrap();
        assert_eq!(frame.len(), 4 + LAUNCH_FRAME_MAX);
        assert_eq!(decode_frame::<LaunchInputsWire>(&frame).unwrap(), at_cap);
        assert_eq!(
            frame_len::<LaunchInputsWire>(frame[..4].try_into().unwrap()).unwrap(),
            LAUNCH_FRAME_MAX
        );

        let over = inputs_of_body_len(LAUNCH_FRAME_MAX + 1);
        assert!(encode_frame(&over).is_err());
        let mut body = crate::wire::enc(&over).unwrap();
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.append(&mut body);
        assert!(decode_frame::<LaunchInputsWire>(&frame).is_err());
        assert!(frame_len::<LaunchInputsWire>(frame[..4].try_into().unwrap()).is_err());
    }

    #[test]
    fn each_cap_is_its_frames_own() {
        let prefix = |n: usize| (n as u32).to_be_bytes();
        assert_eq!(
            frame_len::<ControlUp>(prefix(CONTROL_FRAME_MAX)).unwrap(),
            256
        );
        assert!(frame_len::<ControlUp>(prefix(CONTROL_FRAME_MAX + 1)).is_err());
        assert!(frame_len::<ControlDown>(prefix(CONTROL_FRAME_MAX + 1)).is_err());
        assert_eq!(
            frame_len::<LaunchDown>(prefix(OUTPUT_FRAME_MAX)).unwrap(),
            OUTPUT_FRAME_MAX
        );
        assert!(frame_len::<LaunchDown>(prefix(OUTPUT_FRAME_MAX + 1)).is_err());
        assert_eq!(frame_len::<LaunchOpen>(prefix(OPEN_FRAME_MAX)).unwrap(), 64);
        assert!(frame_len::<LaunchOpen>(prefix(OPEN_FRAME_MAX + 1)).is_err());
        assert!(frame_len::<WireObligation>(prefix(LAUNCH_FRAME_MAX + 1)).is_err());
        assert!(frame_len::<LaunchOpen>(prefix(u32::MAX as usize)).is_err());
    }

    #[test]
    fn a_control_frame_is_not_a_launch_frame() {
        for m in up() {
            let frame = encode_frame(&m).unwrap();
            assert!(crate::launch::decode_launch_frame(&frame).is_err(), "{m:?}");
            assert!(decode_frame::<LaunchOpen>(&frame).is_err(), "{m:?}");
        }
    }

    #[test]
    fn a_launch_frame_is_not_a_control_frame() {
        let frame = crate::launch::encode_launch_frame(&obligation()).unwrap();
        assert!(frame.len() - 4 <= CONTROL_FRAME_MAX);
        assert!(decode_frame::<ControlUp>(&frame).is_err());
        let open = encode_frame(&LaunchOpen {
            launcher: launcher(),
            seq: LaunchSeq(1),
        })
        .unwrap();
        assert!(decode_frame::<ControlUp>(&open).is_err());
        assert!(crate::launch::decode_launch_frame(&open).is_err());
    }

    #[test]
    fn an_unknown_field_is_refused() {
        #[derive(Serialize)]
        struct Wider {
            launcher: LauncherId,
            seq: LaunchSeq,
            extra: bool,
        }
        let body = crate::wire::enc(&Wider {
            launcher: launcher(),
            seq: LaunchSeq(1),
            extra: true,
        })
        .unwrap();
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend(body);
        assert!(decode_frame::<LaunchOpen>(&frame).is_err());
    }

    #[derive(Debug, Deserialize)]
    struct Unencodable;

    impl Serialize for Unencodable {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("sentinel-806-unencodable"))
        }
    }

    impl Framed for Unencodable {
        const NAME: &'static str = "test";
        const MAX: usize = CONTROL_FRAME_MAX;
    }

    #[test]
    fn a_value_that_cannot_be_encoded_reports_its_own_error() {
        let e = encode_frame(&Unencodable).unwrap_err().to_string();
        assert!(e.contains("sentinel-806-unencodable"), "{e}");
        assert!(!e.contains("over its cap"), "{e}");
    }

    #[test]
    fn a_launcher_id_is_exactly_sixteen_bytes() {
        use serde::de::value::{Error, StrDeserializer};
        let short = crate::wire::enc(&Bytes::new(Zeroizing::new(vec![1; 15]))).unwrap();
        let e = ciborium::from_reader::<LauncherId, _>(short.as_slice()).unwrap_err();
        assert!(e.to_string().contains("a 16-byte launcher id"), "{e}");
        let long = crate::wire::enc(&Bytes::new(Zeroizing::new(vec![1; 17]))).unwrap();
        assert!(ciborium::from_reader::<LauncherId, _>(long.as_slice()).is_err());
        let e = LauncherId::deserialize(StrDeserializer::<Error>::new("x")).unwrap_err();
        assert!(e.to_string().contains("a 16-byte launcher id"), "{e}");
    }
}
