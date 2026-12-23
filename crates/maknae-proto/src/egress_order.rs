//! The kernel's orders to the Egress Daemon, one per connection on its control-plane endpoint
//! (#874). Prompts, mints and reach stay on the data socket's [`crate::EgressFrame`].

use crate::launch_wire::Framed;
use crate::MintRefusal;
use serde::{Deserialize, Serialize};

/// The largest order frame: five fields at the seal's AAD bound and one sealed credential.
pub const EGRESS_ORDER_MAX: usize = 16 * 1024;
pub const EGRESS_ORDER_REPLY_MAX: usize = 1024;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EgressOrder {
    Revoke(RevokeRequest),
    /// The kernel's standing session, not one order.
    Control,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EgressOrderReply {
    Revoke(RevokeReply),
}

impl Framed for EgressOrder {
    const NAME: &'static str = "egress order";
    const MAX: usize = EGRESS_ORDER_MAX;
}

impl Framed for EgressOrderReply {
    const NAME: &'static str = "egress order reply";
    const MAX: usize = EGRESS_ORDER_REPLY_MAX;
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeRequest {
    pub task: String,
    pub agent: String,
    pub class: String,
    pub kind: String,
    pub app: String,
    pub set: u8,
    pub for_revocation: crate::SealedCredentialBytes,
}

impl std::fmt::Debug for RevokeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevokeRequest")
            .field("task", &self.task)
            .field("agent", &self.agent)
            .field("class", &self.class)
            .field("kind", &self.kind)
            .field("app", &self.app)
            .field("set", &self.set)
            .field("for_revocation", &self.for_revocation)
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokeReply {
    Revoked,
    AlreadyGone,
    Refused(MintRefusal),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch_wire::{decode_frame, encode_frame, frame_len};
    use crate::{ForgeStatus, SealedCredentialBytes};

    fn revoke(field: usize) -> RevokeRequest {
        let at = "a".repeat(field);
        RevokeRequest {
            task: at.clone(),
            agent: at.clone(),
            class: at.clone(),
            kind: at.clone(),
            app: at,
            set: 1,
            for_revocation: SealedCredentialBytes::new(vec![0x52; crate::SEALED_KEY_MAX_BYTES])
                .unwrap(),
        }
    }

    fn cbor(v: &ciborium::Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    }

    fn framed(body: Vec<u8>) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend(body);
        out
    }

    #[test]
    fn a_revoke_order_at_its_field_bounds_round_trips() {
        let order = EgressOrder::Revoke(revoke(1024));
        let frame = encode_frame(&order).unwrap();
        assert_eq!(decode_frame::<EgressOrder>(&frame).unwrap(), order);
        let v: ciborium::Value = ciborium::from_reader(&frame[4..]).unwrap();
        assert_eq!(v.as_map().unwrap()[0].0.as_text(), Some("revoke"));
    }

    #[test]
    fn every_revoke_reply_round_trips() {
        let mut replies = vec![RevokeReply::Revoked, RevokeReply::AlreadyGone];
        for refusal in [
            MintRefusal::Request,
            MintRefusal::Signer,
            MintRefusal::Mismatch,
            MintRefusal::Recipient,
            MintRefusal::Forge(ForgeStatus::Unauthorized),
            MintRefusal::Forge(ForgeStatus::Forbidden),
            MintRefusal::Forge(ForgeStatus::NotFound),
            MintRefusal::Forge(ForgeStatus::Unprocessable),
            MintRefusal::Forge(ForgeStatus::Other),
        ] {
            replies.push(RevokeReply::Refused(refusal));
        }
        for reply in replies {
            let reply = EgressOrderReply::Revoke(reply);
            let frame = encode_frame(&reply).unwrap();
            assert_eq!(decode_frame::<EgressOrderReply>(&frame).unwrap(), reply);
        }
    }

    #[test]
    fn the_caps_are_pinned_and_refused_on_the_prefix() {
        assert_eq!(
            (EGRESS_ORDER_MAX, EGRESS_ORDER_REPLY_MAX),
            (16 * 1024, 1024)
        );
        let at = |n: usize| (n as u32).to_be_bytes();
        assert_eq!(
            frame_len::<EgressOrder>(at(EGRESS_ORDER_MAX)).unwrap(),
            EGRESS_ORDER_MAX
        );
        assert!(frame_len::<EgressOrder>(at(EGRESS_ORDER_MAX + 1)).is_err());
        assert_eq!(
            frame_len::<EgressOrderReply>(at(EGRESS_ORDER_REPLY_MAX)).unwrap(),
            EGRESS_ORDER_REPLY_MAX
        );
        assert!(frame_len::<EgressOrderReply>(at(EGRESS_ORDER_REPLY_MAX + 1)).is_err());
        assert!(encode_frame(&EgressOrder::Revoke(revoke(4 * 1024))).is_err());
    }

    #[test]
    fn an_unknown_order_or_a_stray_field_does_not_decode() {
        let order = |tag: &str| {
            framed(cbor(&ciborium::Value::Map(vec![(
                tag.into(),
                ciborium::Value::Map(Vec::new()),
            )])))
        };
        for tag in ["prompt", "mint", "reach", "halt"] {
            assert!(decode_frame::<EgressOrder>(&order(tag)).is_err(), "{tag}");
        }
        let frame = encode_frame(&EgressOrder::Revoke(revoke(8))).unwrap();
        let mut v: ciborium::Value = ciborium::from_reader(&frame[4..]).unwrap();
        let ciborium::Value::Map(outer) = &mut v else {
            unreachable!()
        };
        outer.push(("mint".into(), ciborium::Value::Map(Vec::new())));
        assert!(decode_frame::<EgressOrder>(&framed(cbor(&v))).is_err());
    }

    #[test]
    fn the_control_order_round_trips_as_its_tag_alone() {
        let frame = encode_frame(&EgressOrder::Control).unwrap();
        assert_eq!(&frame[4..], cbor(&"control".into()).as_slice());
        assert_eq!(
            decode_frame::<EgressOrder>(&frame).unwrap(),
            EgressOrder::Control
        );
    }

    #[test]
    fn a_revoke_shows_lengths_only() {
        assert_eq!(
            format!("{:?}", revoke(2)),
            r#"RevokeRequest { task: "aa", agent: "aa", class: "aa", kind: "aa", app: "aa", set: 1, for_revocation: SealedCredentialBytes(<1150 bytes>) }"#
        );
    }
}
