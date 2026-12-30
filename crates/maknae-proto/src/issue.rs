//! The certificate request a component sends on the kernel's issue socket, and its answer:
//! one frame each way, then the connection closes.
use crate::launch_wire::Framed;
use crate::Bytes;
use serde::{Deserialize, Serialize};

pub const ISSUE_UP_MAX: usize = 16_384;
pub const ISSUE_REPLY_MAX: usize = 16_384;
pub const ISSUE_CSR_MAX: usize = 8_192;
/// An ML-DSA-87 signature.
pub const ISSUE_PROOF_LEN: usize = 4_627;
pub const ISSUE_LEAF_MAX: usize = 8_192;

/// `proof` is the identity key's signature over the request, bound to the connection.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum IssueUp {
    Request {
        name: String,
        csr: Bytes,
        proof: Bytes,
    },
}

/// A refusal carries no reason: the reason is in the kernel's audit record.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum IssueReply {
    Issued { leaf: Bytes },
    Refused,
}

impl Framed for IssueUp {
    const NAME: &'static str = "issue request";
    const MAX: usize = ISSUE_UP_MAX;
    fn over_bound(&self) -> Option<&'static str> {
        let IssueUp::Request { csr, proof, .. } = self;
        if csr.0.len() > ISSUE_CSR_MAX {
            Some("the certificate request is over its bound")
        } else if proof.0.len() != ISSUE_PROOF_LEN {
            Some("the proof is not one ML-DSA-87 signature long")
        } else {
            None
        }
    }
}

impl Framed for IssueReply {
    const NAME: &'static str = "issue reply";
    const MAX: usize = ISSUE_REPLY_MAX;
    fn over_bound(&self) -> Option<&'static str> {
        match self {
            IssueReply::Issued { leaf } if leaf.0.len() > ISSUE_LEAF_MAX => {
                Some("the leaf is over its bound")
            }
            IssueReply::Issued { .. } | IssueReply::Refused => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch_wire::{decode_frame, encode_frame, frame_len};

    const LONGEST_NAME: &str = "maknae-helper-abcdefghijklmnopqrstuvwxyz012345";

    fn request(csr: usize, proof: usize) -> IssueUp {
        IssueUp::Request {
            name: LONGEST_NAME.into(),
            csr: Bytes::new(vec![0x5a; csr].into()),
            proof: Bytes::new(vec![0xa5; proof].into()),
        }
    }

    fn issued(leaf: usize) -> IssueReply {
        IssueReply::Issued {
            leaf: Bytes::new(vec![0x3c; leaf].into()),
        }
    }

    #[test]
    fn a_request_at_its_bounds_fits_the_frame_and_one_byte_over_is_refused() {
        assert_eq!((ISSUE_UP_MAX, ISSUE_REPLY_MAX), (16_384, 16_384));
        assert_eq!(
            (ISSUE_CSR_MAX, ISSUE_PROOF_LEN, ISSUE_LEAF_MAX),
            (8_192, 4_627, 8_192)
        );
        let at = request(ISSUE_CSR_MAX, ISSUE_PROOF_LEN);
        let frame = encode_frame(&at).unwrap();
        assert!(frame.len() - 4 <= ISSUE_UP_MAX, "{}", frame.len());
        assert_eq!(decode_frame::<IssueUp>(&frame).unwrap(), at);
        assert_eq!(at.over_bound(), None);
        for over in [
            request(ISSUE_CSR_MAX + 1, ISSUE_PROOF_LEN),
            request(ISSUE_CSR_MAX, ISSUE_PROOF_LEN + 1),
            request(ISSUE_CSR_MAX, ISSUE_PROOF_LEN - 1),
        ] {
            assert!(over.over_bound().is_some());
            assert!(encode_frame(&over).is_err());
        }

        let leaf = issued(ISSUE_LEAF_MAX);
        let frame = encode_frame(&leaf).unwrap();
        assert!(frame.len() - 4 <= ISSUE_REPLY_MAX, "{}", frame.len());
        assert_eq!(decode_frame::<IssueReply>(&frame).unwrap(), leaf);
        assert_eq!(leaf.over_bound(), None);
        assert!(issued(ISSUE_LEAF_MAX + 1).over_bound().is_some());
        assert!(encode_frame(&issued(ISSUE_LEAF_MAX + 1)).is_err());
        let refused = encode_frame(&IssueReply::Refused).unwrap();
        assert_eq!(
            decode_frame::<IssueReply>(&refused).unwrap(),
            IssueReply::Refused
        );

        let prefix = |len: usize| u32::try_from(len).unwrap().to_be_bytes();
        assert_eq!(
            frame_len::<IssueUp>(prefix(ISSUE_UP_MAX)).unwrap(),
            ISSUE_UP_MAX
        );
        assert!(frame_len::<IssueUp>(prefix(ISSUE_UP_MAX + 1)).is_err());
        assert_eq!(
            frame_len::<IssueReply>(prefix(ISSUE_REPLY_MAX)).unwrap(),
            ISSUE_REPLY_MAX
        );
        assert!(frame_len::<IssueReply>(prefix(ISSUE_REPLY_MAX + 1)).is_err());
    }
}
