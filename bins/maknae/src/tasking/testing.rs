use super::text::collect;
use maknae_client::{Sent, Untrusted};
use zeroize::Zeroizing;

pub(crate) fn outcome_unknown_line(sent: Sent) -> String {
    collect(|out| out.outcome_unknown(sent))
}

pub(crate) fn untrusted(text: &str) -> Untrusted {
    Untrusted::new(Zeroizing::new(text.into()))
}
