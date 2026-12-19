//! What the model may be given of a launch's tool output: decided before the launch from its
//! credentials and signed `output_to_model`, and screened against the delivered values after it.
use crate::ToolOutput;
use maknae_config::OutputToModel;
use maknae_io::credential::{CredentialSlot, LaunchCredentials};
use maknae_io::filter::{LeakHook, Screened, Source, ValueFilter};
use maknae_proto::launch as key;
use maknae_proto::{WireAttr, WireObligation, Withheld};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shaping {
    StatusOnly,
    FileCredential,
    Unscreenable,
    Redacted,
}

impl Shaping {
    /// A delivered `File` credential outranks `output_to_model`, and a redacted launch with a
    /// value too short for `filter` to find is released no more than a status-only one.
    pub fn of(
        credentials: &LaunchCredentials,
        filter: &ValueFilter,
        signed: &WireObligation,
    ) -> Self {
        if credentials.delivers_file() {
            return Shaping::FileCredential;
        }
        let redacted = matches!(
            signed.params.get(key::OUTPUT_TO_MODEL),
            Some(WireAttr::Str(to)) if OutputToModel::parse(to) == Some(OutputToModel::Redacted)
        );
        match (redacted, filter.too_short()) {
            (false, _) => Shaping::StatusOnly,
            (true, 0) => Shaping::Redacted,
            (true, _) => Shaping::Unscreenable,
        }
    }

    /// `Withheld::None` releases the output. Both streams are screened as one buffer, so a value
    /// in either, or past the release cut, withholds both.
    pub fn screen(self, output: &ToolOutput, filter: &ValueFilter) -> Withheld {
        match self {
            Shaping::StatusOnly | Shaping::Unscreenable => Withheld::StatusOnly,
            Shaping::FileCredential => Withheld::FileCredential,
            Shaping::Redacted => {
                let mut whole = Zeroizing::new(Vec::with_capacity(
                    output.stdout.len() + output.stderr.len(),
                ));
                whole.extend_from_slice(&output.stdout);
                whole.extend_from_slice(&output.stderr);
                let mut matched = Matched::default();
                match filter.screen(whole, &mut matched) {
                    Screened::Withheld { .. } => Withheld::Credential(matched.0),
                    Screened::Clean(_) => Withheld::None,
                }
            }
        }
    }
}

/// The labels of the delivered values a screen matched, each once.
#[derive(Default)]
struct Matched(Vec<String>);

impl LeakHook for Matched {
    fn leaked(&mut self, sources: &[Source]) {
        for source in sources {
            let label = match source {
                Source::Slot(slot) => match slot {
                    CredentialSlot::EnvVar(_) => "env",
                    CredentialSlot::GitCredentialHelper => "git-credential-helper",
                    CredentialSlot::CargoCredentialProvider => "cargo-credential-provider",
                    CredentialSlot::Netrc => "netrc",
                    CredentialSlot::File(_) => "file",
                    CredentialSlot::ImagePull => "image-pull",
                },
                Source::Label(label) => label,
            };
            if !self.0.iter().any(|l| l == label) {
                self.0.push(label.to_owned());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_io::MaknaeSecretBytes;
    use maknae_proto::launch_wire::OutputStream;
    use std::collections::BTreeMap;

    const TOKEN: &[u8] = b"sentinel-767-token";
    const SHORT: &[u8] = b"s767tok";
    const IDENTITY: &[u8] = b"5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0001";

    fn delivered(value: &[u8]) -> maknae_io::credential::DeliveredCredential {
        MaknaeSecretBytes::new(Zeroizing::new(value.to_vec()))
            .unwrap()
            .into_delivered()
    }

    fn with(slots: &[(CredentialSlot, &[u8])]) -> LaunchCredentials {
        let mut credentials = LaunchCredentials::new([7; 16]);
        for (slot, value) in slots {
            delivered(value)
                .deliver_to(&mut credentials, slot.clone())
                .unwrap();
        }
        credentials
    }

    fn signed(to: Option<WireAttr>) -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: to
                .into_iter()
                .map(|to| (key::OUTPUT_TO_MODEL.to_string(), to))
                .collect::<BTreeMap<_, _>>(),
            signature: None,
        }
    }

    fn redacted() -> WireObligation {
        signed(Some(WireAttr::Str("redacted".into())))
    }

    fn output(stdout: &[u8], stderr: &[u8]) -> ToolOutput {
        let mut out = ToolOutput::preallocated();
        out.append(OutputStream::Stdout, stdout);
        out.append(OutputStream::Stderr, stderr);
        out
    }

    fn shaping(credentials: &LaunchCredentials, signed: &WireObligation) -> Shaping {
        Shaping::of(credentials, &credentials.value_filter().unwrap(), signed)
    }

    fn env() -> CredentialSlot {
        CredentialSlot::env_var("GH_TOKEN").unwrap()
    }

    fn file() -> CredentialSlot {
        CredentialSlot::file("token").unwrap()
    }

    #[test]
    fn only_a_redacted_launch_with_every_value_screenable_is_redacted() {
        let none = with(&[]);
        let rows = [
            ("redacted", shaping(&none, &redacted())),
            (
                "status_only",
                shaping(&none, &signed(Some(WireAttr::Str("status_only".into())))),
            ),
            ("absent", shaping(&none, &signed(None))),
            (
                "unknown",
                shaping(&none, &signed(Some(WireAttr::Str("sentinel-767".into())))),
            ),
            (
                "a list",
                shaping(
                    &none,
                    &signed(Some(WireAttr::List(vec!["redacted".into()]))),
                ),
            ),
            ("a file", shaping(&with(&[(file(), TOKEN)]), &redacted())),
            (
                "a file, status only",
                shaping(&with(&[(file(), TOKEN)]), &signed(None)),
            ),
            (
                "a file and a short value",
                shaping(&with(&[(file(), TOKEN), (env(), SHORT)]), &redacted()),
            ),
            (
                "a short env",
                shaping(&with(&[(env(), SHORT)]), &redacted()),
            ),
            (
                "a short netrc",
                shaping(&with(&[(CredentialSlot::Netrc, SHORT)]), &redacted()),
            ),
            (
                "a short value, status only",
                shaping(&with(&[(env(), SHORT)]), &signed(None)),
            ),
            (
                "a short image pull",
                shaping(&with(&[(CredentialSlot::ImagePull, SHORT)]), &redacted()),
            ),
            (
                "an eight-byte env",
                shaping(&with(&[(env(), b"s767toks")]), &redacted()),
            ),
        ];
        assert_eq!(
            rows,
            [
                ("redacted", Shaping::Redacted),
                ("status_only", Shaping::StatusOnly),
                ("absent", Shaping::StatusOnly),
                ("unknown", Shaping::StatusOnly),
                ("a list", Shaping::StatusOnly),
                ("a file", Shaping::FileCredential),
                ("a file, status only", Shaping::FileCredential),
                ("a file and a short value", Shaping::FileCredential),
                ("a short env", Shaping::Unscreenable),
                ("a short netrc", Shaping::Unscreenable),
                ("a short value, status only", Shaping::StatusOnly),
                ("a short image pull", Shaping::Redacted),
                ("an eight-byte env", Shaping::Redacted),
            ]
        );
    }

    #[test]
    fn a_short_proxy_identity_is_unscreenable() {
        let mut credentials = with(&[]);
        delivered(SHORT).deliver_as_proxy_identity(&mut credentials);
        assert_eq!(shaping(&credentials, &redacted()), Shaping::Unscreenable);
    }

    #[test]
    fn what_is_withheld_follows_the_shaping() {
        let credentials = with(&[(env(), TOKEN)]);
        let filter = credentials.value_filter().unwrap();
        let clean = output(b"sentinel-767-clean", b"warn");
        assert_eq!(Shaping::Redacted.screen(&clean, &filter), Withheld::None);
        assert_eq!(
            Shaping::StatusOnly.screen(&clean, &filter),
            Withheld::StatusOnly
        );
        assert_eq!(
            Shaping::Unscreenable.screen(&clean, &filter),
            Withheld::StatusOnly
        );
        assert_eq!(
            Shaping::FileCredential.screen(&clean, &filter),
            Withheld::FileCredential
        );
        let leaked = output(b"x sentinel-767-token x", b"");
        assert_eq!(
            Shaping::StatusOnly.screen(&leaked, &filter),
            Withheld::StatusOnly
        );
        assert_eq!(
            Shaping::Redacted.screen(&leaked, &filter),
            Withheld::Credential(vec!["env".into()])
        );
    }

    #[test]
    fn a_value_in_stderr_or_past_the_release_cut_withholds_both_streams() {
        let credentials = with(&[(env(), TOKEN)]);
        let filter = credentials.value_filter().unwrap();
        let env = || Withheld::Credential(vec!["env".into()]);
        assert_eq!(
            Shaping::Redacted.screen(&output(b"sentinel-767-clean", TOKEN), &filter),
            env()
        );
        let mut far = vec![b'a'; 20_000];
        far.extend_from_slice(TOKEN);
        assert_eq!(Shaping::Redacted.screen(&output(&far, b""), &filter), env());
        let mut split = output(b"x sentinel-767-", b"");
        split.append(OutputStream::Stdout, b"token x");
        assert_eq!(Shaping::Redacted.screen(&split, &filter), env());
    }

    #[test]
    fn a_planted_token_in_each_slot_kind_withholds_and_names_it() {
        for (slot, label) in [
            (env(), "env"),
            (CredentialSlot::GitCredentialHelper, "git-credential-helper"),
            (
                CredentialSlot::CargoCredentialProvider,
                "cargo-credential-provider",
            ),
            (CredentialSlot::Netrc, "netrc"),
        ] {
            let credentials = with(&[(slot.clone(), TOKEN)]);
            let filter = credentials.value_filter().unwrap();
            assert_eq!(
                shaping(&credentials, &redacted()),
                Shaping::Redacted,
                "{slot:?}"
            );
            assert_eq!(
                Shaping::Redacted.screen(&output(b"out sentinel-767-token out", b""), &filter),
                Withheld::Credential(vec![label.into()]),
                "{slot:?}"
            );
        }
        let mut credentials = with(&[]);
        delivered(IDENTITY).deliver_as_proxy_identity(&mut credentials);
        let filter = credentials.value_filter().unwrap();
        assert_eq!(
            Shaping::Redacted.screen(&output(IDENTITY, b""), &filter),
            Withheld::Credential(vec!["proxy-identity".into()])
        );
        let both = with(&[(env(), TOKEN), (CredentialSlot::GitCredentialHelper, TOKEN)]);
        assert_eq!(
            Shaping::Redacted.screen(&output(TOKEN, b""), &both.value_filter().unwrap()),
            Withheld::Credential(vec!["env".into(), "git-credential-helper".into()])
        );
        let pulled = with(&[(CredentialSlot::ImagePull, TOKEN)]);
        assert_eq!(
            Shaping::Redacted.screen(&output(TOKEN, b""), &pulled.value_filter().unwrap()),
            Withheld::None,
            "the tool never sees the pull credential"
        );
    }

    #[test]
    fn the_hook_names_each_slot_kind_once() {
        let mut matched = Matched::default();
        let env = |n: &str| Source::Slot(CredentialSlot::env_var(n).unwrap());
        matched.leaked(&[
            env("GH_TOKEN"),
            env("GITHUB_TOKEN"),
            Source::Slot(CredentialSlot::GitCredentialHelper),
            Source::Slot(CredentialSlot::CargoCredentialProvider),
            Source::Slot(CredentialSlot::Netrc),
            Source::Slot(file()),
            Source::Slot(CredentialSlot::ImagePull),
            Source::Label("proxy-basic"),
        ]);
        matched.leaked(&[Source::Label("proxy-basic"), env("GH_TOKEN")]);
        assert_eq!(
            matched.0,
            [
                "env",
                "git-credential-helper",
                "cargo-credential-provider",
                "netrc",
                "file",
                "image-pull",
                "proxy-basic"
            ]
        );
    }
}
