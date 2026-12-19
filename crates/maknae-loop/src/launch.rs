//! The launch-helper interface (#771): the front end hands the kernel's signed launch to a
//! helper and waits on its exit. The helper verifies the signature; #755 builds it.
use crate::own_credentials::OwnCredentials;
use crate::send::Identities;
use maknae_agent::call::{ConfiguredCall, ConfiguredForm};
use maknae_agent::plane::ConfiguredOutcome;
use maknae_graph::graph::Graph;
use maknae_io::credential::{DeliveredCredential, LaunchCredentials};
use maknae_io::{MaknaeSecret, MaknaeSecretBytes, SecretError};
use maknae_proto::launch as key;
use maknae_proto::{InvocationId, ProxyIdentityHex, TaskId, WireAttr, WireObligation};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

/// How often a call waiting on a launch looks at its session's stop flag.
pub const LAUNCH_STOP_POLL: Duration = Duration::from_millis(100);

use maknae_agent::render::release;
use maknae_config::OutputToModel;
use maknae_io::credential::CredentialSlot;
use maknae_io::filter::{LeakHook, Screened, Source, ValueFilter};
use maknae_launch_gate::{delivery_slot, invocation_of, LaunchEnd, ToolOutput};
pub use maknae_launch_gate::{LaunchError, LaunchExit, LaunchInputs, Launched, Launcher};
use maknae_proto::{LaunchResultMeta, MetaExit, Withheld};

/// No helper is installed: every launch is refused, and there is nothing to stop.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHelper;

impl Launcher for NoHelper {
    async fn launch(
        &mut self,
        _: WireObligation,
        _: LaunchCredentials,
        _: LaunchInputs,
        _: Option<OwnedFd>,
    ) -> Result<Launched, LaunchError> {
        Err(LaunchError::NoHelper)
    }
    async fn stop_task(&mut self, _: TaskId) {}
    async fn stop_all(&mut self) {}
}

/// A permitted call's launch: nothing launches once `stop` is set, and from the launch's start
/// its acknowledgement, then its exit, races `stop`, looked at every [`LAUNCH_STOP_POLL`]. When
/// the stop wins, or the helper fails after the launch may have registered, `stop_all` runs.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_permitted<L: Launcher, O: OwnCredentials>(
    launcher: &mut L,
    own: &mut O,
    signed: WireObligation,
    identities: Identities,
    inputs: LaunchInputs,
    workspace: Option<OwnedFd>,
    stop: &AtomicBool,
    diagnostics: &mut Vec<String>,
) -> ConfiguredOutcome {
    let Some(id) = invocation_of(&signed) else {
        diagnostics.push("the permitted launch carries no valid invocation id".into());
        return ConfiguredOutcome::NotAvailable;
    };
    if stop.load(Ordering::Acquire) {
        return ConfiguredOutcome::Stopped;
    }
    let placed = tokio::select! {
        biased;
        () = stop_requested(stop) => return ConfiguredOutcome::Stopped,
        got = own_credentials(own, &signed, id) => got,
    };
    let credentials = match placed.and_then(|c| with_identities(c, &signed, identities)) {
        Ok(credentials) => credentials,
        Err(why) => {
            diagnostics.push(why);
            return ConfiguredOutcome::NotAvailable;
        }
    };
    let filter = match credentials.value_filter() {
        Ok(filter) => filter,
        Err(e) => {
            diagnostics.push(format!(
                "maknae: the permitted launch's credentials cannot be screened: {e}"
            ));
            return ConfiguredOutcome::NotAvailable;
        }
    };
    let shaping = shaping(&credentials, &signed);
    if stop.load(Ordering::Acquire) {
        return ConfiguredOutcome::Stopped;
    }
    let acknowledged = tokio::select! {
        biased;
        got = launcher.launch(signed, credentials, inputs, workspace) => Some(got),
        () = stop_requested(stop) => None,
    };
    let launched = match acknowledged {
        Some(Ok(launched)) => launched,
        Some(Err(LaunchError::NoHelper)) => return ConfiguredOutcome::NotAvailable,
        Some(Err(LaunchError::Refused | LaunchError::Lost)) => {
            launcher.stop_all().await;
            return ConfiguredOutcome::NotAvailable;
        }
        None => {
            launcher.stop_all().await;
            return ConfiguredOutcome::Stopped;
        }
    };
    let ended = tokio::select! {
        biased;
        got = launched.end() => Some(got),
        () = stop_requested(stop) => None,
    };
    match ended {
        None => {
            launcher.stop_all().await;
            ConfiguredOutcome::Stopped
        }
        Some(Ok(LaunchEnd {
            exit: LaunchExit::Code(code),
            output,
        })) => shaping.shape(id, code, output, &filter),
        Some(Ok(LaunchEnd {
            exit: LaunchExit::Stopped,
            ..
        })) => ConfiguredOutcome::Stopped,
        Some(Ok(LaunchEnd {
            exit: LaunchExit::NotStarted(code),
            ..
        })) => {
            diagnostics.push(format!(
                "the launch helper did not start the tool: {}",
                code.as_str()
            ));
            ConfiguredOutcome::NotStarted(code)
        }
        Some(Err(LaunchError::NoHelper)) => ConfiguredOutcome::NotAvailable,
        Some(Err(LaunchError::Refused | LaunchError::Lost)) => {
            launcher.stop_all().await;
            ConfiguredOutcome::NotAvailable
        }
    }
}

fn shaping(credentials: &LaunchCredentials, signed: &WireObligation) -> Shaping {
    match credentials.delivers_file() {
        true => Shaping::FileCredential,
        false => Shaping::of(signed),
    }
}

/// What the model may be given of a launch's output, decided before the launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shaping {
    StatusOnly,
    FileCredential,
    Redacted,
}

impl Shaping {
    fn of(signed: &WireObligation) -> Self {
        match signed.params.get(key::OUTPUT_TO_MODEL) {
            Some(WireAttr::Str(to))
                if OutputToModel::parse(to) == Some(OutputToModel::Redacted) =>
            {
                Shaping::Redacted
            }
            _ => Shaping::StatusOnly,
        }
    }

    /// The whole capture is screened as one buffer, so a value in either stream, or past the
    /// release cut, withholds both streams.
    fn shape(
        self,
        invocation: InvocationId,
        code: i32,
        output: ToolOutput,
        filter: &ValueFilter,
    ) -> ConfiguredOutcome {
        let captured = output.stdout.len() + output.stderr.len();
        let meta = |released: usize, withheld: Withheld| LaunchResultMeta {
            invocation,
            exit: MetaExit::Code(code),
            captured: captured as u32,
            released: released as u32,
            cut: output.cut,
            withheld,
        };
        let withheld = match self {
            Shaping::StatusOnly => Withheld::StatusOnly,
            Shaping::FileCredential => Withheld::FileCredential,
            Shaping::Redacted => {
                let mut whole = Zeroizing::new(Vec::with_capacity(captured));
                whole.extend_from_slice(&output.stdout);
                whole.extend_from_slice(&output.stderr);
                let mut matched = Matched::default();
                match filter.screen(whole, &mut matched) {
                    Screened::Withheld { .. } => Withheld::Credential(matched.0),
                    Screened::Clean(_) => {
                        let (text, released) = release(&output.stdout, &output.stderr, output.cut);
                        return ConfiguredOutcome::Exited {
                            code,
                            released: Some(text),
                            meta: meta(released as usize, Withheld::None),
                        };
                    }
                }
            }
        };
        ConfiguredOutcome::Exited {
            code,
            released: None,
            meta: meta(0, withheld),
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

async fn stop_requested(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(LAUNCH_STOP_POLL).await;
    }
}

/// The signed launch says whether the tool reaches the network through the proxy; the proxy
/// identity is its bearer, so the two must agree. The pull identity is the helper's own.
fn with_identities(
    mut credentials: LaunchCredentials,
    signed: &WireObligation,
    identities: Identities,
) -> Result<LaunchCredentials, String> {
    let proxied = matches!(
        signed.params.get(maknae_proto::launch::NETWORK_VIA),
        Some(WireAttr::Str(via)) if via == maknae_proto::launch::VIA_PROXY
    );
    let copy = |identity: &ProxyIdentityHex, what: &str| {
        MaknaeSecretBytes::new(exact_copy(identity.as_str().as_bytes()))
            .map(MaknaeSecretBytes::into_delivered)
            .map_err(|e| format!("maknae: the {what} identity could not be copied: {e}"))
    };
    match (proxied, &identities.proxy) {
        (false, None) => {}
        (true, Some(identity)) => {
            copy(identity, "proxy")?.deliver_as_proxy_identity(&mut credentials);
        }
        (true, None) => {
            return Err(
                "maknae: the permitted launch uses the proxy but carries no identity".into(),
            )
        }
        (false, Some(_)) => {
            return Err(
                "maknae: the permitted launch carries a proxy identity it does not use".into(),
            )
        }
    }
    if let Some(identity) = &identities.pull {
        copy(identity, "pull")?.deliver_as_pull_identity(&mut credentials);
    }
    Ok(credentials)
}

async fn own_credentials<O: OwnCredentials>(
    own: &mut O,
    signed: &WireObligation,
    id: InvocationId,
) -> Result<LaunchCredentials, String> {
    if let Some(WireAttr::Str(class)) = signed.params.get(key::IMAGE_CREDENTIAL) {
        return Err(format!(
            "maknae: image credential {class} has no value to deliver"
        ));
    }
    let mut credentials = LaunchCredentials::new(id.0);
    let unplaceable = |why: &str| format!("maknae: the permitted launch's credential {why}");
    match signed.params.get(key::CREDENTIAL_SOURCE) {
        None => return Ok(credentials),
        Some(WireAttr::Str(source)) if source == key::OWN_FORGE => {}
        Some(_) => return Err(unplaceable("source is not one this front end places")),
    }
    let Some(WireAttr::Str(server)) = signed.params.get(key::CREDENTIAL_SERVER) else {
        return Err(unplaceable("names no server"));
    };
    let delivery = match signed.params.get(key::CREDENTIAL_DELIVERY) {
        Some(WireAttr::Set(delivery)) if !delivery.is_empty() => delivery,
        _ => return Err(unplaceable("names no delivery")),
    };
    let mut slots = Vec::with_capacity(delivery.len());
    for d in delivery {
        let slot = delivery_slot(d)
            .ok_or_else(|| unplaceable(&format!("delivery `{d}` is not placeable")))?;
        if slots.contains(&slot) {
            return Err(unplaceable(&format!("delivery `{d}` repeats a slot")));
        }
        slots.push(slot);
    }
    let token = own.forge_token(server).await.map_err(|e| e.to_string())?;
    for slot in slots {
        slot_copy(&token)
            .map_err(|e| unplaceable(&format!("could not be copied: {e}")))?
            .deliver_to(&mut credentials, slot)
            .map_err(|e| unplaceable(&format!("could not be placed: {:?}", e.kind())))?;
    }
    Ok(credentials)
}

fn slot_copy(token: &MaknaeSecret) -> Result<DeliveredCredential, SecretError> {
    Ok(MaknaeSecretBytes::new(exact_copy(token.expose().as_bytes()))?.into_delivered())
}

fn exact_copy(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut copy = Zeroizing::new(Vec::with_capacity(bytes.len()));
    copy.extend_from_slice(bytes);
    copy
}

/// The call's stdin and file slot contents, by the catalog's placement of each slot.
pub(crate) fn launch_inputs(catalog: Option<&Graph>, call: &ConfiguredCall) -> LaunchInputs {
    let mut inputs = LaunchInputs::default();
    let (Some(g), ConfiguredForm::Shape { shape, slots, .. }) = (catalog, &call.form) else {
        return inputs;
    };
    let Some(shape) = maknae_graph::catalog::shapes(g, &call.entry, &call.program)
        .into_iter()
        .find(|s| s.name == *shape)
    else {
        return inputs;
    };
    for slot in shape.slots {
        let Some(value) = slots.get(&slot.name) else {
            continue;
        };
        let bytes = || zeroize::Zeroizing::new(value.expose().as_bytes().to_vec());
        match slot.at {
            maknae_graph::catalog::CatalogSlotAt::Stdin => inputs.stdin = Some(bytes()),
            maknae_graph::catalog::CatalogSlotAt::File => inputs
                .files
                .push((maknae_config::slot_file_path(&slot.name), bytes())),
            maknae_graph::catalog::CatalogSlotAt::Token
            | maknae_graph::catalog::CatalogSlotAt::Option => {}
        }
    }
    inputs
}

#[cfg(test)]
pub(crate) fn status_only(invocation: &str, code: i32) -> ConfiguredOutcome {
    ConfiguredOutcome::Exited {
        code,
        released: None,
        meta: LaunchResultMeta {
            invocation: InvocationId::parse_hex(invocation).unwrap(),
            exit: MetaExit::Code(code),
            captured: 0,
            released: 0,
            cut: false,
            withheld: Withheld::StatusOnly,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::own_credentials::{NoOwnCredentials, OwnCredentialError};
    use maknae_io::credential::CredentialSlot;
    use maknae_io::filter::Source;
    use std::collections::BTreeMap;
    use tokio::sync::oneshot;

    fn signed() -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::new(),
            signature: None,
        }
    }

    #[tokio::test]
    async fn no_helper_answers_no_helper_and_stops_nothing() {
        let mut helper = NoHelper;
        let got = helper
            .launch(
                signed(),
                LaunchCredentials::new([7; 16]),
                LaunchInputs::default(),
                None,
            )
            .await;
        assert_eq!(got.unwrap_err(), LaunchError::NoHelper);
        helper.stop_task(TaskId([1; 16])).await;
        helper.stop_all().await;
    }

    const INVOCATION: &str = "07070707070707070707070707070707";

    fn permitted(invocation: &str) -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::from([(
                "invocation.id".to_string(),
                WireAttr::Str(invocation.into()),
            )]),
            signature: None,
        }
    }

    /// `exit: None` never answers, as a launch that runs until it is stopped. `acknowledged`
    /// holds a registered launch's answer back for that long.
    #[derive(Default)]
    struct Fake {
        exit: Option<Result<LaunchExit, LaunchError>>,
        refuse: Option<LaunchError>,
        acknowledged: Option<Duration>,
        after: Option<(Duration, LaunchExit)>,
        held: Vec<oneshot::Sender<maknae_launch_gate::LaunchEnd>>,
        output: Option<ToolOutput>,
        launched: Vec<InvocationId>,
        placed: Vec<Placed>,
        identities: Vec<(bool, bool)>,
        pulls: Vec<(bool, bool)>,
        stop_alls: usize,
    }

    #[derive(Debug, PartialEq)]
    struct Placed {
        slots: Vec<CredentialSlot>,
        masked: Vec<Source>,
        skipped: usize,
    }

    const TOKEN_768: &str = "sentinel-768-token";

    fn placed(credentials: &LaunchCredentials) -> Placed {
        let filter = credentials.value_filter().unwrap();
        let mut out = format!("out {TOKEN_768} out").into_bytes();
        let masked = filter.mask_in_place(&mut out);
        Placed {
            slots: credentials.slots().cloned().collect(),
            masked,
            skipped: filter.skipped(),
        }
    }

    impl Launcher for Fake {
        async fn launch(
            &mut self,
            _: WireObligation,
            credentials: LaunchCredentials,
            _: LaunchInputs,
            _: Option<OwnedFd>,
        ) -> Result<Launched, LaunchError> {
            let id = InvocationId(credentials.invocation());
            self.launched.push(id);
            self.placed.push(placed(&credentials));
            let screens = credentials
                .value_filter()
                .unwrap()
                .matches(PROXY_IDENTITY.as_bytes());
            self.identities
                .push((credentials.carries_proxy_identity(), screens));
            self.pulls.push((
                credentials.carries_pull_identity(),
                credentials
                    .value_filter()
                    .unwrap()
                    .matches(PULL_IDENTITY.as_bytes()),
            ));
            if let Some(after) = self.acknowledged {
                tokio::time::sleep(after).await;
            }
            if let Some(refused) = self.refuse {
                return Err(refused);
            }
            let (tx, rx) = oneshot::channel();
            if let Some((after, exit)) = self.after {
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    let _ = tx.send(exit.into());
                });
                return Ok(Launched::new(id, rx));
            }
            match self.exit {
                Some(Ok(exit)) => tx
                    .send(LaunchEnd {
                        exit,
                        output: self.output.take().unwrap_or_else(ToolOutput::empty),
                    })
                    .unwrap(),
                Some(Err(_)) => drop(tx),
                None => self.held.push(tx),
            }
            Ok(Launched::new(id, rx))
        }
        async fn stop_task(&mut self, _: TaskId) {}
        async fn stop_all(&mut self) {
            self.stop_alls += 1;
        }
    }

    async fn run(
        fake: &mut Fake,
        signed: WireObligation,
        stop: &AtomicBool,
    ) -> (ConfiguredOutcome, Vec<String>) {
        let mut diagnostics = Vec::new();
        let got = run_permitted(
            fake,
            &mut NoOwnCredentials,
            signed,
            Identities::default(),
            LaunchInputs::default(),
            None,
            stop,
            &mut diagnostics,
        )
        .await;
        (got, diagnostics)
    }

    const PROXY_IDENTITY: &str = "5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0001";

    const PULL_IDENTITY: &str = "a9b8c7d6e5f4a9b8c7d6e5f4a9b8c7d6e5f4a9b8c7d6e5f4a9b8c7d6e5f40002";

    fn pull_identity() -> maknae_proto::ProxyIdentityHex {
        maknae_proto::ProxyIdentityHex::new(Zeroizing::new(PULL_IDENTITY.into())).unwrap()
    }

    fn identity() -> maknae_proto::ProxyIdentityHex {
        maknae_proto::ProxyIdentityHex::new(Zeroizing::new(PROXY_IDENTITY.into())).unwrap()
    }

    fn via(via: &str) -> WireObligation {
        let mut ob = permitted(INVOCATION);
        ob.params
            .insert("network.via".into(), WireAttr::Str(via.into()));
        ob
    }

    async fn run_with(
        fake: &mut Fake,
        signed: WireObligation,
        proxy: Option<maknae_proto::ProxyIdentityHex>,
        pull: Option<maknae_proto::ProxyIdentityHex>,
    ) -> (ConfiguredOutcome, Vec<String>) {
        let mut diagnostics = Vec::new();
        let got = run_permitted(
            fake,
            &mut NoOwnCredentials,
            signed,
            Identities { proxy, pull },
            LaunchInputs::default(),
            None,
            &AtomicBool::new(false),
            &mut diagnostics,
        )
        .await;
        (got, diagnostics)
    }

    #[tokio::test]
    async fn a_proxy_launch_hands_its_identity_to_the_launcher_and_screens_it() {
        let mut fake = exits();
        let (got, diagnostics) =
            run_with(&mut fake, via("maknae-proxy"), Some(identity()), None).await;
        assert_eq!(got, status_only(INVOCATION, 0), "{diagnostics:?}");
        assert_eq!(fake.identities, [(true, true)]);
    }

    #[tokio::test]
    async fn the_front_end_delivers_both_identities() {
        let mut fake = exits();
        let (got, diagnostics) = run_with(
            &mut fake,
            via("maknae-proxy"),
            Some(identity()),
            Some(pull_identity()),
        )
        .await;
        assert_eq!(got, status_only(INVOCATION, 0), "{diagnostics:?}");
        assert_eq!(fake.identities, [(true, true)]);
        assert_eq!(fake.pulls, [(true, false)]);
        let mut fake = exits();
        let (got, diagnostics) =
            run_with(&mut fake, via("none"), None, Some(pull_identity())).await;
        assert_eq!(got, status_only(INVOCATION, 0), "{diagnostics:?}");
        assert_eq!(fake.identities, [(false, false)]);
        assert_eq!(fake.pulls, [(true, false)]);
        let mut fake = exits();
        let (got, _) = run_with(&mut fake, via("none"), None, None).await;
        assert_eq!(got, status_only(INVOCATION, 0));
        assert_eq!(fake.pulls, [(false, false)]);
    }

    #[tokio::test]
    async fn a_none_launch_carries_no_identity() {
        let mut fake = exits();
        let (got, _) = run_with(&mut fake, via("none"), None, None).await;
        assert_eq!(got, status_only(INVOCATION, 0));
        assert_eq!(fake.identities, [(false, false)]);
    }

    #[tokio::test]
    async fn an_identity_that_does_not_match_the_signed_network_is_not_launched() {
        for (signed, proxy) in [
            (via("maknae-proxy"), None),
            (via("none"), Some(identity())),
            (permitted(INVOCATION), Some(identity())),
        ] {
            let mut fake = exits();
            let (got, diagnostics) = run_with(&mut fake, signed, proxy, None).await;
            assert_eq!(got, ConfiguredOutcome::NotAvailable);
            assert!(fake.launched.is_empty());
            assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
            assert!(!diagnostics[0].contains(PROXY_IDENTITY));
        }
    }

    #[tokio::test]
    async fn a_permitted_launch_maps_its_exit() {
        for (exit, want) in [
            (Ok(LaunchExit::Code(3)), status_only(INVOCATION, 3)),
            (Ok(LaunchExit::Stopped), ConfiguredOutcome::Stopped),
            (Err(LaunchError::Lost), ConfiguredOutcome::NotAvailable),
        ] {
            let stops = usize::from(exit.is_err());
            let mut fake = Fake {
                exit: Some(exit),
                ..Fake::default()
            };
            let stop = AtomicBool::new(false);
            let (got, diagnostics) = run(&mut fake, permitted(INVOCATION), &stop).await;
            assert_eq!(got, want, "{exit:?}");
            assert!(diagnostics.is_empty());
            assert_eq!(fake.launched.len(), 1);
            assert_eq!(fake.launched[0].to_hex(), INVOCATION);
            assert_eq!(
                fake.stop_alls, stops,
                "a lost launch may still run: {exit:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_launch_the_runtime_did_not_start_is_not_started_and_says_why() {
        let code = maknae_proto::launch_wire::LaunchRefusalCode::Image;
        let mut fake = Fake {
            exit: Some(Ok(LaunchExit::NotStarted(code))),
            output: Some(output(b"sentinel-767-never", b"")),
            ..Fake::default()
        };
        let stop = AtomicBool::new(false);
        let (got, diagnostics) = run(&mut fake, redacted(permitted(INVOCATION)), &stop).await;
        assert_eq!(got, ConfiguredOutcome::NotStarted(code));
        assert_eq!(
            diagnostics,
            ["the launch helper did not start the tool: image"]
        );
        assert_eq!(fake.launched.len(), 1);
        assert_eq!(fake.stop_alls, 0);
    }

    fn output(stdout: &[u8], stderr: &[u8]) -> ToolOutput {
        let mut out = ToolOutput::preallocated();
        out.append(maknae_proto::launch_wire::OutputStream::Stdout, stdout);
        out.append(maknae_proto::launch_wire::OutputStream::Stderr, stderr);
        out
    }

    fn redacted(mut signed: WireObligation) -> WireObligation {
        signed
            .params
            .insert("output_to_model".into(), WireAttr::Str("redacted".into()));
        signed
    }

    fn exits_with(code: i32, out: ToolOutput) -> Fake {
        Fake {
            exit: Some(Ok(LaunchExit::Code(code))),
            output: Some(out),
            ..Fake::default()
        }
    }

    fn meta(captured: u32, released: u32, cut: bool, withheld: Withheld) -> LaunchResultMeta {
        LaunchResultMeta {
            invocation: InvocationId::parse_hex(INVOCATION).unwrap(),
            exit: MetaExit::Code(3),
            captured,
            released,
            cut,
            withheld,
        }
    }

    fn withheld_of(got: &ConfiguredOutcome) -> (&Withheld, bool) {
        match got {
            ConfiguredOutcome::Exited { meta, released, .. } => {
                (&meta.withheld, released.is_some())
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn clean_output_is_released_with_the_exit_status() {
        let mut fake = exits_with(3, output(b"hello\n", b"warn\n"));
        let stop = AtomicBool::new(false);
        let (got, diagnostics) = run(&mut fake, redacted(permitted(INVOCATION)), &stop).await;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(
            got,
            ConfiguredOutcome::Exited {
                code: 3,
                released: Some(Zeroizing::new("hello\nstderr:\nwarn\n".into())),
                meta: meta(11, 11, false, Withheld::None),
            }
        );
    }

    #[tokio::test]
    async fn status_only_releases_the_status_alone() {
        let stop = AtomicBool::new(false);
        let mut status_only = permitted(INVOCATION);
        status_only.params.insert(
            "output_to_model".into(),
            WireAttr::Str("status_only".into()),
        );
        let mut unknown = permitted(INVOCATION);
        unknown.params.insert(
            "output_to_model".into(),
            WireAttr::Str("sentinel-767-unknown".into()),
        );
        let mut listed = permitted(INVOCATION);
        listed.params.insert(
            "output_to_model".into(),
            WireAttr::List(vec!["redacted".into()]),
        );
        for signed in [status_only, permitted(INVOCATION), unknown, listed] {
            let shown = format!("{:?}", signed.params);
            let mut fake = exits_with(3, output(b"sentinel-767-out", b""));
            let (got, _) = run(&mut fake, signed, &stop).await;
            assert_eq!(
                got,
                ConfiguredOutcome::Exited {
                    code: 3,
                    released: None,
                    meta: meta(16, 0, false, Withheld::StatusOnly),
                },
                "{shown}"
            );
        }
    }

    fn file_credentials() -> LaunchCredentials {
        let mut credentials = LaunchCredentials::new([7; 16]);
        MaknaeSecretBytes::new(exact_copy(TOKEN_768.as_bytes()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut credentials, CredentialSlot::file("token").unwrap())
            .unwrap();
        credentials
    }

    #[test]
    fn a_file_credential_releases_the_status_alone() {
        let credentials = file_credentials();
        assert_eq!(
            shaping(&credentials, &redacted(permitted(INVOCATION))),
            Shaping::FileCredential
        );
        assert_eq!(
            shaping(
                &LaunchCredentials::new([7; 16]),
                &redacted(permitted(INVOCATION))
            ),
            Shaping::Redacted
        );
        assert_eq!(
            shaping(&credentials, &permitted(INVOCATION)),
            Shaping::FileCredential
        );
        let filter = credentials.value_filter().unwrap();
        let id = InvocationId::parse_hex(INVOCATION).unwrap();
        let got = Shaping::FileCredential.shape(id, 3, output(b"clean", b"e"), &filter);
        assert_eq!(
            got,
            ConfiguredOutcome::Exited {
                code: 3,
                released: None,
                meta: meta(6, 0, false, Withheld::FileCredential),
            }
        );
    }

    #[tokio::test]
    async fn a_planted_token_in_each_slot_kind_withholds_and_tells_the_hook() {
        let stop = AtomicBool::new(false);
        for (deliveries, label) in [
            (&["env:GH_TOKEN"][..], "env"),
            (&["git-credential-file"][..], "git-credential-helper"),
        ] {
            let mut fake = exits_with(3, output(format!("x {TOKEN_768} x").as_bytes(), b""));
            let mut own = OwnFake::knowing(LOGINS);
            let signed = redacted(own_forge(FORGE_A, deliveries));
            let (got, _) = run_own(&mut fake, &mut own, signed, &stop).await;
            assert_eq!(
                got,
                ConfiguredOutcome::Exited {
                    code: 3,
                    released: None,
                    meta: meta(
                        TOKEN_768.len() as u32 + 4,
                        0,
                        false,
                        Withheld::Credential(vec![label.into()])
                    ),
                },
                "{deliveries:?}"
            );
        }
        let mut fake = exits_with(3, output(TOKEN_768.as_bytes(), b""));
        let mut own = OwnFake::knowing(LOGINS);
        let signed = redacted(own_forge(FORGE_A, &["env:GH_TOKEN", "git-credential-file"]));
        let (got, _) = run_own(&mut fake, &mut own, signed, &stop).await;
        assert_eq!(
            withheld_of(&got),
            (
                &Withheld::Credential(vec!["env".into(), "git-credential-helper".into()]),
                false
            )
        );
        let mut fake = exits_with(3, output(PROXY_IDENTITY.as_bytes(), b""));
        let (got, _) = run_with(
            &mut fake,
            redacted(via("maknae-proxy")),
            Some(identity()),
            None,
        )
        .await;
        assert_eq!(
            withheld_of(&got),
            (&Withheld::Credential(vec!["proxy-identity".into()]), false)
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
            Source::Slot(CredentialSlot::file("token").unwrap()),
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

    #[tokio::test]
    async fn a_value_past_the_release_cut_still_withholds() {
        let stop = AtomicBool::new(false);
        let mut stdout = vec![b'a'; 20_000];
        stdout.extend_from_slice(TOKEN_768.as_bytes());
        let mut fake = exits_with(3, output(&stdout, b""));
        let mut own = OwnFake::knowing(LOGINS);
        let signed = redacted(own_forge(FORGE_A, &["env:GH_TOKEN"]));
        let (got, _) = run_own(&mut fake, &mut own, signed, &stop).await;
        assert_eq!(
            withheld_of(&got),
            (&Withheld::Credential(vec!["env".into()]), false)
        );
    }

    #[tokio::test]
    async fn a_value_in_stderr_withholds_stdout_too() {
        let stop = AtomicBool::new(false);
        let mut fake = exits_with(3, output(b"sentinel-767-clean", TOKEN_768.as_bytes()));
        let mut own = OwnFake::knowing(LOGINS);
        let signed = redacted(own_forge(FORGE_A, &["env:GH_TOKEN"]));
        let (got, _) = run_own(&mut fake, &mut own, signed, &stop).await;
        assert_eq!(
            got,
            ConfiguredOutcome::Exited {
                code: 3,
                released: None,
                meta: meta(
                    18 + TOKEN_768.len() as u32,
                    0,
                    false,
                    Withheld::Credential(vec!["env".into()])
                ),
            }
        );
    }

    #[tokio::test]
    async fn a_two_mib_output_is_released_at_sixteen_kib_with_the_marker() {
        let mut out = ToolOutput::preallocated();
        let chunk = vec![b'z'; 64 * 1024];
        for _ in 0..32 {
            out.append(maknae_proto::launch_wire::OutputStream::Stdout, &chunk);
        }
        let mut fake = exits_with(3, out);
        let stop = AtomicBool::new(false);
        let (got, _) = run(&mut fake, redacted(permitted(INVOCATION)), &stop).await;
        let max = maknae_agent::render::TOOL_OUTPUT_TO_MODEL_MAX;
        let ConfiguredOutcome::Exited {
            code: 3,
            released: Some(text),
            meta: got_meta,
        } = got
        else {
            panic!("{got:?}")
        };
        assert_eq!(got_meta, meta(1 << 20, max as u32, true, Withheld::None));
        assert_eq!(&text[..max], "z".repeat(max));
        assert_eq!(
            &text[max..],
            format!(
                "\n[the output is cut: {max} of more than {} bytes are shown]",
                1 << 20
            )
        );
    }

    #[tokio::test]
    async fn a_refused_launch_or_a_bad_invocation_id_is_not_available() {
        let stop = AtomicBool::new(false);
        for (refused, stops) in [
            (LaunchError::Refused, 1),
            (LaunchError::Lost, 1),
            (LaunchError::NoHelper, 0),
        ] {
            let mut fake = Fake {
                refuse: Some(refused),
                ..Fake::default()
            };
            let (got, _) = run(&mut fake, permitted(INVOCATION), &stop).await;
            assert_eq!(got, ConfiguredOutcome::NotAvailable, "{refused:?}");
            assert_eq!(fake.launched.len(), 1);
            assert_eq!(
                fake.stop_alls, stops,
                "an error after the registration stops it: {refused:?}"
            );
        }
        let mut fake = Fake::default();
        let mut wrong = permitted(INVOCATION);
        wrong
            .params
            .insert("invocation.id".into(), WireAttr::Int(7));
        for signed in [permitted("not-hex"), wrong] {
            let (got, diagnostics) = run(&mut fake, signed, &stop).await;
            assert_eq!(got, ConfiguredOutcome::NotAvailable);
            assert_eq!(
                diagnostics,
                ["the permitted launch carries no valid invocation id"]
            );
        }
        assert!(fake.launched.is_empty());
    }

    #[tokio::test]
    async fn a_stop_set_before_the_launch_launches_nothing() {
        let mut fake = Fake {
            exit: Some(Ok(LaunchExit::Code(0))),
            ..Fake::default()
        };
        let stop = AtomicBool::new(true);
        let (got, _) = run(&mut fake, permitted(INVOCATION), &stop).await;
        assert_eq!(got, ConfiguredOutcome::Stopped);
        assert!(fake.launched.is_empty());
        assert_eq!(fake.stop_alls, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_during_a_launch_calls_stop_all_within_the_poll_bound() {
        let mut fake = Fake::default();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let setter = std::sync::Arc::clone(&stop);
        let started = tokio::time::Instant::now();
        let set = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            setter.store(true, Ordering::Release);
        });
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut fake, permitted(INVOCATION), &stop),
        )
        .await
        .expect("the stop did not end the launch");
        set.await.unwrap();
        assert_eq!(got, ConfiguredOutcome::Stopped);
        assert_eq!(fake.stop_alls, 1);
        assert!(
            started.elapsed() <= 2 * LAUNCH_STOP_POLL,
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_while_the_launch_is_unacknowledged_reaches_stop_all() {
        let mut fake = Fake {
            acknowledged: Some(Duration::from_secs(60)),
            exit: Some(Ok(LaunchExit::Code(0))),
            ..Fake::default()
        };
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let setter = std::sync::Arc::clone(&stop);
        let started = tokio::time::Instant::now();
        let set = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            setter.store(true, Ordering::Release);
        });
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut fake, permitted(INVOCATION), &stop),
        )
        .await
        .expect("the stop did not end the unacknowledged launch");
        set.await.unwrap();
        assert_eq!(got, ConfiguredOutcome::Stopped);
        assert_eq!(fake.launched.len(), 1, "the launch was registered");
        assert_eq!(fake.stop_alls, 1);
        assert!(
            started.elapsed() <= 2 * LAUNCH_STOP_POLL,
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_acknowledgement_ready_with_the_stop_is_taken_first() {
        let mut fake = Fake {
            acknowledged: Some(LAUNCH_STOP_POLL),
            exit: Some(Ok(LaunchExit::Code(9))),
            ..Fake::default()
        };
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let setter = std::sync::Arc::clone(&stop);
        let set = tokio::spawn(async move {
            tokio::time::sleep(LAUNCH_STOP_POLL / 2).await;
            setter.store(true, Ordering::Release);
        });
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut fake, permitted(INVOCATION), &stop),
        )
        .await
        .expect("the launch was never answered");
        set.await.unwrap();
        assert_eq!(got, status_only(INVOCATION, 9));
        assert_eq!(fake.stop_alls, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_left_running_ends_with_its_own_exit_and_no_stop() {
        let mut fake = Fake {
            after: Some((3 * LAUNCH_STOP_POLL, LaunchExit::Code(5))),
            ..Fake::default()
        };
        let stop = AtomicBool::new(false);
        let started = tokio::time::Instant::now();
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut fake, permitted(INVOCATION), &stop),
        )
        .await
        .expect("the launch's exit was never reported");
        assert_eq!(got, status_only(INVOCATION, 5));
        assert_eq!(fake.stop_alls, 0);
        assert!(
            started.elapsed() >= 3 * LAUNCH_STOP_POLL,
            "{:?}",
            started.elapsed()
        );
    }

    struct OwnFake {
        logins: &'static [(&'static str, &'static str)],
        asked: Vec<String>,
        stop: Option<std::sync::Arc<AtomicBool>>,
        hangs: bool,
    }

    impl OwnFake {
        fn knowing(logins: &'static [(&'static str, &'static str)]) -> Self {
            Self {
                logins,
                asked: Vec::new(),
                stop: None,
                hangs: false,
            }
        }
    }

    impl OwnCredentials for OwnFake {
        async fn forge_token(&mut self, server: &str) -> Result<MaknaeSecret, OwnCredentialError> {
            assert!(
                self.asked.is_empty(),
                "asked twice: {:?} then {server}",
                self.asked
            );
            self.asked.push(server.to_owned());
            if let Some(stop) = &self.stop {
                stop.store(true, Ordering::Release);
            }
            if self.hangs {
                std::future::pending::<()>().await;
            }
            match self.logins.iter().find(|(s, _)| *s == server) {
                Some((_, token)) => {
                    Ok(MaknaeSecret::new(Zeroizing::new((*token).to_owned())).unwrap())
                }
                None => Err(OwnCredentialError::NoLogin {
                    server: server.to_owned(),
                    path: format!("maknae-kv/maknae/users/alice/forges/{server}"),
                }),
            }
        }
    }

    const FORGE_A: &str = "a.sentinel-768.forge";
    const FORGE_B: &str = "b.sentinel-768.forge";
    const LOGINS: &[(&str, &str)] = &[(FORGE_A, TOKEN_768)];

    fn own_forge(server: &str, delivery: &[&str]) -> WireObligation {
        let mut signed = permitted(INVOCATION);
        for (k, v) in [
            ("credential", WireAttr::Str("github-read".into())),
            (
                maknae_proto::launch::CREDENTIAL_SOURCE,
                WireAttr::Str(maknae_proto::launch::OWN_FORGE.into()),
            ),
            (
                maknae_proto::launch::CREDENTIAL_SERVER,
                WireAttr::Str(server.into()),
            ),
            (
                maknae_proto::launch::CREDENTIAL_DELIVERY,
                WireAttr::Set(delivery.iter().map(|d| d.to_string()).collect()),
            ),
        ] {
            signed.params.insert(k.into(), v);
        }
        signed
    }

    async fn run_own<O: OwnCredentials>(
        fake: &mut Fake,
        own: &mut O,
        signed: WireObligation,
        stop: &AtomicBool,
    ) -> (ConfiguredOutcome, Vec<String>) {
        let mut diagnostics = Vec::new();
        let got = run_permitted(
            fake,
            own,
            signed,
            Identities::default(),
            LaunchInputs::default(),
            None,
            stop,
            &mut diagnostics,
        )
        .await;
        (got, diagnostics)
    }

    fn exits() -> Fake {
        Fake {
            exit: Some(Ok(LaunchExit::Code(0))),
            ..Fake::default()
        }
    }

    fn gh_token() -> CredentialSlot {
        CredentialSlot::env_var("GH_TOKEN").unwrap()
    }

    #[tokio::test]
    async fn an_image_credential_with_no_value_refuses_before_the_frame_naming_its_class() {
        let mut fake = exits();
        let mut signed = permitted(INVOCATION);
        signed.params.insert(
            "image.credential".into(),
            WireAttr::Str("harbor-pull".into()),
        );
        signed.params.insert(
            "image.credential.delivery".into(),
            WireAttr::Set(["pull".to_string()].into()),
        );
        let (got, diagnostics) = run_own(
            &mut fake,
            &mut NoOwnCredentials,
            signed,
            &AtomicBool::new(false),
        )
        .await;
        assert_eq!(got, ConfiguredOutcome::NotAvailable);
        assert!(fake.launched.is_empty());
        assert_eq!(
            diagnostics,
            ["maknae: image credential harbor-pull has no value to deliver"]
        );
    }

    #[tokio::test]
    async fn an_own_forge_permit_places_the_token_in_each_delivery_slot() {
        let stop = AtomicBool::new(false);
        let mut fake = exits();
        let mut own = OwnFake::knowing(LOGINS);
        let signed = own_forge(FORGE_A, &["env:GH_TOKEN", "git-credential-file"]);
        let (got, diagnostics) = run_own(&mut fake, &mut own, signed, &stop).await;
        assert_eq!(got, status_only(INVOCATION, 0));
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(own.asked, [FORGE_A]);
        assert_eq!(
            fake.placed,
            [Placed {
                slots: vec![gh_token(), CredentialSlot::GitCredentialHelper],
                masked: vec![
                    Source::Slot(gh_token()),
                    Source::Slot(CredentialSlot::GitCredentialHelper)
                ],
                skipped: 0,
            }]
        );

        let mut fake = exits();
        let mut own = OwnFake::knowing(LOGINS);
        let signed = own_forge(FORGE_A, &["env:GH_TOKEN", "env:GITHUB_TOKEN"]);
        let (got, _) = run_own(&mut fake, &mut own, signed, &stop).await;
        assert_eq!(got, status_only(INVOCATION, 0));
        let github = CredentialSlot::env_var("GITHUB_TOKEN").unwrap();
        assert_eq!(fake.placed[0].slots, [gh_token(), github.clone()]);
        assert_eq!(fake.placed[0].skipped, 0, "each slot holds its own copy");
        assert_eq!(
            fake.placed[0].masked,
            [Source::Slot(gh_token()), Source::Slot(github)]
        );
    }

    #[tokio::test]
    async fn no_login_launches_nothing_and_is_not_available() {
        let stop = AtomicBool::new(false);
        let mut fake = exits();
        let mut own = OwnFake::knowing(&[]);
        let signed = own_forge(FORGE_B, &["env:GH_TOKEN"]);
        let (got, diagnostics) = run_own(&mut fake, &mut own, signed, &stop).await;
        assert_eq!(got, ConfiguredOutcome::NotAvailable);
        assert!(fake.launched.is_empty());
        assert_eq!(fake.stop_alls, 0);
        assert_eq!(
            diagnostics,
            [format!(
                "maknae: no forge login for {FORGE_B}; store your token at \
                 maknae-kv/maknae/users/alice/forges/{FORGE_B} (field token)"
            )]
        );
    }

    #[tokio::test]
    async fn one_server_with_a_login_one_without() {
        let stop = AtomicBool::new(false);
        let mut fake = exits();
        for (server, want) in [
            (FORGE_A, status_only(INVOCATION, 0)),
            (FORGE_B, ConfiguredOutcome::NotAvailable),
        ] {
            let mut own = OwnFake::knowing(LOGINS);
            let signed = own_forge(server, &["env:GH_TOKEN"]);
            let (got, diagnostics) = run_own(&mut fake, &mut own, signed, &stop).await;
            assert_eq!(got, want, "{server}");
            assert_eq!(own.asked, [server]);
            assert_eq!(diagnostics.len(), usize::from(server == FORGE_B));
        }
        assert_eq!(
            fake.launched.len(),
            1,
            "only the server with a login launched"
        );
        assert_eq!(fake.placed[0].slots, [gh_token()]);
        assert_eq!(fake.placed[0].masked, [Source::Slot(gh_token())]);
    }

    #[tokio::test]
    async fn an_unknown_delivery_launches_nothing() {
        let stop = AtomicBool::new(false);
        let mut no_server = own_forge(FORGE_A, &["env:GH_TOKEN"]);
        no_server
            .params
            .remove(maknae_proto::launch::CREDENTIAL_SERVER);
        let mut no_delivery = own_forge(FORGE_A, &["env:GH_TOKEN"]);
        no_delivery
            .params
            .remove(maknae_proto::launch::CREDENTIAL_DELIVERY);
        let mut listed = own_forge(FORGE_A, &[]);
        listed.params.insert(
            maknae_proto::launch::CREDENTIAL_DELIVERY.into(),
            WireAttr::List(vec!["env:GH_TOKEN".into()]),
        );
        let mut other_source = own_forge(FORGE_A, &["env:GH_TOKEN"]);
        other_source.params.insert(
            maknae_proto::launch::CREDENTIAL_SOURCE.into(),
            WireAttr::Str("sentinel-768-source".into()),
        );
        let mut int_server = own_forge(FORGE_A, &["env:GH_TOKEN"]);
        int_server.params.insert(
            maknae_proto::launch::CREDENTIAL_SERVER.into(),
            WireAttr::Int(7),
        );
        let not_placeable = |d: &str| format!("delivery `{d}` is not placeable");
        let no_delivery_text = "names no delivery".to_string();
        for (signed, why) in [
            (own_forge(FORGE_A, &["netrc"]), not_placeable("netrc")),
            (
                own_forge(FORGE_A, &["env:GH_TOKEN", "file:token"]),
                not_placeable("file:token"),
            ),
            (
                own_forge(FORGE_A, &["env:LD_PRELOAD"]),
                not_placeable("env:LD_PRELOAD"),
            ),
            (own_forge(FORGE_A, &["env:"]), not_placeable("env:")),
            (own_forge(FORGE_A, &[]), no_delivery_text.clone()),
            (no_server, "names no server".into()),
            (no_delivery, no_delivery_text.clone()),
            (listed, no_delivery_text),
            (
                other_source,
                "source is not one this front end places".into(),
            ),
            (int_server, "names no server".into()),
        ] {
            let mut fake = exits();
            let mut own = Untouched;
            let shown = format!("{:?}", signed.params);
            let (got, diagnostics) = run_own(&mut fake, &mut own, signed, &stop).await;
            assert_eq!(got, ConfiguredOutcome::NotAvailable, "{shown}");
            assert!(fake.launched.is_empty(), "{shown}");
            assert_eq!(
                diagnostics,
                [format!("maknae: the permitted launch's credential {why}")],
                "{shown}"
            );
            assert!(!diagnostics[0].contains(TOKEN_768), "{diagnostics:?}");
        }
    }

    struct Untouched;

    impl OwnCredentials for Untouched {
        async fn forge_token(&mut self, server: &str) -> Result<MaknaeSecret, OwnCredentialError> {
            panic!("an unplaceable permit read the login for {server}")
        }
    }

    #[tokio::test]
    async fn a_repeated_slot_is_refused_before_any_read() {
        let stop = AtomicBool::new(false);
        let mut fake = exits();
        let mut signed = own_forge(FORGE_A, &[]);
        signed.params.insert(
            maknae_proto::launch::CREDENTIAL_DELIVERY.into(),
            WireAttr::Set(vec!["env:GH_TOKEN".into(), "env:GH_TOKEN".into()]),
        );
        let (got, diagnostics) = run_own(&mut fake, &mut Untouched, signed, &stop).await;
        assert_eq!(got, ConfiguredOutcome::NotAvailable);
        assert!(fake.launched.is_empty());
        assert_eq!(
            diagnostics,
            ["maknae: the permitted launch's credential delivery `env:GH_TOKEN` repeats a slot"]
        );
    }

    #[test]
    fn each_slot_copy_is_exactly_the_token() {
        for token in [&b"abcde"[..], TOKEN_768.as_bytes()] {
            let copy = exact_copy(token);
            assert_eq!(copy.as_slice(), token);
            assert_eq!(copy.capacity(), token.len());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_during_a_hung_token_read_ends_within_the_poll_bound() {
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let setter = std::sync::Arc::clone(&stop);
        let mut fake = exits();
        let mut own = OwnFake {
            hangs: true,
            ..OwnFake::knowing(LOGINS)
        };
        let started = tokio::time::Instant::now();
        let set = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            setter.store(true, Ordering::Release);
        });
        let signed = own_forge(FORGE_A, &["env:GH_TOKEN"]);
        let (got, _) = tokio::time::timeout(
            Duration::from_secs(5),
            run_own(&mut fake, &mut own, signed, &stop),
        )
        .await
        .expect("the stop did not end the hung read");
        set.await.unwrap();
        assert_eq!(got, ConfiguredOutcome::Stopped);
        assert_eq!(own.asked, [FORGE_A]);
        assert!(fake.launched.is_empty());
        assert!(
            started.elapsed() <= 2 * LAUNCH_STOP_POLL,
            "{:?}",
            started.elapsed()
        );
    }

    struct NeverRead;

    impl crate::keys::WrappedRead for NeverRead {
        async fn read_wrapped(
            &self,
            _: &str,
            _: &str,
        ) -> Result<maknae_vault::WrappedSecret, maknae_vault::VaultError> {
            panic!("the Agent Daemon read a person's forge login")
        }
    }

    #[tokio::test]
    async fn the_agent_daemon_never_places_an_own_credential() {
        maknae_crypto::init().unwrap();
        let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
        let mut keys = crate::keys::AgentKeys::new(
            std::sync::Arc::new(NeverRead),
            maknae_config::AgentProvider {
                provider: "openai".into(),
                model: "gpt-5.6-luna".into(),
                key_subpath: "openai/main".into(),
                key_field: "api_key".into(),
                context_tokens: 128_000,
                output_tokens: None,
            },
            "maknae-kv".into(),
            "maknae/agents".into(),
            maknae_config::AgentId::parse("hobi").unwrap(),
            recipient.public_key().clone(),
        );
        let stop = AtomicBool::new(false);
        let mut fake = exits();
        let signed = own_forge(FORGE_A, &["env:GH_TOKEN"]);
        let (got, diagnostics) = run_own(&mut fake, &mut keys, signed, &stop).await;
        assert_eq!(got, ConfiguredOutcome::NotAvailable);
        assert!(fake.launched.is_empty());
        assert_eq!(
            diagnostics,
            [format!(
                "maknae: the forge login for {FORGE_A} could not be read"
            )]
        );
    }

    #[tokio::test]
    async fn a_class_only_permit_places_nothing() {
        let stop = AtomicBool::new(false);
        let mut fake = exits();
        let mut own = OwnFake::knowing(LOGINS);
        let mut signed = own_forge(FORGE_A, &["env:GH_TOKEN"]);
        signed
            .params
            .remove(maknae_proto::launch::CREDENTIAL_SOURCE);
        let (got, diagnostics) = run_own(&mut fake, &mut own, signed, &stop).await;
        assert_eq!(got, status_only(INVOCATION, 0));
        assert!(diagnostics.is_empty());
        assert!(own.asked.is_empty());
        assert_eq!(
            fake.placed,
            [Placed {
                slots: vec![],
                masked: vec![],
                skipped: 0,
            }]
        );
    }

    #[tokio::test]
    async fn a_stop_during_the_token_read_launches_nothing() {
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let mut fake = exits();
        let mut own = OwnFake {
            stop: Some(std::sync::Arc::clone(&stop)),
            ..OwnFake::knowing(LOGINS)
        };
        let signed = own_forge(FORGE_A, &["env:GH_TOKEN"]);
        let (got, _) = run_own(&mut fake, &mut own, signed, &stop).await;
        assert_eq!(got, ConfiguredOutcome::Stopped);
        assert_eq!(own.asked, [FORGE_A]);
        assert!(fake.launched.is_empty());
        assert_eq!(fake.stop_alls, 0);
    }

    #[test]
    fn launch_inputs_debug_never_prints_their_bytes() {
        let inputs = LaunchInputs {
            stdin: Some(Zeroizing::new(b"sentinel-771-stdin".to_vec())),
            files: vec![("body".into(), Zeroizing::new(b"sentinel-771-file".to_vec()))],
        };
        let d = format!("{inputs:?}");
        assert!(!d.contains("sentinel-771"), "{d}");
        assert_eq!(
            d,
            r#"LaunchInputs { stdin: Some("<18 bytes>"), files: ["body: <17 bytes>"] }"#
        );
    }
}
