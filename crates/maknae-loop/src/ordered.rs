//! A configured call the kernel orders (#874): the front end sends `ToolRun`, then, once the kernel
//! asks, its own credentials and the inputs, and reads `RunStarted`, the relayed output and the
//! exit. Its write side stays
//! open until the exit, since the kernel stops a launch whose front end closes. A connection lost
//! after `RunStarted` is re-asked once with `ToolReattach`.
use crate::launch::{place_own_forge, shaped, LaunchInputs, LAUNCH_STOP_POLL};
use crate::own_credentials::OwnCredentials;
use crate::plane::Dial;
use crate::send::{open_run, send_run_inputs, RunOpened};
use maknae_agent::plane::ConfiguredOutcome;
use maknae_config::OutputToModel;
use maknae_io::credential::LaunchCredentials;
use maknae_launch_gate::shape::Shaping;
use maknae_launch_gate::ToolOutput;
use maknae_proto::launch_wire::{decode_frame, frame_len, Framed, LaunchInputsWire, WireExit};
use maknae_proto::run_order::{Release, RunDown, RunOutput};
use maknae_proto::{Bytes, InvocationId, TaskId, ToolCall, Verb};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

/// From the first output frame, the rest through the exit must arrive within this.
pub const RUN_TAIL_WITHIN: Duration = Duration::from_secs(30);

/// One ordered call.
pub(crate) struct OrderedCall {
    pub(crate) call: ToolCall,
    pub(crate) conversation: String,
    pub(crate) inputs: LaunchInputs,
    pub(crate) workspace: Option<std::os::fd::OwnedFd>,
}

fn output_to_model(release: Release) -> OutputToModel {
    match release {
        Release::Output => OutputToModel::Redacted,
        Release::StatusOnly => OutputToModel::StatusOnly,
    }
}

enum Read {
    Ended(Box<ToolOutput>, RunDown),
    Dropped,
    Malformed(String),
}

async fn read_framed<T: Framed, R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<T> {
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(std::io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    r.read_exact(&mut frame[4..]).await?;
    decode_frame::<T>(&frame).map_err(std::io::Error::other)
}

/// The relayed output through `End`, then the exit; the member sends output only once the
/// tool has exited.
async fn read_run<R: AsyncRead + Unpin>(stream: &mut R, tail: Duration) -> Read {
    let mut output = ToolOutput::preallocated();
    let mut by = None;
    loop {
        let read = read_framed::<RunOutput, _>(stream);
        let frame = match by {
            None => read.await,
            Some(by) => match tokio::time::timeout_at(by, read).await {
                Ok(frame) => frame,
                Err(_) => return Read::Dropped,
            },
        };
        let by = *by.get_or_insert_with(|| tokio::time::Instant::now() + tail);
        match frame {
            Ok(RunOutput::Chunk { stream, bytes }) => output.append(stream, &bytes.0),
            Ok(RunOutput::Diagnostic(_)) => {
                return Read::Malformed("a diagnostic frame on the front end's relay".into())
            }
            Ok(RunOutput::End { cut }) => {
                output.cut |= cut;
                return match tokio::time::timeout_at(by, read_framed::<RunDown, _>(stream)).await {
                    Ok(Ok(exit)) => Read::Ended(Box::new(output), exit),
                    Ok(Err(_)) | Err(_) => Read::Dropped,
                };
            }
            Err(_) => return Read::Dropped,
        }
    }
}

async fn stop_requested(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(LAUNCH_STOP_POLL).await;
    }
}

/// `f`, unless `stop` is set first; a stopped `f` is dropped, which closes its connection.
async fn unless_stopped<T>(
    stop: &AtomicBool,
    f: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = stop_requested(stop) => None,
        got = f => Some(got),
    }
}

fn wire_inputs(inputs: LaunchInputs) -> LaunchInputsWire {
    LaunchInputsWire {
        stdin: inputs.stdin.map(Bytes::new),
        files: inputs
            .files
            .into_iter()
            .map(|(path, bytes)| (path, Bytes::new(bytes)))
            .collect(),
    }
}

/// The exit and what the model reads of the output, screened for the front end's own
/// credentials; the member has already masked every value it delivered.
fn outcome(
    invocation: InvocationId,
    output: ToolOutput,
    exit: RunDown,
    shaping: Shaping,
    filter: &maknae_io::filter::ValueFilter,
    diagnostics: &mut Vec<String>,
) -> ConfiguredOutcome {
    match exit {
        RunDown::Exit(WireExit::Code(code)) => {
            let mut output = output;
            let withheld = shaping.release(code, &mut output, filter);
            shaped(invocation, code, output, withheld)
        }
        RunDown::Exit(WireExit::Stopped) => ConfiguredOutcome::Stopped,
        RunDown::Exit(WireExit::NotStarted { code }) | RunDown::NotStarted { code, .. } => {
            diagnostics.push(format!(
                "the launch did not start the tool: {}",
                code.as_str()
            ));
            ConfiguredOutcome::NotStarted(code)
        }
        RunDown::Accepted
        | RunDown::Refused(_)
        | RunDown::Running { .. }
        | RunDown::Held { .. }
        | RunDown::Unknown => {
            diagnostics.push(
                "maknae: the kernel ended a tool run with a frame that is not an exit".into(),
            );
            ConfiguredOutcome::NotAvailable
        }
    }
}

/// An ordered call: nothing is sent once `stop` is set, and a stop at any later point closes the
/// connection, which stops the launch.
pub(crate) async fn run_ordered<D: Dial, O: OwnCredentials>(
    dial: &D,
    own: &mut O,
    cited: Option<TaskId>,
    transport: &maknae_config::TransportConfig,
    ordered: OrderedCall,
    stop: &AtomicBool,
    diagnostics: &mut Vec<String>,
) -> ConfiguredOutcome {
    if stop.load(Ordering::Acquire) {
        return ConfiguredOutcome::Stopped;
    }
    let inputs = wire_inputs(ordered.inputs);
    let verb = Verb::ToolRun {
        call: ordered.call,
        conversation: Some(ordered.conversation),
    };
    let opened = unless_stopped(
        stop,
        open_run(dial.dial(), cited, verb, ordered.workspace, transport),
    )
    .await;
    let asking = match opened {
        None => return ConfiguredOutcome::Stopped,
        Some(Ok(RunOpened::Asked(asking))) => asking,
        Some(Ok(RunOpened::Refused)) => return ConfiguredOutcome::NotAvailable,
        Some(Ok(RunOpened::Started(..))) => {
            diagnostics.push(
                "maknae: the kernel started a tool run without asking for its credentials".into(),
            );
            return ConfiguredOutcome::NotAvailable;
        }
        Some(Err(why)) => {
            diagnostics.push(why);
            return ConfiguredOutcome::NotAvailable;
        }
    };
    let placed = match &asking.own_forge {
        None => Some(Ok(LaunchCredentials::new([0; 16]))),
        Some(forge) if forge.delivery.is_empty() => Some(Err(
            "maknae: the kernel asked for a forge credential with no delivery".to_owned(),
        )),
        Some(forge) => {
            let delivery: Vec<String> = forge.delivery.iter().cloned().collect();
            let placing = place_own_forge(own, &forge.server, &delivery, InvocationId([0; 16]));
            unless_stopped(stop, placing).await
        }
    };
    let credentials = match placed {
        None => return ConfiguredOutcome::Stopped,
        Some(Ok(credentials)) => credentials,
        Some(Err(why)) => {
            diagnostics.push(why);
            return ConfiguredOutcome::NotAvailable;
        }
    };
    let filter = match credentials.value_filter() {
        Ok(filter) => filter,
        Err(e) => {
            diagnostics.push(format!(
                "maknae: the tool run's credentials cannot be screened: {e}"
            ));
            return ConfiguredOutcome::NotAvailable;
        }
    };
    let sent = unless_stopped(
        stop,
        send_run_inputs(asking, &credentials, &inputs, transport),
    )
    .await;
    drop(inputs);
    let (mut stream, invocation, mut release) = match sent {
        None => return ConfiguredOutcome::Stopped,
        Some(Ok(RunOpened::Started(stream, invocation, release))) => (stream, invocation, release),
        Some(Ok(RunOpened::Refused)) => return ConfiguredOutcome::NotAvailable,
        Some(Ok(RunOpened::Asked(..))) => {
            diagnostics.push("maknae: the kernel asked for a tool run's credentials twice".into());
            return ConfiguredOutcome::NotAvailable;
        }
        Some(Err(why)) => {
            diagnostics.push(why);
            return ConfiguredOutcome::NotAvailable;
        }
    };
    let mut reattached = false;
    loop {
        let read = unless_stopped(stop, read_run(&mut stream, RUN_TAIL_WITHIN)).await;
        match read {
            None => return ConfiguredOutcome::Stopped,
            Some(Read::Ended(output, exit)) => {
                let to = output_to_model(release);
                let shaping = Shaping::for_output(&credentials, &filter, Some(to));
                if shaping == Shaping::Unscreenable {
                    diagnostics.push(
                        "maknae: a delivered credential is too short to screen for; the tool's output is withheld"
                            .into(),
                    );
                }
                return outcome(invocation, *output, exit, shaping, &filter, diagnostics);
            }
            Some(Read::Malformed(why)) => {
                diagnostics.push(format!("maknae: the tool run's relay: {why}"));
                return ConfiguredOutcome::NotAvailable;
            }
            Some(Read::Dropped) if reattached => {
                diagnostics.push(
                    "maknae: the kernel connection was lost again after the tool run was reattached"
                        .into(),
                );
                return ConfiguredOutcome::NotAvailable;
            }
            Some(Read::Dropped) => {}
        }
        drop(stream);
        reattached = true;
        let verb = Verb::ToolReattach { invocation };
        let again = unless_stopped(stop, open_run(dial.dial(), cited, verb, None, transport)).await;
        stream = match again {
            None => return ConfiguredOutcome::Stopped,
            Some(Ok(RunOpened::Started(stream, again, reattached))) if again == invocation => {
                if reattached == Release::StatusOnly {
                    release = Release::StatusOnly;
                }
                stream
            }
            Some(Ok(RunOpened::Started(..))) => {
                diagnostics.push("maknae: the kernel reattached another tool run".into());
                return ConfiguredOutcome::NotAvailable;
            }
            Some(Ok(RunOpened::Asked(..))) => {
                diagnostics.push("maknae: the kernel asked a reattach for credentials".into());
                return ConfiguredOutcome::NotAvailable;
            }
            Some(Ok(RunOpened::Refused)) => return ConfiguredOutcome::NotAvailable,
            Some(Err(why)) => {
                diagnostics.push(why);
                return ConfiguredOutcome::NotAvailable;
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::own_credentials::OwnCredentialError;
    use maknae_io::MaknaeSecret;
    use maknae_proto::launch_wire::{encode_frame, LaunchRefusalCode, OutputStream};
    use maknae_proto::run_order::OwnForge;
    use maknae_proto::{FrameCaps, FrameClass, Payload, Request, RespResult, Response};
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncWriteExt, DuplexStream};

    type Serve = Box<dyn FnOnce(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

    fn serve<F, Fut>(f: F) -> Serve
    where
        F: FnOnce(DuplexStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Box::new(move |s| Box::pin(f(s)))
    }

    #[derive(Default)]
    struct Kernel {
        serves: Mutex<VecDeque<Serve>>,
        dials: std::sync::atomic::AtomicUsize,
        serving: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    }

    impl Kernel {
        fn serving(serves: Vec<Serve>) -> Kernel {
            Kernel {
                serves: Mutex::new(serves.into()),
                ..Kernel::default()
            }
        }

        fn dials(&self) -> usize {
            self.dials.load(Ordering::SeqCst)
        }

        async fn finish(&self) {
            let serving = std::mem::take(&mut *self.serving.lock().unwrap());
            for s in serving {
                s.await.unwrap();
            }
        }
    }

    impl Dial for Kernel {
        type Stream = DuplexStream;
        fn dial(
            &self,
        ) -> impl Future<Output = Result<DuplexStream, maknae_vault::VaultError>> + Send {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let (client, server) = tokio::io::duplex(1 << 16);
            if let Some(serve) = self.serves.lock().unwrap().pop_front() {
                self.serving
                    .lock()
                    .unwrap()
                    .push(tokio::spawn(serve(server)));
            }
            std::future::ready(Ok(client))
        }
    }

    const INVOCATION: InvocationId = InvocationId([0x87; 16]);

    fn caps() -> FrameCaps {
        FrameCaps {
            control: 1 << 20,
            attempt: 1 << 20,
            prompt: 1 << 20,
            launch_input: maknae_proto::launch::LAUNCH_FRAME_MAX,
        }
    }

    async fn request(s: &mut DuplexStream) -> (FrameClass, Request) {
        let (class, body) = maknae_proto::read_frame_zeroizing(s, &caps())
            .await
            .unwrap();
        (class, maknae_proto::decode_request(&body).unwrap())
    }

    /// The `ToolRun` request, asked for no credentials, then its credentials and its inputs.
    async fn tool_run(s: &mut DuplexStream) -> (Request, LaunchCredentials, LaunchInputsWire) {
        tool_run_asking(s, None).await
    }

    async fn tool_run_asking(
        s: &mut DuplexStream,
        own_forge: Option<OwnForge>,
    ) -> (Request, LaunchCredentials, LaunchInputsWire) {
        let (class, request) = request(s).await;
        assert_eq!(class, FrameClass::Prompt);
        let asked = Payload::RunCredentials { own_forge };
        answer(s, FrameClass::Prompt, RespResult::Ok(asked)).await;
        let credentials = maknae_launch_gate::credential_frame::read_credentials(s)
            .await
            .unwrap();
        let body = maknae_proto::read_frame_of_class(s, FrameClass::LaunchInput, &caps())
            .await
            .unwrap();
        let inputs = ciborium::from_reader(&body[..]).unwrap();
        (request, credentials, inputs)
    }

    async fn answer(s: &mut DuplexStream, class: FrameClass, result: RespResult) {
        let body = maknae_proto::encode_response(&Response::new(
            maknae_proto::PROTOCOL_VERSION,
            result,
            None,
        ))
        .unwrap();
        maknae_proto::write_frame(s, class, &body).await.unwrap();
    }

    async fn started(s: &mut DuplexStream, class: FrameClass) {
        started_as(s, class, Release::Output).await;
    }

    async fn started_as(s: &mut DuplexStream, class: FrameClass, release: Release) {
        let started = Payload::RunStarted {
            invocation: INVOCATION,
            release,
        };
        answer(s, class, RespResult::Ok(started)).await;
    }

    async fn framed<T: Framed>(s: &mut DuplexStream, v: &T) {
        s.write_all(&encode_frame(v).unwrap()).await.unwrap();
    }

    fn chunk(stream: OutputStream, text: &[u8]) -> RunOutput {
        RunOutput::Chunk {
            stream,
            bytes: Bytes::new(Zeroizing::new(text.to_vec())),
        }
    }

    async fn output_and_exit(s: &mut DuplexStream, exit: RunDown) {
        framed(s, &chunk(OutputStream::Stdout, b"sentinel-874-out")).await;
        framed(s, &chunk(OutputStream::Stderr, b"sentinel-874-err")).await;
        framed(s, &RunOutput::End { cut: false }).await;
        framed(s, &exit).await;
    }

    /// Whether the front end has closed its write side: a read that is not ready reads `false`.
    async fn closed(s: &mut DuplexStream) -> bool {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let mut sink = [0u8; 8];
        matches!(
            tokio::time::timeout(Duration::ZERO, s.read(&mut sink)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    fn call() -> OrderedCall {
        OrderedCall {
            call: ToolCall {
                entry: "sentinel-874-entry".into(),
                program: Some("cargo".into()),
                shape: maknae_proto::tool::ARGV_SHAPE.into(),
                slots: Default::default(),
            },
            conversation: "sentinel-874-conversation".into(),
            inputs: LaunchInputs {
                stdin: Some(Zeroizing::new(b"sentinel-874-stdin".to_vec())),
                files: Vec::new(),
            },
            workspace: None,
        }
    }

    async fn run(kernel: &Kernel, ordered: OrderedCall) -> (ConfiguredOutcome, Vec<String>) {
        run_owning(
            kernel,
            ordered,
            &mut crate::own_credentials::NoOwnCredentials,
        )
        .await
    }

    async fn run_owning<O: OwnCredentials>(
        kernel: &Kernel,
        ordered: OrderedCall,
        own: &mut O,
    ) -> (ConfiguredOutcome, Vec<String>) {
        let stop = AtomicBool::new(false);
        let mut diagnostics = Vec::new();
        let transport = maknae_config::transport_from_section(None).unwrap();
        let cited = Some(TaskId([0x74; 16]));
        let got = tokio::time::timeout(
            Duration::from_secs(10),
            run_ordered(
                kernel,
                own,
                cited,
                &transport,
                ordered,
                &stop,
                &mut diagnostics,
            ),
        )
        .await
        .expect("the run answers");
        (got, diagnostics)
    }

    fn released(got: &ConfiguredOutcome) -> Option<String> {
        match got {
            ConfiguredOutcome::Exited { released, .. } => {
                released.as_ref().map(|r| r.as_str().to_owned())
            }
            other => panic!("not an exit: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_tool_run_sends_its_call_credentials_and_inputs_and_releases_the_exit() {
        let seen = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&seen);
        let kernel = Kernel::serving(vec![serve(move |mut s: DuplexStream| async move {
            let (request, credentials, inputs) = tool_run(&mut s).await;
            started(&mut s, FrameClass::Prompt).await;
            framed(&mut s, &chunk(OutputStream::Stdout, b"sentinel-874-out")).await;
            let open = !closed(&mut s).await;
            framed(&mut s, &RunOutput::End { cut: false }).await;
            framed(&mut s, &RunDown::Exit(WireExit::Code(3))).await;
            *kept.lock().unwrap() = Some((request, credentials, inputs, open));
        })]);
        let (got, diagnostics) = run(&kernel, call()).await;
        kernel.finish().await;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let ConfiguredOutcome::Exited { code, ref meta, .. } = got else {
            panic!("{got:?}");
        };
        assert_eq!((code, meta.invocation), (3, INVOCATION));
        assert_eq!(meta.withheld, maknae_proto::Withheld::None);
        assert!(
            released(&got).unwrap().contains("sentinel-874-out"),
            "{got:?}"
        );
        let (request, credentials, inputs, open) = seen.lock().unwrap().take().unwrap();
        assert!(open, "the front end closed its write side before the exit");
        assert_eq!(request.task, Some(TaskId([0x74; 16])));
        let maknae_proto::Verb::ToolRun { call, conversation } = request.verb else {
            panic!("{:?}", request.verb);
        };
        assert_eq!(call.entry, "sentinel-874-entry");
        assert_eq!(conversation.as_deref(), Some("sentinel-874-conversation"));
        assert!(!credentials.carries_identity());
        assert_eq!(credentials.slots().count(), 0);
        assert_eq!(
            inputs.stdin.map(|b| b.0.to_vec()),
            Some(b"sentinel-874-stdin".to_vec())
        );
        assert_eq!(kernel.dials(), 1);
    }

    #[tokio::test]
    async fn a_run_the_kernel_starts_status_only_releases_no_output_it_is_sent() {
        for reattach in [false, true] {
            let kernel = Kernel::serving(if reattach {
                vec![
                    serve(|mut s: DuplexStream| async move {
                        tool_run(&mut s).await;
                        started_as(&mut s, FrameClass::Prompt, Release::StatusOnly).await;
                    }),
                    serve(|mut s: DuplexStream| async move {
                        request(&mut s).await;
                        started_as(&mut s, FrameClass::Control, Release::Output).await;
                        output_and_exit(&mut s, RunDown::Exit(WireExit::Code(0))).await;
                    }),
                ]
            } else {
                vec![serve(|mut s: DuplexStream| async move {
                    tool_run(&mut s).await;
                    started_as(&mut s, FrameClass::Prompt, Release::StatusOnly).await;
                    output_and_exit(&mut s, RunDown::Exit(WireExit::Code(0))).await;
                })]
            });
            let (got, _) = run(&kernel, call()).await;
            kernel.finish().await;
            assert_eq!(released(&got), None, "reattached: {reattach}");
            let ConfiguredOutcome::Exited { meta, .. } = got else {
                unreachable!()
            };
            assert_eq!(meta.withheld, maknae_proto::Withheld::StatusOnly);
        }
    }

    #[tokio::test]
    async fn a_refused_run_is_not_available_and_never_reattached() {
        let kernel = Kernel::serving(vec![serve(|mut s: DuplexStream| async move {
            tool_run(&mut s).await;
            let refused = maknae_proto::ProtoError {
                code: maknae_proto::ProtoErrCode::Unauthorized,
                message: "not authorized".into(),
            };
            answer(&mut s, FrameClass::Prompt, RespResult::Err(refused)).await;
        })]);
        let (got, diagnostics) = run(&kernel, call()).await;
        kernel.finish().await;
        assert!(matches!(got, ConfiguredOutcome::NotAvailable), "{got:?}");
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(kernel.dials(), 1);
    }

    #[tokio::test]
    async fn a_connection_lost_after_run_started_is_reattached_once() {
        let reattach = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&reattach);
        let kernel = Kernel::serving(vec![
            serve(|mut s: DuplexStream| async move {
                tool_run(&mut s).await;
                started(&mut s, FrameClass::Prompt).await;
                framed(&mut s, &chunk(OutputStream::Stdout, b"sentinel-874-lost")).await;
            }),
            serve(move |mut s: DuplexStream| async move {
                let (class, request) = request(&mut s).await;
                *kept.lock().unwrap() = Some((class, request));
                started(&mut s, FrameClass::Control).await;
                output_and_exit(&mut s, RunDown::Exit(WireExit::Code(0))).await;
            }),
        ]);
        let (got, diagnostics) = run(&kernel, call()).await;
        kernel.finish().await;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let text = released(&got).unwrap();
        assert!(text.contains("sentinel-874-out"), "{text}");
        assert!(!text.contains("sentinel-874-lost"), "{text}");
        let (class, request) = reattach.lock().unwrap().take().unwrap();
        assert_eq!(class, FrameClass::Control);
        assert_eq!(request.task, Some(TaskId([0x74; 16])));
        assert_eq!(
            request.verb,
            maknae_proto::Verb::ToolReattach {
                invocation: INVOCATION
            }
        );
        assert_eq!(kernel.dials(), 2);
    }

    #[tokio::test]
    async fn a_reattach_lost_again_is_not_available_and_not_tried_a_third_time() {
        let kernel = Kernel::serving(vec![
            serve(|mut s: DuplexStream| async move {
                tool_run(&mut s).await;
                started(&mut s, FrameClass::Prompt).await;
            }),
            serve(|mut s: DuplexStream| async move {
                request(&mut s).await;
                started(&mut s, FrameClass::Control).await;
            }),
        ]);
        let (got, diagnostics) = run(&kernel, call()).await;
        kernel.finish().await;
        assert!(matches!(got, ConfiguredOutcome::NotAvailable), "{got:?}");
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(kernel.dials(), 2);
    }

    const FORGE: &str = "sentinel-874.forge";

    /// The person's forge logins; each server it is asked for is recorded.
    struct Logins {
        token: &'static str,
        asked: Vec<String>,
    }

    impl OwnCredentials for Logins {
        async fn forge_token(&mut self, server: &str) -> Result<MaknaeSecret, OwnCredentialError> {
            self.asked.push(server.to_owned());
            match server == FORGE {
                true => Ok(MaknaeSecret::new(Zeroizing::new(self.token.to_owned())).unwrap()),
                false => Err(OwnCredentialError::NoLogin {
                    server: server.to_owned(),
                    path: format!("maknae-kv/maknae/users/alice/forges/{server}"),
                }),
            }
        }
    }

    fn own_forge(server: &str) -> OwnForge {
        OwnForge {
            server: server.into(),
            delivery: ["env:GH_TOKEN", "git-credential-file"]
                .map(String::from)
                .into(),
        }
    }

    #[tokio::test]
    async fn the_front_end_sends_its_own_forge_token_in_each_slot_the_kernel_asks_for() {
        let seen = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&seen);
        let kernel = Kernel::serving(vec![serve(move |mut s: DuplexStream| async move {
            let (_, credentials, _) = tool_run_asking(&mut s, Some(own_forge(FORGE))).await;
            *kept.lock().unwrap() = Some(credentials);
            started(&mut s, FrameClass::Prompt).await;
            framed(
                &mut s,
                &chunk(OutputStream::Stdout, b"[sentinel-874-own-token]"),
            )
            .await;
            framed(&mut s, &RunOutput::End { cut: false }).await;
            framed(&mut s, &RunDown::Exit(WireExit::Code(0))).await;
        })]);
        let mut logins = Logins {
            token: "sentinel-874-own-token",
            asked: Vec::new(),
        };
        let (got, diagnostics) = run_owning(&kernel, call(), &mut logins).await;
        kernel.finish().await;
        assert_eq!(logins.asked, [FORGE]);
        let credentials = seen.lock().unwrap().take().unwrap();
        assert!(!credentials.carries_identity());
        let slots: Vec<String> = credentials.slots().map(|s| format!("{s:?}")).collect();
        assert_eq!(slots.len(), 2, "{slots:?}");
        let mut probe = Zeroizing::new(b"sentinel-874-own-token".to_vec());
        credentials
            .value_filter()
            .unwrap()
            .mask_in_place(&mut probe);
        assert_ne!(
            &probe[..],
            b"sentinel-874-own-token",
            "the token is in the frame"
        );
        let ConfiguredOutcome::Exited { released, meta, .. } = &got else {
            panic!("{got:?} {diagnostics:?}");
        };
        assert_eq!(released, &None);
        assert!(
            matches!(&meta.withheld, maknae_proto::Withheld::Credential(slots) if !slots.is_empty()),
            "{meta:?}"
        );
    }

    #[tokio::test]
    async fn a_forge_the_front_end_has_no_login_for_sends_nothing_and_is_not_available() {
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let kernel = Kernel::serving(vec![serve(move |mut s: DuplexStream| async move {
            request(&mut s).await;
            let asked = Payload::RunCredentials {
                own_forge: Some(own_forge("sentinel-874-other.forge")),
            };
            answer(&mut s, FrameClass::Prompt, RespResult::Ok(asked)).await;
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest).await;
            let _ = closed_tx.send(rest.is_empty());
        })]);
        let mut logins = Logins {
            token: "sentinel-874-own-token",
            asked: Vec::new(),
        };
        let (got, diagnostics) = run_owning(&kernel, call(), &mut logins).await;
        kernel.finish().await;
        assert!(matches!(got, ConfiguredOutcome::NotAvailable), "{got:?}");
        assert_eq!(
            diagnostics,
            [
                "maknae: no forge login for sentinel-874-other.forge; store your token at \
              maknae-kv/maknae/users/alice/forges/sentinel-874-other.forge (field token)"
            ]
        );
        assert!(closed_rx.await.unwrap(), "nothing follows the request");
    }

    #[tokio::test]
    async fn a_forge_asked_for_with_no_delivery_reads_no_token_and_is_not_available() {
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let kernel = Kernel::serving(vec![serve(move |mut s: DuplexStream| async move {
            request(&mut s).await;
            let asked = Payload::RunCredentials {
                own_forge: Some(OwnForge {
                    server: FORGE.into(),
                    delivery: Default::default(),
                }),
            };
            answer(&mut s, FrameClass::Prompt, RespResult::Ok(asked)).await;
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest).await;
            let _ = closed_tx.send(rest.is_empty());
        })]);
        let mut logins = Logins {
            token: "sentinel-874-own-token",
            asked: Vec::new(),
        };
        let (got, diagnostics) = run_owning(&kernel, call(), &mut logins).await;
        kernel.finish().await;
        assert!(matches!(got, ConfiguredOutcome::NotAvailable), "{got:?}");
        assert_eq!(
            diagnostics,
            ["maknae: the kernel asked for a forge credential with no delivery"]
        );
        assert!(logins.asked.is_empty(), "{:?}", logins.asked);
        assert!(closed_rx.await.unwrap(), "nothing follows the request");
    }

    #[tokio::test]
    async fn a_token_too_short_to_screen_withholds_the_output() {
        let kernel = Kernel::serving(vec![serve(|mut s: DuplexStream| async move {
            tool_run_asking(&mut s, Some(own_forge(FORGE))).await;
            started(&mut s, FrameClass::Prompt).await;
            output_and_exit(&mut s, RunDown::Exit(WireExit::Code(0))).await;
        })]);
        let mut logins = Logins {
            token: "s874",
            asked: Vec::new(),
        };
        let (got, diagnostics) = run_owning(&kernel, call(), &mut logins).await;
        kernel.finish().await;
        assert_eq!(released(&got), None, "{got:?}");
        assert_eq!(
            diagnostics,
            ["maknae: a delivered credential is too short to screen for; the tool's output is withheld"]
        );
    }

    #[tokio::test]
    async fn a_run_started_without_an_ask_or_asked_twice_is_not_available() {
        let early = serve(|mut s: DuplexStream| async move {
            request(&mut s).await;
            started(&mut s, FrameClass::Prompt).await;
        });
        let twice = serve(|mut s: DuplexStream| async move {
            tool_run(&mut s).await;
            let asked = Payload::RunCredentials { own_forge: None };
            answer(&mut s, FrameClass::Prompt, RespResult::Ok(asked)).await;
        });
        for (serve, want) in [
            (
                early,
                "maknae: the kernel started a tool run without asking for its credentials",
            ),
            (
                twice,
                "maknae: the kernel asked for a tool run's credentials twice",
            ),
        ] {
            let kernel = Kernel::serving(vec![serve]);
            let (got, diagnostics) = run(&kernel, call()).await;
            kernel.finish().await;
            assert!(matches!(got, ConfiguredOutcome::NotAvailable), "{got:?}");
            assert_eq!(diagnostics, [want]);
        }
    }

    #[tokio::test]
    async fn a_diagnostic_on_the_front_ends_relay_is_not_available() {
        let kernel = Kernel::serving(vec![serve(|mut s: DuplexStream| async move {
            tool_run(&mut s).await;
            started(&mut s, FrameClass::Prompt).await;
            let text = maknae_proto::component::ReportText::scrub(b"sentinel-874-cause");
            framed(&mut s, &RunOutput::Diagnostic(text)).await;
        })]);
        let (got, diagnostics) = run(&kernel, call()).await;
        kernel.finish().await;
        assert!(matches!(got, ConfiguredOutcome::NotAvailable), "{got:?}");
        assert_eq!(
            diagnostics,
            ["maknae: the tool run's relay: a diagnostic frame on the front end's relay"]
        );
        assert_eq!(kernel.dials(), 1);
    }

    #[tokio::test]
    async fn a_reattach_that_is_refused_names_another_run_or_fails_is_not_available() {
        let other = InvocationId([0x88; 16]);
        let refused = maknae_proto::ProtoError {
            code: maknae_proto::ProtoErrCode::Unauthorized,
            message: "not authorized".into(),
        };
        let lost = || {
            serve(|mut s: DuplexStream| async move {
                tool_run(&mut s).await;
                started(&mut s, FrameClass::Prompt).await;
            })
        };
        let cases: Vec<(Vec<Serve>, Option<Vec<&str>>)> = vec![
            (
                vec![
                    lost(),
                    serve(move |mut s: DuplexStream| async move {
                        request(&mut s).await;
                        answer(&mut s, FrameClass::Control, RespResult::Err(refused)).await;
                    }),
                ],
                Some(vec![]),
            ),
            (
                vec![
                    lost(),
                    serve(move |mut s: DuplexStream| async move {
                        request(&mut s).await;
                        let started = Payload::RunStarted {
                            invocation: other,
                            release: Release::Output,
                        };
                        answer(&mut s, FrameClass::Control, RespResult::Ok(started)).await;
                    }),
                ],
                Some(vec!["maknae: the kernel reattached another tool run"]),
            ),
            (vec![lost()], None),
        ];
        for (n, (serves, want)) in cases.into_iter().enumerate() {
            let kernel = Kernel::serving(serves);
            let (got, diagnostics) = run(&kernel, call()).await;
            kernel.finish().await;
            assert!(
                matches!(got, ConfiguredOutcome::NotAvailable),
                "{n}: {got:?}"
            );
            assert_eq!(kernel.dials(), 2, "{n}");
            match want {
                Some(want) => assert_eq!(diagnostics, want, "{n}"),
                None => assert_eq!(diagnostics.len(), 1, "{n}: {diagnostics:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_cut_capture_is_released_as_cut() {
        let kernel = Kernel::serving(vec![serve(|mut s: DuplexStream| async move {
            tool_run(&mut s).await;
            started(&mut s, FrameClass::Prompt).await;
            framed(&mut s, &chunk(OutputStream::Stdout, b"sentinel-874-cut")).await;
            framed(&mut s, &RunOutput::End { cut: true }).await;
            framed(&mut s, &RunDown::Exit(WireExit::Code(0))).await;
        })]);
        let (got, _) = run(&kernel, call()).await;
        kernel.finish().await;
        let ConfiguredOutcome::Exited { meta, .. } = got else {
            panic!("{got:?}");
        };
        assert!(meta.cut);
    }

    #[tokio::test]
    async fn a_workspace_the_stream_cannot_delegate_sends_nothing() {
        let kernel = Kernel::default();
        let mut ordered = call();
        ordered.workspace =
            Some(maknae_io::open_directory_for_delegation(&std::env::temp_dir()).unwrap());
        let (got, diagnostics) = run(&kernel, ordered).await;
        assert!(matches!(got, ConfiguredOutcome::NotAvailable), "{got:?}");
        assert_eq!(
            diagnostics,
            ["the workspace descriptor could not be delegated"]
        );
    }

    #[tokio::test]
    async fn a_tool_run_sends_its_input_files() {
        let seen = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&seen);
        let kernel = Kernel::serving(vec![serve(move |mut s: DuplexStream| async move {
            let (_, _, inputs) = tool_run(&mut s).await;
            *kept.lock().unwrap() = Some(inputs);
            started(&mut s, FrameClass::Prompt).await;
            output_and_exit(&mut s, RunDown::Exit(WireExit::Code(0))).await;
        })]);
        let mut ordered = call();
        ordered.inputs.files = vec![(
            "/run/maknae/slots/body".into(),
            Zeroizing::new(b"sentinel-874-file".to_vec()),
        )];
        let (got, _) = run(&kernel, ordered).await;
        kernel.finish().await;
        assert!(matches!(got, ConfiguredOutcome::Exited { .. }), "{got:?}");
        let inputs = seen.lock().unwrap().take().unwrap();
        let files: Vec<_> = inputs
            .files
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.0.to_vec()))
            .collect();
        assert_eq!(
            files,
            [("/run/maknae/slots/body", b"sentinel-874-file".to_vec())]
        );
    }

    #[tokio::test]
    async fn a_stop_mid_run_closes_the_connection_and_reads_stopped() {
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let kernel = Kernel::serving(vec![serve(move |mut s: DuplexStream| async move {
            tool_run(&mut s).await;
            started(&mut s, FrameClass::Prompt).await;
            let _ = started_tx.send(());
            let mut sink = [0u8; 8];
            let eof = matches!(s.read(&mut sink).await, Ok(0) | Err(_));
            let _ = closed_tx.send(eof);
        })]);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let transport = maknae_config::transport_from_section(None).unwrap();
        let running = async {
            let mut diagnostics = Vec::new();
            let own = &mut crate::own_credentials::NoOwnCredentials;
            run_ordered(
                &kernel,
                own,
                None,
                &transport,
                call(),
                &stop,
                &mut diagnostics,
            )
            .await
        };
        let stopping = async {
            started_rx.await.unwrap();
            flag.store(true, Ordering::Release);
        };
        let (got, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(running, stopping)
        })
        .await
        .expect("the stop ends the run");
        assert!(matches!(got, ConfiguredOutcome::Stopped), "{got:?}");
        assert!(
            closed_rx.await.unwrap(),
            "the kernel saw the front end close"
        );
        kernel.finish().await;
        assert_eq!(kernel.dials(), 1);
    }

    #[tokio::test]
    async fn a_run_stopped_before_it_is_sent_dials_nothing() {
        let kernel = Kernel::default();
        let stop = AtomicBool::new(true);
        let transport = maknae_config::transport_from_section(None).unwrap();
        let mut diagnostics = Vec::new();
        let own = &mut crate::own_credentials::NoOwnCredentials;
        let got = run_ordered(
            &kernel,
            own,
            None,
            &transport,
            call(),
            &stop,
            &mut diagnostics,
        )
        .await;
        assert!(matches!(got, ConfiguredOutcome::Stopped), "{got:?}");
        assert_eq!(kernel.dials(), 0);
    }

    #[tokio::test]
    async fn each_exit_maps_to_its_outcome() {
        let cases = [
            (RunDown::Exit(WireExit::Stopped), "Stopped"),
            (
                RunDown::Exit(WireExit::NotStarted {
                    code: LaunchRefusalCode::Runtime,
                }),
                "NotStarted(Runtime)",
            ),
            (
                RunDown::NotStarted {
                    code: LaunchRefusalCode::Confine,
                    step: maknae_proto::run_order::NotStartedStep::Confine,
                },
                "NotStarted(Confine)",
            ),
            (RunDown::Accepted, "NotAvailable"),
            (RunDown::Unknown, "NotAvailable"),
        ];
        for (exit, want) in cases {
            let kernel = Kernel::serving(vec![serve(move |mut s: DuplexStream| async move {
                tool_run(&mut s).await;
                started(&mut s, FrameClass::Prompt).await;
                output_and_exit(&mut s, exit).await;
            })]);
            let (got, _) = run(&kernel, call()).await;
            kernel.finish().await;
            assert_eq!(format!("{got:?}"), want);
        }
    }
}
