//! Wiring, and one decision worth naming: this service does NOT wait for
//! `iam-db` to be reachable before reporting ready.
//!
//! **THAT SENTENCE WAS FALSE UNTIL `dial` v0.2.0, and the pin move is what made
//! it true.** The twin's own boot is gated — probe, migrate, then listen (D69) —
//! so a `-db` that is not ready has no DNS endpoint behind the headless Service;
//! `yadgar_dial::connect` returned `BalanceError::Dns` for that — CoreDNS
//! answers NXDOMAIN for a headless Service with no ready endpoint, and
//! `connect_with` propagated the resolver's error before it ever reached the
//! empty-answer branch — and the `?` on the dial below turned it into a failed
//! boot. So the cascading outage this
//! paragraph exists to reject is exactly what a `iam-db` that had not finished
//! migrating produced. ADR-0532 made the boot dial lazy: the name is seeded into
//! the balancer and dialled until an address answers, `connect` returns a
//! channel, and the failure moves to the request — which is what the rest of
//! this paragraph always assumed. Blocking this service's startup on the twin
//! would turn one module's slow migration into a cascading outage across
//! everything that depends on it, and under D68 a pod stuck in startup is one
//! the autoscaler cannot help. Failing a request with UNAVAILABLE is
//! recoverable; refusing to start is not.
//!
//! **WHAT IT COSTS, stated rather than left to be found.** The readiness probe
//! is a `tcpSocket` on the gRPC port, so this pod reports Ready as soon as it is
//! listening. With `iam-db` absent that is a pod that is Ready and answers
//! UNAVAILABLE to everything touching a credential or an encrypted
//! personal-data field — which is every RPC this service serves, so the cost of
//! the ruling above is total here too. The probe is deliberately NOT changed to
//! gate on the upstream, and the reason is D69's own scope rather than a
//! preference. **D69's boot-failure rule is about a capability of an engine the
//! module OWNS** — it is why the sequence it names is probe, migrate, then
//! listen, and why the twin is where that sequence lives. This service owns no
//! engine and has nothing to migrate, so the only thing it COULD gate on is an
//! RPC asking the twin whether the twin is up. That is inference by proxy, which
//! D69's first rule refuses by name, and a readiness built on it is the cascade
//! this paragraph rejects, moved one layer up.
//!
//! **The discriminator that generalises is whether a RESTART could change the
//! outcome.** A CA bundle that is unreadable, a client certificate that is not
//! mounted, a host that is not a URI authority: a permanent gap, identical after
//! a restart, so fail boot. An upstream that has not appeared yet: transient,
//! and a restart only costs backoff, so dial lazily and fail the request.
//!
//! What makes the absent state visible instead is `yadgar_dial`'s refresh loop,
//! which logs at ERROR on every tick while a host has NEVER resolved —
//! distinctly from the warning a blip gets. **That line reaches `kubectl logs`
//! and nothing else today**: `dial` exports no metric for the never-resolved
//! state, no chart here ships a `PrometheusRule`, and nothing shipping logs off
//! the node. So the signal exists and is not yet alertable, which is the part of
//! the crash loop this change genuinely removes.
//!
//! The crypto keys are a different story: they are NOT optional and their
//! absence DOES block startup. A service that started without them would boot
//! successfully and then fail every request touching a credential or a personal
//! data field (D72) — a failure mode that looks like a healthy pod until traffic
//! hits it. Failing fast at boot turns that into a CrashLoopBackOff, which is
//! legible, instead of a pod that passes its readiness probe and is wrong.
//!
//! **The TRANSPORT to `iam-db` follows the crypto keys' rule, not the twin's.**
//! Whether `iam-db` is REACHABLE is an outage and degrades a request; whether the
//! CA bundle it is verified against is usable is a deployment mistake, and D69
//! fails boot on those. A bundle that is missing, undecodable or empty therefore
//! stops the process, because the only other thing to do with it is connect in
//! cleartext — and this connection carries every password verification and every
//! encrypted personal-data field in the system.
//!
//! **The transport this service LISTENS on follows the same rule, in the other
//! direction**, and is decided FIRST — before the keys, before the dial. A
//! certificate that is missing, unreadable, undecodable, or paired with a key
//! belonging to something else stops the process rather than binding a plaintext
//! listener. That downgrade is the one failure an operator who asked for
//! encryption cannot see: the pod is Running, the readiness probe passes, and
//! every caller is in the clear.
//!
//! Neither transport has a default (ADR-0845): each switch is written `1` or
//! `0`, and the listener's client-authentication mode is written `off`,
//! `optional` or `required` (ADR-0854, B-U5). An absent value refuses the boot.
//!
//! **AND BOTH ARE READ EXACTLY ONCE, HERE.** tonic cannot swap a running
//! listener's certificate, so a pod serves its day-0 leaf until it restarts —
//! which is why [`yadgar_iam::rotate`] watches the files this function opened
//! and ends the serve when they change. That is the only mechanism by which
//! this process ever picks up a renewed certificate — and it works only because
//! [`yadgar_lifecycle::shutdown`] hears the signal Kubernetes actually sends.
//! This binary listened for SIGINT alone, which kubelet never sends, so the
//! drain was reached on no rollout at all.

use std::net::SocketAddr;

use tonic::transport::Server;
use yadgar_lifecycle::{drain_within, shutdown, Drain, DRAIN_BUDGET};

use yadgar_iam::boot;
use yadgar_iam::crypto::Keys;
use yadgar_iam::key_identity;
use yadgar_iam::pb::yadgar::iam::v1::iam_service_server::IamServiceServer;
use yadgar_iam::rotate;
use yadgar_iam::serve;
use yadgar_iam::service::{Iam, IamDb};

/// The process entry point: run the service, and print a refusal as its
/// SENTENCE.
///
/// **NOT `main() -> Result`** (ledger 1258). Rust prints a `main` that
/// returns `Err` with DEBUG, so a bare `?` on a typed error — `Keys::from_env`
/// is the first one `run` can reach — arrived as its variant name,
/// `Unconfigured`, and a refusal already converted to its sentence arrived as
/// a quoted, escaped string: `Error: "LISTEN is not a host:port address: …"`.
/// ADR-0569 asks a refusal to name the knob and where it is set; an operator
/// reading a crash loop must get that as plain text. `tests/boot_message.rs`
/// runs the binary and holds it.
///
/// The exit status is unchanged: an `Err` from `main` exited 1, and so does
/// `ExitCode::FAILURE`. A drain — after a signal or a rotation — still
/// returns `Ok(())` and exits 0, which `tests/exit_chain.rs` holds (ledger
/// 748). A key-identity `Mismatch` (ADR-0764) is the one path that exits
/// non-zero without the boot itself having refused anything; `into_exit` is
/// where that verdict is decided, and nothing here changes it.
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match yadgar_iam::key_identity::rotate::dispatch(std::env::args(), run()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    boot::logging();

    let (listen_tls, server) = boot::listener()?;

    // Fails boot loudly if the keys are absent or unreadable — deliberately
    // before the listener binds. See the module doc above for why this one
    // dependency is NOT allowed to degrade gracefully the way iam-db is.
    let keys = std::sync::Arc::new(Keys::from_env()?);
    tracing::info!("crypto keys loaded; names are encrypted at rest (D72)");

    // WHICH key set those are, as the opaque bytes `iamdb.v1`'s key-identity arm
    // stores and compares (ADR-0764, ADR-0765). The check SHARES `keys` with
    // `Iam` below, because the adoption proof decrypts stored rows with them
    // (ADR-1085). BOOT IS GATED ON NONE OF IT beyond the required mode: this is
    // a local computation over material already loaded, and the round trip that
    // uses it happens in a task after the listener binds.
    let identity = key_identity::Identity::of(keys.clone(), boot::key_identity_adopt()?);

    let (db, ceiling, db_tls) = boot::iam_db().await?;

    let (config, schedule) = boot::rotation()?;

    boot::metrics()?;

    let (watch_inputs, invalidator, enrolment) =
        broker_and_watch(listen_tls.as_ref(), db_tls.as_ref(), &config).await?;

    let floors = boot::response_floors()?;
    let lifetime = boot::credential_lifetime()?;
    let admin_from_team = boot::admin_from_team()?;
    yadgar_iam::relay::spawn(
        boot::relay_settings()?,
        db.clone(),
        ceiling,
        invalidator.clone(),
    );

    let addr: SocketAddr = boot::env_required("LISTEN")?
        .parse()
        .map_err(|e| format!("LISTEN is not a host:port address: {e}"))?;

    // THE CHECK RUNS AFTER BOOT, and the channel it uses is the SAME lazy one
    // every RPC uses — a clone, not a second dial.
    //
    // INGREDIENTS AND NOT A FUTURE, deliberately. A `key_check` future built
    // here could be dropped and replaced with `std::future::pending()` at the
    // call site below: that compiles, passes the suite and passes clippy, and
    // nothing in this file is reachable from a test. `key_identity::Check` has
    // no such mutation, because the future is built inside the library where
    // `until_stopped_with`'s own test reddens.
    let key_check = key_identity::Check::new(
        db.clone(),
        ceiling,
        identity,
        key_identity::Retry::standard(),
    );

    serve_and_drain(
        server,
        addr,
        Iam::new(
            keys,
            IamDb::new(db, ceiling),
            invalidator,
            floors,
            enrolment,
            lifetime,
            admin_from_team,
        ),
        listen_tls.as_ref(),
        watch_inputs,
        schedule,
        key_check,
    )
    .await
}

/// The broker hop and the watch set, in the order `run` always built them:
/// the broker credential, its transport, the enrolment settings, the watch set
/// assembled from all of it, the exporter-backed gauge, and last the connection
/// to the broker.
///
/// SPLIT OUT OF [`run`] (ledger 1498) to keep that function under ADR-0635's
/// 120-line ceiling. It is a straight lift of that block: no read, no error and
/// no ordering moved, and the one `await` is the `Invalidator::connect` that
/// was already the last thing the block did. `enrolment` is handed back because
/// `Iam::new` takes it after the watch set has borrowed it. The caller must have
/// run `boot::metrics()` first: the gauge exported here needs the recorder.
async fn broker_and_watch(
    listen_tls: Option<&serve::ServerTls>,
    db_tls: Option<&yadgar_iam::upstream::UpstreamTls>,
    config: &rotate::Configuration,
) -> Result<
    (
        rotate::Inputs,
        yadgar_iam::invalidate::Invalidator,
        Option<yadgar_iam::service::EnrolmentConfig>,
    ),
    Box<dyn std::error::Error>,
> {
    // THE CREDENTIAL IS READ BEFORE THE CONNECTION IS ATTEMPTED, and its absence
    // is the one thing here that DOES gate startup. The distinction is the same
    // one D69 draws everywhere else: an unreachable broker is an outage of one
    // component, and a deployment that named a credential it cannot produce is a
    // mistake somebody made. Connecting anonymously at that point would be the
    // silent fall back to an unauthenticated broker this exists to stop, and it
    // would look exactly like success.
    //
    // NOT `required` IN THE CHART EITHER: unset means the broker asks for no
    // password, which is what every deployment of this was until ledger 518 and
    // is what lets this image roll before the broker's authorization block does.
    //
    // THE DECISION ITSELF LIVES IN `boot`, not here, because nothing in a binary
    // entry point is reachable from a test — and the outcome of getting this
    // wrong is either a refusal or an anonymous connection that looks healthy.
    // See [`yadgar_iam::boot::nats_credentials`] for the four half-configured
    // states it refuses.
    let nats_credentials = boot::nats_credentials(|key| std::env::var(key).ok())?;

    // THE BROKER HOP'S TRANSPORT (B-N3, ADR-0852, ADR-0845), from the SAME
    // url `Invalidator::connect` below dials. See `boot::nats_tls`'s own doc
    // for why it is read only once `nats_url` is non-empty.
    let nats_url = std::env::var("NATS_URL").ok().unwrap_or_default(); // ADR-0569-EXCEPTION(ABS): absence means no broker is configured, the same gate `Invalidator::connect` takes below.
    let nats_tls = boot::nats_tls(&nats_url, |key| std::env::var(key).ok())?;

    let enrolment = boot::enrolment();

    // THE WATCH SET, ASSEMBLED FROM THE RESOLVED CONFIGURATION IN ONE PLACE AND
    // BEFORE ANYTHING IT NAMES IS MOVED AWAY (ADR-0523). Every entry is hashed
    // as `watch_set` folds it, and the fold happens INSIDE boot: deferring the
    // first reading to the watcher's first poll would put the rest of boot
    // inside a window where a kubelet swap quietly becomes the baseline, and the
    // real rotation would never be noticed.
    //
    // SIX MATERIALS, THREE OF WHICH ARE NOT TRANSPORT (the broker password
    // and the enrolment CA, token payload; the mounted configuration
    // document, the only one never absent). THE BROKER'S OWN CLIENT LEAF
    // (B-N3, ADR-0885) IS THE SIXTH, folded as a NAMED `Presented::Client`
    // leaf beside `iam-db`'s unnamed one rather than through `UpstreamTls`'s
    // own `Material` impl — see `rotate::watch_set`'s own doc for why the
    // two cannot share that impl. ONE CALL, AND THE SAME ONE A TEST MAKES: deleting a
    // member from `rotate::watch_set`'s list turns `tests/assembly.rs` red.
    let watch_inputs = rotate::watch_set(
        listen_tls,
        db_tls,
        nats_credentials.as_ref(),
        nats_tls.as_ref(),
        enrolment.as_ref(),
        config,
    );

    // AFTER THE EXPORTER, NEVER BEFORE IT: a value recorded while there is no
    // recorder is a value nobody ever sees. This is the half of the rotation work
    // that makes a failure LOUD — if the watcher below dies, this gauge still
    // shows the loaded leaf ageing out.
    watch_inputs.export_not_after();

    let invalidator = yadgar_iam::invalidate::Invalidator::connect(
        Some(nats_url.as_str()).filter(|u| !u.is_empty()), // ADR-0569-EXCEPTION(ABS): absence means invalidation publishing is off (965 census row B2); `Invalidator::connect` warns and keeps serving. The SAME `nats_url` `boot::nats_tls` above read, not a second lookup.
        nats_credentials,
        nats_tls,
    )
    .await;
    Ok((watch_inputs, invalidator, enrolment))
}

/// Serve until a signal, a rotation or the key-identity check ends it, then
/// drain within the budget.
///
/// A SEPARATE FUNCTION AND NOT A `boot` ONE. Everything [`yadgar_iam::boot`]
/// holds is a decision made before the listener binds; this is the process's
/// whole life after it. It stays in the binary because there is nothing here a
/// test could assert that `yadgar-lifecycle`'s own `tests/drain.rs` does not —
/// and the two things that WOULD have been unreachable live in
/// [`yadgar_iam::key_identity::until_stopped_with`] instead. Which of the three
/// arms ended the serve and what the exit code owes it is one; BUILDING the
/// key-identity arm is the other, and it is the one that took a second attempt.
/// That is `rotate::watch_set`'s argument: an arm written inline here could be
/// deleted, and a future built here could be dropped, and the whole suite would
/// still pass either way.
async fn serve_and_drain(
    server: Server,
    addr: SocketAddr,
    iam: Iam,
    listen_tls: Option<&serve::ServerTls>,
    watch_inputs: rotate::Inputs,
    schedule: rotate::Schedule,
    key_check: key_identity::Check,
) -> Result<(), Box<dyn std::error::Error>> {
    // ARMED BEFORE THE SERVER IS SPAWNED, and that ordering is the fix rather
    // than an accident of where the line sits. `yadgar_lifecycle::shutdown`
    // installs both signal handlers when it is CALLED — a SIGTERM arriving between here and
    // the first poll of the future would otherwise take the process's default
    // disposition and kill it outright.
    let signals = shutdown().map_err(|e| {
        format!("the SIGTERM and SIGINT handlers could not be installed: {e}. Refusing to start: a server that cannot hear SIGTERM cannot drain, and Kubernetes ends every pod with one")
    })?;
    // BOUND BEFORE THE LINE IS LOGGED (yaadgaar #1389): see `bind`.
    let listener = bind(addr).await?;
    announce(addr, listen_tls, &watch_inputs, &schedule);

    let (serving, ask_to_stop) = spawn_serving(server, listener, iam);

    // WHAT ENDS THE SERVE, and nothing else does. THREE ARMS NOW, and only one
    // of them makes the exit non-zero — which is why the select lives in the
    // library and this carries its verdict out on a oneshot rather than
    // repeating it here. `signals` is SIGTERM and SIGINT, already armed above;
    // `rotate::watch` resolves ONLY when it has read a change, and never at all
    // when there is nothing to watch; `key_check` resolves ONLY on a definite
    // MISMATCH.
    let (ended_tx, ended_rx) = tokio::sync::oneshot::channel();
    let stop = async move {
        let _ = ended_tx.send(
            key_identity::until_stopped_with(
                signals,
                rotate::watch(watch_inputs, schedule),
                key_check,
            )
            .await,
        );
    };

    let overran = drain_overran(
        drain_within(serving, ask_to_stop, stop, DRAIN_BUDGET).await,
        addr,
    )?;

    // AFTER THE DRAIN AND OUTSIDE [`drain_overran`]'S MATCH, deliberately. A key-identity
    // refusal whose drain also overran must still exit non-zero: putting this
    // inside that `Finished` arm is the one-line mutation that silently returns 0
    // on exactly the pod that most needs to stop. `stop` has completed by the
    // time `drain_within` returns, so the verdict is always there; a lost
    // channel is an ordinary stop rather than an invented refusal.
    //
    // `.to_string()` for the reason `boot` gives five times over: it dates
    // from when `main` returned `Result` and Rust printed a bare `?` here with
    // Debug. `main` prints Display now (ledger 1258), so this stays as the
    // paragraph an operator has to act on.
    ended_rx
        .await
        .unwrap_or(key_identity::Ended::Ordinary)
        .into_exit(overran)
        .map_err(|e| e.to_string())?;

    Ok(())
}

/// Say, once, what this process is listening with and what it is watching.
///
/// SPLIT OUT OF [`serve_and_drain`] (ledger 1439) to keep that function under
/// ADR-0635's 120-line ceiling; it is a log line and nothing else, so it moves
/// no ordering. It is called after the signal handlers are armed and before
/// the server is spawned, exactly where the block it replaced sat.
fn announce(
    addr: SocketAddr,
    listen_tls: Option<&serve::ServerTls>,
    watch_inputs: &rotate::Inputs,
    schedule: &rotate::Schedule,
) {
    // `tls` and `client_auth` (ADR-0854, ledger 1422): the posture must be
    // answerable from the boot log, not inferred from which variables
    // somebody believes they set. Cleartext's mode is always `off`, so the
    // `map_or` fallback below is never a guess.
    tracing::info!(
        %addr,
        tls = listen_tls.is_some(),
        client_auth = %listen_tls.map_or(serve::ClientAuth::Off, |t| t.client_auth()),
        watching = watch_inputs.watched().len(),
        rotation_poll_secs = schedule.poll().as_secs(),
        rotation_splay_max_secs = schedule.splay_max().as_secs(),
        drain_budget_secs = DRAIN_BUDGET.as_secs(),
        "iam listening"
    );
}

/// BOUND BEFORE THE LINE IS LOGGED, so "iam listening" is true when a reader
/// sees it: a client (or a test) that connects the moment it reads the line
/// must not be refused (yaadgaar #1389, the race write#14 fixed). The server
/// task only ACCEPTS on this listener. A bind failure (the address held by
/// another process) is named here, with the wording the server's own error used
/// to carry.
async fn bind(addr: SocketAddr) -> Result<tokio::net::TcpListener, String> {
    tokio::net::TcpListener::bind(addr).await.map_err(|e| {
        format!(
            "the gRPC server on LISTEN={addr} stopped with an error: {}",
            boot::refusal(&e)
        )
    })
}

/// Spawn the gRPC server with a oneshot as its shutdown future, and hand back
/// the task and the sender that asks it to stop.
///
/// SPLIT OUT OF [`serve_and_drain`] (ledger 1439). The caller must already
/// have armed `shutdown()` before calling this: that ordering stays in
/// `serve_and_drain`, where its comment explains it.
fn spawn_serving(
    mut server: Server,
    listener: tokio::net::TcpListener,
    iam: Iam,
) -> (
    tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    tokio::sync::oneshot::Sender<()>,
) {
    // THE SERVER IS SPAWNED WITH A ONESHOT AS ITS SHUTDOWN FUTURE, and the wait
    // happens OUTSIDE it. `drain_within` starts the budget's clock when
    // shutdown is REQUESTED; a `timeout` wrapped round the serving future itself
    // would fix its deadline at boot and end the process 25 seconds later on
    // every boot, having asked nothing to stop. That defect shipped on this
    // branch, and `yadgar-lifecycle`'s own `tests/drain.rs` is what keeps it
    // dead.
    let (ask_to_stop, stop_requested) = tokio::sync::oneshot::channel();
    let serving = tokio::spawn(
        server
            .add_service(IamServiceServer::new(iam))
            // ONE DRAIN PATH, TWO REASONS TO TAKE IT. `serve_with_incoming_shutdown`
            // stops accepting and lets in-flight calls finish, so the rotation
            // exit gets the same drain a signal does rather than a second
            // mechanism beside it.
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                async {
                    let _ = stop_requested.await;
                },
            ),
    );
    (serving, ask_to_stop)
}

/// Turn the drain's outcome into whether it overran, refusing on a serving
/// task that ended with an error.
///
/// SPLIT OUT OF [`serve_and_drain`] (ledger 1439). It decides ONLY the drain's
/// half of the exit: the key-identity verdict is applied by the caller AFTER
/// this returns, never inside the `Finished` arm here — see the caller's
/// comment for why that placement is the point.
fn drain_overran(
    drain: Drain<Result<(), tonic::transport::Error>>,
    addr: SocketAddr,
) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(match drain {
        Drain::Finished(result) => {
            // `refusal` rather than a bare `?` (ledger 733, ledger 740): a
            // `tonic::transport::Error` — what the serving task returns when
            // it never managed to accept at all, LISTEN already held by
            // another socket being the ordinary way — renders its Display as
            // the two words `transport error`. `src/serve.rs`'s own `builder`
            // doc makes the identical point about the same type one call
            // site over. The chain walk is what puts the reason, one level
            // down, in front of the operator instead.
            result.map_err(|e| {
                format!(
                    "the gRPC server on LISTEN={addr} stopped with an error: {}",
                    boot::refusal(&e)
                )
            })?;
            false
        }
        // EXIT 0 ANYWAY. The restart is the point; a drain that overran is worth
        // an error in the log, not a CrashLoopBackOff on top of it.
        Drain::Overran => {
            tracing::error!(
                budget_secs = DRAIN_BUDGET.as_secs(),
                "the drain did not finish within its budget; ending anyway with calls still in \
                 flight. A request blocked this long is the thing to look at"
            );
            true
        }
    })
}
