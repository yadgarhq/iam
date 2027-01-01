# iam

The identity module's **logic service**: business rules, no store.

Decisions in [`yadgarhq/docs`](https://github.com/yadgarhq/docs): D4 (the twin
split), D23 (client-side balancing), D70 (how the protos get here), D72 (what a
credential is and how it is resolved).

## It holds no store, and that absence is the design

There is no `sqlx` and no `yadgar-store` in this crate's dependency tree. A logic
service reaches its data only over the `-db` API — which is what makes the twin a
**connection concentrator** rather than merely a boundary. N replicas of this
service with embedded pools would multiply connections against an engine with
hard limits (D4).

`proto-contract-design.md` keeps a per-repo check that the binary has no store
SDK in its dependency tree, for exactly this reason.

## What it adds over `iam-db`

Everything a credential store has no business doing itself (D72):

- **Hashing and encryption happen here, never at the store.** Passwords are
  compared against an Argon2id hash; personal data (a username, a display name)
  is AES-GCM encrypted before it crosses into `iam-db`, with a blind index
  computed alongside it for equality lookup. `iam-db` holds ciphertext and
  hashes, and nothing that lets it recover the plaintext on its own.
- **A credential is an opaque bearer token**, random and hashed at rest.
  `ResolveCredential` is the one RPC on the request path — the gateway calls it
  on a cache miss, never per request, because `recall` is the latency-critical
  path (D67, after D25) and every call crosses this boundary.
- **Minting is administrative, not an agent operation.** `IssueCredential`,
  `CreateUser` and the team-membership RPCs are GitOps or CLI surface; an agent
  presents a credential, it never issues one.
- **Only the gateway may call it, on every verb (ADR-0972).** Every RPC reads
  the verified client certificate's common name and admits `gateway-caller`
  alone. Any other name, or none (`tls.clientAuth: "off"`), gets
  `PERMISSION_DENIED` before any `iam-db` call, and increments
  `yadgar_iam_caller_refused_total{caller}`. mTLS proves "one of ours"; the name
  proves "which one". See `src/service/caller.rs`.

## Enrolment: the admin creates the account, the person sets the password

`IssueEnrolment` mints a single-use secret and `RedeemEnrolment` spends it (D73).
The admin never learns the password, so an audit trail can tell the person from
whoever onboarded them, and the password never travels through a chat message.

What the admin hands over is one base64 string. It carries the secret **and the
trust anchor** — the gateway address and the root CA — because a client that has
never met this deployment has nothing else to verify the gateway against. `iam`
fills both from its own configuration, so an admin assembles neither and cannot
get either wrong.

**An unconfigured deployment disables `IssueEnrolment` and nothing else.** `iam`
warns at boot naming `ENROLMENT_GATEWAY`, and the RPC refuses with
`FAILED_PRECONDITION` naming it again. That keeps the contract's rule whole — the
fields have no presence, so a token minted without them would be structurally
valid and point at nothing — without the availability cost of refusing to start.
The crypto keys are the opposite case and still fail boot: without them every
request touching a credential fails, so there is no reduced service left to
protect. Here there is, and `iam` is the authentication plane for the estate.

**`RedeemEnrolment` is unauthenticated by construction** — the secret is the
whole authenticator — so it carries `Login`'s enumeration problem in a sharper
form, and takes three precautions rather than two:

- **One failure, not three.** Unknown, spent and expired are all
  `UNAUTHENTICATED` with one message. The store tells them apart and records
  which; the caller cannot.
- **Constant work.** The chosen password is hashed with Argon2id _before_ the
  secret is looked up, and the refusal path pays the same verification the
  success path pays. Both cost two Argon2id operations, so the response time is
  not a function of what the store found.
- **Validation before lookup.** Every check that does not need the secret runs
  first. Otherwise `INVALID_ARGUMENT` arrives only once the secret is confirmed
  and the status code itself says the secret was good — an oracle cleaner than
  timing, and one constant work does not touch.

**It has its own response-time floor, and not `Login`'s.** The three refusals are
decided inside `iam-db`, so any timing difference between them arises in another
process and no amount of constant work here can equalise it; only a floor over
the whole handler covers that. The value is separate because a redemption
legitimately costs more — two Argon2id operations and a further round trip — and
`Login`'s floor would be exceeded by every successful redemption, turning the
warning that says "raise this" into one that fires on every call.

**Both mints expire (ADR-0972 (3)).** `Login` and a redemption write
`expires_at = now + CREDENTIAL_LIFETIME_SECONDS` and return it on the response.
A credential minted before this release keeps its NULL expiry (no backfill).

**Both mints carry the credential epoch (ADR-0972 (4)).** `Login` sends the
epoch `GetPasswordHash` read with the hash. A redemption sends the epoch its own
bump produced. A reset, revoke-all or `SetPassword` that commits in between
moves the epoch, and `iam-db` refuses the mint. `Login` then answers exactly as
a wrong password, inside its floor. A redemption has already set the password,
so it answers `FAILED_PRECONDITION` and tells the person to run
`yaadgaar login`.

Two residuals are accepted rather than hidden, and both are in the contract:

- A retry mints a **fresh** credential, because a token shown once and kept as a
  hash cannot be replayed. Every attempt but the last leaves an orphan.
  `ListCredentials` finds those: it relays to `iam-db`, omits revoked rows and
  returns expired ones. No gateway route reaches it yet, so an orphan is
  reachable only through a direct `iam` call until that route ships.
- A **replayed `IssueEnrolment` key mints a second, live enrolment.** `iam-db`'s
  `iam_enrolment` table carries no idempotency column, and `CreateEnrolment`
  discards the key it is handed rather than comparing against it — so a retry,
  arriving with a secret `iam` minted afresh, inserts a second row with a
  second `enrolment_id`, redeemable exactly like the first. Not a deduplicated
  no-op, and not a dead token. The store keeps only a hash, which is the same
  fact that puts token _resend_ outside D73's first cut. ADR-0519 decided this
  RPC refuses a replayed key instead of minting a second one; that refusal was
  never built, and closing the gap is ledger 668.

## The inheritable setting, which this service carries and never resolves

ADR-0522 makes "an owner reads their own record" a setting rather than a
constant. An organisation states a value and a lock; a team may hold an
override, and it applies only where the organisation has not locked.

`ResolveCredential` carries that setting outward beside the identity, and
`SetInheritedSetting` writes one level of it by forwarding to `iam-db`. **This
service resolves none of it.** The answer depends on the team of the _row_ being
read, which no caller upstream of the query knows, so the resolution belongs
where the reach is computed. What travels here are the inputs.

**Nothing is substituted for an unstated value.** When the organisation row is
not there, `iam-db` answers with `org_value` `SETTING_VALUE_UNSPECIFIED` and
`org_locked` false. An absent setting is contract-legal too, and the whole-value
move carries either one without telling them apart. False is the permissive half
of a policy the deployment never stated. The value and the lock are carried
through exactly as received, so a reader that enforces the setting refuses rather
than inheriting a default nobody chose.

**The write validates here.** The clause list lives on
`yadgar.common.v1.SettingScope` and every clause is `INVALID_ARGUMENT`. Each
refusal lands before the store is called, so a rejected request leaves no row and
burns no idempotency key. Withdrawing a team's override costs an affirmative
`clear` byte: an omitted value on its own is refused rather than read as a
deletion (ADR-0524).

**Two gaps, stated rather than left to be found.** The request carries no
attested caller identity, in common with every administrative RPC here — so
`iam` can neither verify the caller is an administrator nor record who changed a
policy governing who may read which records. The check belongs at the gateway,
which is the one place identity is attested (ADR-0488). And a change binds only
once the gateway's cached credential is gone: an organisation-level write touches
every cached credential in the deployment and no event on the contract says so,
so a deployment that tightens this policy waits the cache out.

## Client-side balancing, and the part that gets forgotten

gRPC holds **one** long-lived HTTP/2 connection. A normal Service balances at
connection time, so a client would open one connection, get one pod, and send
everything there for the life of the process — the other replicas idle while
looking healthy, and D68's autoscaler responding to the latency by adding more
pods that also receive nothing.

So `iam-db`'s Service is **headless**: DNS returns every pod address and this
service balances across them itself.

**Re-resolution is the half that must not be forgotten**, and it is wired up: a
background task re-resolves every 5s and applies the difference to the channel's
endpoint set. Resolving once at startup would pin the client to whichever pods
existed then — new replicas getting no traffic, and a rolling update leaving it
talking to addresses that no longer exist.

Two things the loop deliberately does not do:

- **It never acts on an empty resolution.** A headless Service briefly returns
  nothing during some rollouts, and removing every endpoint on that basis is a
  self-inflicted outage from a transient DNS answer.
- **It never tears down a working channel because DNS failed.** A blip is not a
  reason to stop using endpoints that currently work.

`balance::diff` is a pure function over two address sets, extracted so the part
that is easy to get silently wrong is testable: re-inserting an unchanged
endpoint churns connections every tick and looks like working code.

**`iam`'s own Service is headless too, since ledger 615.** It was an ordinary
`ClusterIP`, on the premise that nothing balanced across `iam` replicas
client-side — the gap `gateway`'s `upstream.rs` used to document for `task`.
That premise is gone: `connect_iam` now routes through `yadgar_dial`, and a
`ClusterIP`'s virtual address resolves the instant the Service object exists
regardless of whether any pod backs it, which also hid a genuinely absent
`iam` from `yadgar_dial_upstream_never_resolved` at boot. Headless lets both
the balancer and the gauge see the real pod set.

## It does not wait for `iam-db` to be ready — but it does wait for its keys

This heading was **false until `yadgar-dial` v0.2.0**, which is worth writing
down rather than quietly correcting. The twin gates its own boot — probe,
migrate, then listen (D69) — so an `iam-db` that is not ready has no endpoint
behind the headless Service; `yadgar_dial::connect` returned
`BalanceError::Dns` for that — CoreDNS answers NXDOMAIN for a headless Service
with no ready endpoint, and the resolver's error was propagated before the
empty-answer branch was ever reached — and `main` propagated it with `?`. This service therefore DID wait for
`iam-db`, by exiting. ADR-0532 made the boot dial lazy: the name is seeded into
the balancer and dialled until an address answers, so `connect` returns a channel
and the failure moves to the request.

Blocking this service's startup on the twin would turn one module's slow
migration into a cascading outage, and under D68 a pod stuck in startup is one
the autoscaler cannot help. A request that cannot reach the store fails with
`UNAVAILABLE`, which is recoverable; refusing to start is not.

**What it costs now that it is real, said plainly.** The readiness probe is a
`tcpSocket` on the gRPC port, so this pod is Ready as soon as it is listening —
and with `iam-db` absent it is Ready and answers `UNAVAILABLE` to everything
touching a credential or an encrypted personal-data field. The probe is
deliberately not changed to gate on the upstream, and the reason is D69's own
scope rather than a preference: D69's boot-failure rule is about a capability of
an engine the module OWNS, which is why the sequence it names is probe, migrate,
then listen and why `iam-db` is where that sequence lives. This service owns no
engine of its own to probe, so the only thing it could gate on is an RPC asking
`iam-db` whether `iam-db` is up — inference by proxy, which D69's first rule
refuses by name. The discriminator that generalises is whether a restart could
change the outcome: a permanent gap (an unusable CA bundle, a missing client
certificate, absent crypto keys) still fails boot, and a transient absence dials
lazily.

`yadgar-dial`'s re-resolution loop logs at ERROR on every tick while a host has
NEVER resolved, distinctly from the warning a blip gets. **That log line is no
longer the only signal.** `dial` now exports
`yadgar_dial_upstream_never_resolved`, and `deploy`'s `DialUpstreamNeverResolved`
rule alerts on it after 2m. This chart itself still ships no `PrometheusRule` —
the rule lives in `deploy` — but the gap the crash-loop's removal opened is
covered.

The crypto keys are the opposite case, deliberately: their absence fails boot.
A service that started without them would pass its readiness probe and then
fail every request touching a credential or a personal-data field — a pod that
looks healthy and is wrong. `main.rs` calls `crypto::Keys::from_env()` before
binding the listener for exactly that reason.

## The key-identity marker pins the key set

`iam-db` stores a key-identity marker: a fingerprint of the key set in
`iam-keys` (ADR-0764, ADR-0765). On an installation older than `iam-db`
migration 14 the marker is acquired by adoption (`keyIdentity.adopt`,
ADR-1085). After boot, each iam pod compares its keys with the marker.

**Once the marker is set, a re-minted or drifted `iam-keys` Secret causes
`MISMATCH` on every iam pod.** Every pod ends its serve and exits non-zero. This
is the intended refusal of a wrong key, and it also catches a deliberate
change of keys.

`iam-keys` is a directory mount, so a re-minted Secret reaches a running pod at
its next in-place restart (a certificate renewal under ADR-0523, an eviction,
an OOM kill). Every replica then reads `MISMATCH` and crash-loops, and no
rollout holds it back.

Never replace `iam-keys` by itself. A key change goes through the rotation
below, which rewrites every row and the marker in one step before the new keys
reach a pod.

Against a reachable `iam-db` the check decides within milliseconds of boot,
before the `tcpSocket` readiness probe makes the pod Ready (2-4 s). When the
decision is delayed past readiness by retries (`iam-db` rolling or
unreachable), the chart's `minReadySeconds` (default 30) is the canary: a new
pod must stay Ready that long before the rollout counts it available, so a pod
that exits on `MISMATCH` inside the window never counts and the old pods keep
serving. A decision later than the window, and an in-place restart, are not
covered.

## Rotating the keys (ADR-0989)

The rotation is OFFLINE. `iam` is stopped, the `iam rotate-keys` Job
re-encrypts every `iam_user` row and replaces the key-identity marker in ONE
`iam-db` transaction, and `iam` starts on the new keys. A partial rotation is
not a state the store can hold. The Job proves the OLD key set over every row
and the NEW key set over every value it sends before it calls `iam-db`, and it
calls once. It logs counts and fingerprints only, never a key, a name or a
ciphertext.

1. **Back up the store.** Take a MariaDB backup of the `iam-db` database and
   check that it restores. The backup is the only rollback.
2. **Stop iam.** Scale the `iam` Deployment to 0 and wait until no `iam` pod
   is left. With `autoscaling.enabled`, pause the ScaledObject first. A running
   pod can create a row during the rotation, and the Job then fails on
   `ABORTED` with nothing written.
3. **Create the new keys Secret.** Two files of 32 raw bytes each, named
   `encryption.key` and `blind-index.key`, in a Secret of their own (for
   example `iam-keys-next`). In the reference deployment the keys live in
   1Password: store the new pair there as new documents, then create the
   Secret from them the way `make secrets` creates `iam-keys` (yadgarhq/argocd).
   Do not touch `iam-keys` yet.
4. **Run the Job.** Set `rotateKeys.enabled: true` and
   `rotateKeys.newKeysSecret: iam-keys-next`, and sync. The Job
   `iam-rotate-keys` mounts `keysSecret` as the OLD keys and the new Secret as
   the NEW keys, dials `iam-db` with the Deployment's own `iamDb` settings and
   client certificate, and runs once (`backoffLimit: 0`).
5. **Read its log.** `kubectl logs job/iam-rotate-keys`. Success is
   `rotation COMMITTED` with `rows_read`, `rows_rewritten` (always equal) and
   both fingerprints. Every refusal names its cause:
   - `the old-key proof failed for <user id>`: `keysSecret` is not the key set
     the rows are under. Nothing was written.
   - `GetKeyIdentity under the OLD keys answered MISMATCH`: the marker names
     neither key set. Nothing was written.
   - `RotateKeyIdentity answered FAILED_PRECONDITION` or `answered ABORTED`:
     the store changed after the read. Nothing was written. Check that iam is
     at 0, delete the Job, and run it again.
   - `RotateKeyIdentity's response was lost`: the Job could not see whether the call committed,
     even after two minutes of reading the marker. Delete the Job and run it
     again. A re-run whose store already rotated logs `ALREADY ROTATED` and
     exits 0, without a write.
6. **Swap the keys.** Point `keysSecret` at the new Secret, or replace the
   contents of `iam-keys` with the new pair (in the reference deployment:
   update the 1Password documents, then `make secrets`). Set
   `rotateKeys.enabled: false`, which deletes the Job.
7. **Start iam.** Scale `iam` back (resume the ScaledObject). Each pod logs
   that its key set is the one iam-db's rows were encrypted under (ADR-0764).
   A pod that logs `MISMATCH` has the old keys: check step 6.

**Rollback** is the backup from step 1, restored with `iam` at 0, then `iam`
started on the OLD `iam-keys`. A rotation adds no migration, so `iam-db`'s
schema version does not move and no `DatabaseAhead` refusal follows the
restore. Keep the old key pair until the new one has served logins.

## A renewed certificate arrives by restart, not by reload

The certificate this service presents is read ONCE, when the listener is built,
and `tonic 0.14` cannot swap a running server's TLS configuration:
`Server::tls_config` builds an acceptor there and then, and TLS settings are
documented as ignored under `serve_with_incoming`, the only custom-acceptor path.
cert-manager renews 30 days before expiry and kubelet refreshes the mounted files
— the chart mounts those Secrets as DIRECTORIES rather than with `subPath`
precisely so it does — but nothing would make the process re-read them.

So `rotate` hashes the files `main` opened, one digest per file, as each is read:
the serving certificate, its key, the CA bundle `iam-db` is verified against, the
client certificate and key this service presents to `iam-db` (ADR-0516), the
CA bundle and client pair the broker hop verifies and presents (B-N3, ADR-0852,
ADR-0885), the password this service presents to the broker, and the CA every
D73 enrolment token carries. When one of them changes it logs which file, and
the old and new leaf fingerprint, waits out this pod's splay, drains through
the same `serve_with_shutdown` a signal takes, and returns. **A rotated
certificate is not an error, so the process exits 0.**

**The set is not "the TLS files", and two of its members say so.** ADR-0523
asks where a file came from, never what is inside it: every file the process read
at boot is watched, whatever the bytes are for.

**The broker's client leaf is watched by PATH rather than through
`UpstreamTls`'s own `Material` impl — the one the `iam-db` hop uses.** That
impl reports its leaf's expiry under `CERTIFICATE_NOT_AFTER{kind="client"}`,
and `yadgar-lifecycle`'s `Inputs` keeps exactly ONE value per `kind`: a
second `Presented::Client` leaf registered the same way would silently
overwrite `iam-db`'s in that gauge. ADR-0885 gives the broker its own,
independent client identity, so `rotate::watch_set` watches its CA and pair
directly (`Inputs::also`) instead — the file is still hashed, still
deduplicated by path, and still ends the process on a change, exactly like
every other member; what it does not get is its own expiry series. See
`src/rotate.rs`'s own doc for the measurement.

**The enrolment CA is watched even though it is token payload rather than a
transport input.** The chart mounts it as a directory so a rotation propagates
into the pod; left unwatched, a gateway CA rotation would leave this process
minting tokens carrying a CA that no longer signs anything, with no exit, no
gauge movement and no log. It also means the watcher RUNS ON A DEFAULT INSTALL
WITH TLS OFF: `enrolment.caSecret` ships with a default, so the watch set is
empty only when `tls.enabled` is false and that value is unset.

**The broker password is watched for the same reason, and its failure is the
worst of them.** `boot::nats_credentials` reads `NATS_PASSWORD_FILE` once, and
`Invalidator::connect` bakes it into an `async_nats::ConnectOptions` whose client
is cached for the life of the process. NATS authenticates per CONNECTION, so a
rotated Secret breaks nothing until the next reconnect — a broker restart, a TCP
blip — and then re-authentication fails carrying the password the pod booted
with.

**And then nothing fails loudly.** `async-nats` retries a refused reconnect for
ever by default, so `Client::publish` keeps returning `Ok(())` out of a local
buffer and the publish error path never runs — measured against a real broker.
**A revoked credential stays usable for the whole of its D72 cache TTL, at every
gateway, until somebody restarts the pod**, and the only trace is the
`Disconnected` and `authorization violation` warnings the event callback in
`invalidate` emits. The watch set is what ends that state; the callback is what
makes it visible while it lasts.

Exit-on-change rather than re-authentication, and the alternative is real:
`async_nats::ConnectOptions::with_auth_callback` runs on every dial, reconnects
included, so a callback re-reading the file would pick up a rotation without a
restart. The decisive objection is that it only ever acts on the NEXT dial: a
process whose connection stays up keeps presenting a credential the deployment
has retired, indefinitely, with nothing to say so. It also OVERWRITES every other
auth method, taking the credential path out from under the byte-level assertions
in `tests/nats_auth.rs`, and it would give one member of the watch set a second,
different rotation behaviour. It gets no gauge either: a password has no
`notAfter` to publish, and the rotation is named in the exit log like the private
key's and the CA bundle's, which have no gauge for the same reason.

**The baseline is the bytes that were loaded**, captured beside the code that
loaded them rather than when the watcher first polls. Otherwise the rest of boot
— the `iam-db` dial, the broker connect — is a window in which a kubelet swap
quietly becomes the baseline, and the real rotation is never noticed.

**The drain is bounded.** Nothing outside the process ends a drain the process
started: `terminationGracePeriodSeconds` never runs for a self-exit, and tokio
keeps its signal handler installed after the rotation arm wins, so a later
SIGTERM is swallowed rather than fatal. `yadgar_lifecycle::DRAIN_BUDGET` is 25s
against the default 30s grace period; on expiry the process logs an error and
ends anyway. The budget must also outlast the slowest legitimate call, and
`DEFAULT_REDEEM_RESPONSE_FLOOR` is the estate's only real lower bound for that —
so the test comparing the two lives in this repository, where both numbers are.

**The budget's clock starts when shutdown is REQUESTED, not when the server
starts**, which is why `yadgar_lifecycle::drain_within` takes an already-spawned
server and the sender that asks it to stop. Wrapping the serving future in
`tokio::time::timeout` instead bounds the server's whole life, and ends the
process one budget after boot on every boot, with nothing having asked it to
stop. That defect shipped on this branch and passed 123 tests; the crate's
`tests/drain.rs` keeps it dead.

**That drain had to be fixed first.** `main` registered `tokio::signal::ctrl_c`
alone, which is SIGINT — a signal Kubernetes never sends. It sends SIGTERM, waits
out `terminationGracePeriodSeconds`, then SIGKILLs, so the drain was reached on
no rollout at all and whatever was in flight died with the process.
`yadgar_lifecycle::shutdown` now hears both, armed before the server is spawned
so a signal arriving in that window cannot take SIGTERM's default disposition.

**That last property is asserted by no test in this estate, and saying so is
better than the sentence this replaces.** The crate's `tests/shutdown.rs` sends a
real SIGTERM to the test process and proves the server RETURNED and released its
port — which a killed process could not do — so the DRAIN is covered. The ARMING
WINDOW is not: every rig waits for the port to accept before raising the signal,
and a port that accepts belongs to a task the executor has already polled, so a
mutant that armed the handlers lazily inside the returned future survives. The
missing rig has to raise SIGTERM before the serving task is first polled, and it
belongs in the crate once rather than in each adopter.

**A hash, never a modification time.** Kubelet rotates a mounted Secret by
renaming a new `..data` symlink over the old one, so every path resolves to a new
inode with a fresh mtime on every resync, changed or not. An mtime check would
restart both replicas for nothing. `yadgar-lifecycle`'s `tests/rotation.rs`
performs that exact swap, including the case where the new generation holds
identical bytes.

**The splay is the only thing separating the replicas.** They see the refreshed
file inside the same kubelet sync window, and a PodDisruptionBudget constrains
eviction — it does not govern a process that exits on its own.

**And if the watcher dies you get the old behaviour, never worse.** An unreadable
file is not a changed one, and an empty watch set means no watch.
`yadgar_tls_certificate_not_after_seconds` is the half that makes that failure
loud: it carries the expiry of the certificates this process actually loaded, so
a watcher that stopped working still shows up as a leaf ageing out. One series
per certificate, told apart by a `kind` label carrying `serving` or `client` —
two values, forever, which is what keeps a bounded label inside D67's rule.

**The client certificate is the member of that set with the worst failure.**
ADR-0516 records that an expired client leaf STOPS a hop rather than weakening
it, so this service would keep serving and stop being able to reach its own
store. Both files are mounted as a DIRECTORY and both are watched, in the same
change that mounted them.

## Installing

Install iam from the published OCI chart: `helm install iam oci://ghcr.io/yadgarhq/charts/iam --version <version>`. The release pins that chart to the image digest.

A checkout of `chart/` renders `image.tag: latest`, a moving tag. Use a checkout for development only.

## Local development

```bash
make proto     # refresh the vendored protos from PROTO_VERSION (D70)
cargo test     # the rules; they need no engine and no -db
```

`protoc` must be on `PATH` — types are generated, never hand-written (D16).

## Configuration

| variable                                                     | required? — and what the chart renders                                                                                                                         |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `IAM_DB_HOST` / `IAM_DB_PORT`                                | required — from `iamDb.host` / `iamDb.port`                                                                                                                    | the twin's headless Service                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `YADGAR_KEYS_DIR`                                            | —                                                                                                                                                              | where `crypto::Keys::from_env` reads the AES-GCM/HMAC keys (D72)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `LISTEN`                                                     | required — `0.0.0.0:50052`, matching the chart's `containerPort`                                                                                               |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `LISTEN_TLS_ENABLED`                                         | required — exactly `"1"` or `"0"`, from `tls.enabled` (ADR-0845)                                                                                               | serve gRPC over TLS. No compiled-in default: absent, empty or any value outside `1`/`0` refuses the boot naming the variable and the chart key                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `LISTEN_TLS_CERT_FILE` / `LISTEN_TLS_KEY_FILE`               | unset                                                                                                                                                          | the PEM certificate this service PRESENTS, and its private key. Both required when `LISTEN_TLS_ENABLED` is `1`. A missing path, an unreadable file, a PEM holding no certificate, and a key that does not match the certificate each refuse the boot, naming the file                                                                                                                                                                                                                                                                                                                                                             |
| `LISTEN_TLS_CLIENT_AUTH`                                     | required — exactly `off`, `optional` or `required`, from `tls.clientAuth` (ADR-0854, B-U5)                                                                     | whether the listener verifies its CALLER's certificate. No compiled-in default, TLS on or off: absent, empty or any other value refuses the boot naming the variable and the chart key. `optional` verifies a certificate a caller presents and serves one that presents none; `required` refuses a caller without a certificate the client CA signed. Both refuse with `LISTEN_TLS_ENABLED` `0`. Every RPC still refuses a caller whose certificate does not name `gateway-caller` (ADR-0972), so under `off`, and under `optional` with no certificate, every call is answered `PERMISSION_DENIED`                              |
| `LISTEN_TLS_CLIENT_CA_FILE`                                  | unset                                                                                                                                                          | the PEM bundle of authorities a caller's certificate is verified against, from `tls.clientCaSecret`. Required when `LISTEN_TLS_CLIENT_AUTH` is `optional` or `required`; a missing, unreadable, empty or non-PEM file refuses the boot naming the path. Every certificate in the file is an anchor, so a bundle of an old and a new CA accepts either during a rotation. Ignored, with a warning, under `off`. Joins the rotation watch set when read                                                                                                                                                                             |
| `LISTEN_MAX_CONCURRENT_STREAMS`                              | required — from `server.limits.maxConcurrentStreams`, default 256 (ADR-1006)                                                                                   | the most concurrent HTTP/2 streams one connection may open. Range 1 to 10000. No compiled-in default: absent, not a whole number or out of range refuses the boot naming the variable and the chart value                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `LISTEN_KEEPALIVE_INTERVAL_SECS`                             | required — from `server.limits.keepaliveIntervalSeconds`, default 30 (ADR-1006)                                                                                | how often an idle connection is PINGed, in seconds. Range 2 to 3600. No compiled-in default: absent, not a whole number or out of range refuses the boot naming the variable and the chart value                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `LISTEN_KEEPALIVE_TIMEOUT_SECS`                              | required — from `server.limits.keepaliveTimeoutSeconds`, default 10 (ADR-1006)                                                                                 | how long a PING may go unanswered before the connection closes, in seconds. Range 1 to 600, and below `LISTEN_KEEPALIVE_INTERVAL_SECS`. No compiled-in default: absent, not a whole number or out of range refuses the boot naming the variable and the chart value                                                                                                                                                                                                                                                                                                                                                               |
| `LISTEN_MAX_HEADER_LIST_BYTES`                               | required — from `server.limits.maxHeaderListBytes`, default 16384 (ADR-1006)                                                                                   | the largest HTTP/2 header list a request may carry, in bytes. Range 1024 to 1048576. No compiled-in default: absent, not a whole number or out of range refuses the boot naming the variable and the chart value                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `LISTEN_MAX_CONNECTION_AGE_SECS`                             | required — from `server.limits.maxConnectionAgeSeconds`, default 1800 (ADR-1006)                                                                               | how long a connection lives before the server sends GOAWAY, in seconds. Range 1 to 86400. No compiled-in default; read from lifecycle v0.4.0 on, ignored by older releases.                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `IAM_DB_TLS_ENABLED`                                         | required — exactly `"1"` or `"0"`, from `iamDb.tls.enabled` (ADR-0845)                                                                                         | dial `iam-db` over TLS. No compiled-in default: absent, empty or any value outside `1`/`0` refuses the boot naming the variable and the chart key. The opposite direction from `LISTEN_TLS_*`                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `IAM_DB_TLS_CA_FILE` / `IAM_DB_TLS_DOMAIN`                   | unset                                                                                                                                                          | the PEM bundle `iam-db`'s certificate is VERIFIED against, and the name to check it for. The CA file is required when `IAM_DB_TLS_ENABLED` is `1`; the domain defaults to `IAM_DB_HOST`                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `IAM_DB_TLS_CLIENT_CERT_FILE` / `IAM_DB_TLS_CLIENT_KEY_FILE` | unset                                                                                                                                                          | the certificate this service PRESENTS to `iam-db`, and its key — mutual TLS (ADR-0516). A third direction beside the two above, and off by default even when `IAM_DB_TLS_ENABLED` is `1`. Both or neither: half of an identity is refused at boot naming the variable. Both join the rotation watch set, because an expired client leaf STOPS the hop rather than degrading it                                                                                                                                                                                                                                                    |
| `TLS_ROTATION_POLL_SECS` / `TLS_ROTATION_SPLAY_MAX_SECS`     | deleted (step 2b)                                                                                                                                              | no longer an environment variable. This binary reads the rotation schedule from `yadgarhq/config`'s `shared.yaml` (`tlsRotation.pollSeconds` / `splayMaxSeconds`), mounted at `/etc/yadgar/config/shared/shared.yaml`. No compiled-in default: an absent or empty knob refuses to boot (ADR-0569)                                                                                                                                                                                                                                                                                                                                 |
| `METRICS_LISTEN`                                             | required — `0.0.0.0:9090`                                                                                                                                      |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `LOGIN_RESPONSE_FLOOR_MS`                                    | required — from `login.responseFloorMs`                                                                                                                        | the shortest time `Login` may answer in                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `REDEEM_RESPONSE_FLOOR_MS`                                   | required — from `redeemEnrolment.responseFloorMs`                                                                                                              | the same, for `RedeemEnrolment`, which does more work                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `CREDENTIAL_LIFETIME_SECONDS`                                | required — from `credential.lifetimeSeconds` (chart default 7776000, 90 days)                                                                                  | how long every `Login` and `RedeemEnrolment` credential lives (ADR-0972 (3)). A whole number with `0 < value ≤ 315360000`, the ten-year bound `IssueCredential` uses; there is no "never" value, so absent, `0`, negative, non-integer and above the bound each refuse the boot naming the variable. `ResolveCredential` caps `valid_for_seconds` at the credential's remaining life (floor 1), so the gateway cache never outlives it                                                                                                                                                                                            |
| `IAM_ADMIN_FROM_TEAM`                                        | required — exactly `"true"` or `"false"`, from `adminFromTeam` (chart default `false`)                                                                         | where `is_admin` comes from (team access, ADR-0962, ADR-0963). Relayed to iam-db as `admin_from_team` on every `ResolveCredential` and `CreateEnrolment`. `true` refuses `SetUserAdmin` and `CreateUser` with `is_admin: true`, and admits `CreateUser` with a pre-minted `user_id` (F2); `false` refuses that `user_id`. Any other value refuses the boot naming the variable and the chart key                                                                                                                                                                                                                                  |
| `KEY_IDENTITY_ADOPT`                                         | required — exactly `"observe"` or `"adopt"`, from `keyIdentity.adopt` (chart default `observe`; the binary has none)                                           | what a passed key-identity adoption proof may do (ADR-1085, ADR-1089). Only a populated `iam-db` store with no key-identity marker reaches the proof: iam decrypts the oldest rows of `iam_user` (all of them up to 64) and recomputes each blind index. `observe` logs the outcome (INFO passed, WARN failed with the failing user ids), never calls `AdoptKeyIdentity` and never exits. `adopt` calls `AdoptKeyIdentity` on a passed proof and ends the serve, exit non-zero, on a failed one. Any other value refuses the boot naming the variable and the chart key                                                           |
| `ENROLMENT_GATEWAY`                                          | always rendered, empty included; unset makes `IssueEnrolment` refuse with `FAILED_PRECONDITION` while the process keeps serving (an argued ADR-0569 exception) | the address enrolment tokens carry; unset disables IssueEnrolment only                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `ENROLMENT_CA_PEM_FILE`                                      | —                                                                                                                                                              | PEM of the root CA; absent means system trust applies                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `NATS_URL`                                                   | —                                                                                                                                                              | the broker D72's cache invalidation is published on. Absent or unreachable is survivable and loudly logged. An unreachable broker is dialled again every 5 seconds and publishing starts once a dial succeeds; a refused credential is dialled again every 60 seconds                                                                                                                                                                                                                                                                                                                                                             |
| `NATS_USER` / `NATS_PASSWORD_FILE`                           | unset                                                                                                                                                          | the broker account and a FILE holding its password. Unset connects unauthenticated and WARNs. An unreadable or empty password file, or a password with no user, EXITS at boot rather than connecting anonymously. The file joins the rotation watch set, because the password is baked into a client cached for the life of the process and a rotated Secret is invisible until a reconnect fails                                                                                                                                                                                                                                 |
| `NATS_TLS_ENABLED`                                           | required whenever `NATS_URL` is set — exactly `"1"` or `"0"`, from `nats.tls.enabled` (ADR-0845, ADR-0852, B-N3)                                               | dial the broker over TLS. No compiled-in default: absent, empty or any value outside `1`/`0` refuses the boot naming the variable and the chart key, but only once there is a hop to encrypt — no `NATS_URL` means this is never read at all                                                                                                                                                                                                                                                                                                                                                                                      |
| `NATS_TLS_CA_FILE`                                           | unset                                                                                                                                                          | the PEM bundle the broker's certificate is VERIFIED against. Required when `NATS_TLS_ENABLED` is `1`; a missing, unreadable or zero-certificate file refuses the boot naming the path, checked at boot rather than left to the first dial's retry loop. `NATS_TLS_DOMAIN` is REFUSED outright — async-nats verifies against the host in `NATS_URL` and has no override, unlike `IAM_DB_TLS_DOMAIN` above                                                                                                                                                                                                                          |
| `NATS_TLS_CLIENT_CERT_FILE` / `NATS_TLS_CLIENT_KEY_FILE`     | unset                                                                                                                                                          | the certificate this service PRESENTS to the broker, and its key — mutual TLS (ADR-0852 design item 7). Off by default even when `NATS_TLS_ENABLED` is `1`. Both or neither: half of an identity refuses the boot naming the variable. **A SEPARATE MOUNT from `IAM_DB_TLS_CLIENT_*` (ADR-0885)**, from its own chart key `nats.tls.clientCertSecret` — turning `iamDb.tls` off has no effect on this pair. Watched for rotation by path, not through the same `Material` impl `IAM_DB_TLS_CLIENT_*` uses: see `src/rotate.rs`'s own doc for why a second presented leaf cannot share that impl's single `Presented::Client` slot |
