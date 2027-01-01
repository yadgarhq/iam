# Migration notes

Commands for a human to run, and orderings a human must decide. Nothing here is
applied automatically.

**`yadgarhq/deploy` is retired (ADR-0803).** The entries below are dated run logs,
and their present-tense mentions of `yadgarhq/deploy` were true when written. The
broker and the `nats-auth` Secret they ask of it now come from the `platform`
chart (the broker, and the `bootstrap-secrets` hook Job for the Secret), deployed by
`yadgarhq/argocd` (`applications/yadgar.yaml`, argocd be1f7eb).

## The authentication event and the outbox relay (audit AU8; D94, ADR-1697, ADR-1698)

**Not breaking for the render: the two new keys ship defaults.** The chart
renders `AUTH_EVENTS_RELAY_POLL_SECONDS` (`authEvents.relayPollSeconds`, 2) and
`AUTH_EVENTS_RELAY_REQUEST_TIMEOUT_SECONDS`
(`authEvents.relayRequestTimeoutSeconds`, 20). The binary refuses to boot
without either; the chart refuses to render without either, naming the key.

**Deploy order. This release deploys only after `audit` and `audit-db` run**
(the P7 gate, yaadgaar #840):

1. `iam-db` v0.15.75 or later (AU7). An older `iam-db` ignores
   `CreateCredentialRequest.auth_event`, so success rows are lost with no
   error, and it answers `RecordAuthFailure` and the relay's RPCs
   `UNIMPLEMENTED` (each counted in `yadgar_auth_event_unrecorded_total`, or
   logged by the relay).
2. `platform` with AU3 (yaadgaar #844): user `iam` may publish
   `yadgar.audit.auth.record` and subscribe to `_INBOX_iam.>`. Against an older
   broker every relay request is refused, the relay acks nothing, and no row
   is lost. The relay warns on the first failing poll, then once per 5 minutes
   with the count of polls; one INFO line marks the recovery.
3. `audit-db` and `audit` (AU4 to AU6), Synced and Healthy.
4. This `iam`. From here every `Login` and `RedeemEnrolment` writes one outbox
   row. With no `audit` responder the relay acks none, and `iam_auth_outbox`
   grows until `audit` answers; `yadgar_auth_outbox_pending` shows it.

**A failed sign-in now costs one more `iam-db` write** (`RecordAuthFailure`),
inside the response-time floor. If iam logs "this call took longer than its
response-time floor" for `Login` or `RedeemEnrolment` after this release, raise
`login.responseFloorMs` or `redeemEnrolment.responseFloorMs`.

**The relay is off when `nats.url` is empty.** iam then warns at boot that the
outbox is not relayed, and the outbox grows.

Metrics (P10, yaadgaar #841): `yadgar_auth_outbox_pending` (gauge),
`yadgar_auth_event_unrecorded_total` and `yadgar_auth_event_addr_dropped_total`
(counters). The second rising means a failure with no row (D25). The third
rising is a gateway defect: it sent an address not in `IpAddr` display form.

```bash
helm template iam chart -f chart/ci/values.yaml | grep -A1 AUTH_EVENTS_RELAY
kubectl --context kind-yadgar -n yadgar logs deploy/iam | grep -E 'relaying the authentication outbox|stopped this pass early'
```

Rollback: revert this image and chart. Rows already in `iam_auth_outbox` stay
there until a release with the relay runs again; nothing deletes them.

## Key-identity adoption: `KEY_IDENTITY_ADOPT` is required in the binary; the chart defaults it to `observe` (ADR-1085, ADR-1089)

**Breaking for the binary: iam refuses to boot without `KEY_IDENTITY_ADOPT`.**
The chart supplies the default (`keyIdentity.adopt: "observe"`, the precedent
`adminFromTeam` sets), so a parent chart or argocd values that omit the key
still render and run read-only. The render check refuses every value but
`"observe"` and `"adopt"`, a deleted key (`adopt: null`) included, naming the
key.

- The proof runs only where `SetKeyIdentity` answers `FAILED_PRECONDITION`: a
  populated store with no marker (older than iam-db migration 14). A fresh or
  already-marked store never reaches it, whatever the mode.
- It needs an iam-db that serves `ListKeyIdentityEvidence` and
  `AdoptKeyIdentity`. An older iam-db answers `UNIMPLEMENTED`; iam then stays
  UNVERIFIED and logs "this iam-db predates the adoption arm" at ERROR.
- ADR-1085: the pin deploys `observe` by default. Read the iam log for the
  dry-run line (`reason=OBSERVE: the adoption proof PASSED ...` at INFO, or
  `... FAILED ...` at WARN with the failing user ids). Set
  `iam.keyIdentity.adopt: "adopt"` in the argocd values only after the kind log
  shows `reason=OBSERVE ... PASSED`. No parent chart change is needed to pin
  this iam chart.

```bash
helm template iam chart -f chart/ci/values.yaml | grep -A1 KEY_IDENTITY_ADOPT
kubectl --context kind-yadgar -n yadgar logs deploy/iam | grep -E 'OBSERVE: the adoption proof|adoption proof'
```

Rollback: revert this image and chart. In `observe` nothing is written. In
`adopt` a recorded marker stays; it is the marker a fresh install records.

## Team access stage 3: `IAM_ADMIN_FROM_TEAM` is required; `SyncTeams`; the runtime team verbs retire

**Breaking: iam refuses to boot without `IAM_ADMIN_FROM_TEAM`.** The chart
renders it from the new value `adminFromTeam`, default `false`, so a deploy of
this chart changes nothing about admin. A non-boolean `adminFromTeam` is
refused at render, naming the key.

- `AddTeamMember` and `RemoveTeamMember` answer `FAILED_PRECONDITION` ("teams
  are declared in GitOps") in either setting. No gateway route calls them.
- `SyncTeams` admits only the `seeder-caller` leaf with scope user
  `yadgar:system:seeder`. Nothing calls it until the seeder's team access
  stage ships.
- Turn `adminFromTeam` on only after the declared administrators are proved
  members (plans/team-access.md stage 10). With it on, `SetUserAdmin` is refused.

```bash
helm template iam chart -f chart/ci/values.yaml | grep -A1 IAM_ADMIN_FROM_TEAM
```

Rollback: revert this image and chart; nothing in the store changes.

## Credential lifetime: `CREDENTIAL_LIFETIME_SECONDS` is required (ADR-0972 (3); I1d)

**Breaking: iam refuses to boot without `CREDENTIAL_LIFETIME_SECONDS`.** The
chart renders it from `credential.lifetimeSeconds`, default `7776000` (90
days). A missing, non-integer, zero, negative or over-ten-years value is
refused at render, naming the key. The binary refuses the same values at boot.

- `Login` and `RedeemEnrolment` mint with `expires_at = now + lifetime` and
  return it on `LoginResponse.expires_at` / `RedeemEnrolmentResponse.expires_at`.
- `ResolveCredential` sets `valid_for_seconds = min(300, expires_at − now)`,
  floor 1, when iam-db returns `expires_at` (iam-db ≥ D1b). With no expiry it
  stays 300.
- Existing credentials keep their NULL expiry. Nothing is backfilled.
- The ADR-0881 boot audit for the A1 pin must show `CREDENTIAL_LIFETIME_SECONDS`
  in the rendered Deployment:

```bash
helm template iam chart -f chart/ci/values.yaml | grep -A1 CREDENTIAL_LIFETIME_SECONDS
```

A parent values file that sets `iam.credential: null` or
`iam.credential.lifetimeSeconds: null` is refused at render.

Rollback: revert this image. Credentials minted with an expiry keep it; that
is the safe direction.

## Revoke ownership, the credential epoch and the void count (ADR-0972 (2), (4), (5); I1c)

Proto v1.21.0. Ships with iam-db ≥ the D1b release (iam-db#98) in the A1 pin.

- **`RevokeCredential` requires `user_id`.** Empty or over-long is
  `INVALID_ARGUMENT` before any iam-db call. iam relays it, and iam-db refuses
  a `(credential_id, user_id)` pair no row carries with `NOT_FOUND`
  ("no such record", the same as an unknown id). `CREDENTIAL_REVOKED` is
  published for the validated `user_id`. No caller sends this verb before
  gateway G1a.
- **Login and RedeemEnrolment mint under the credential epoch.** Login sends
  the epoch `GetPasswordHash` read; a moved epoch answers exactly as a wrong
  password. Redeem sends the epoch the redemption returned; a moved epoch
  answers `FAILED_PRECONDITION` "your password is set, but the account changed
  before a credential could be issued; run `yaadgaar login`".
  `IssueCredential` sends no epoch.
- **`RevokeAllCredentials` relays `voided_enrolments`.** A voided enrolment
  gets the single redemption refusal.
- `ListCredentials` relays `unverified_actor` to iam-db.

Mixed versions: against an iam-db older than D1b, the epoch and `user_id` are
ignored, so the mint is unchecked and revoke matches the id alone (today's
behaviour). Rollback: revert this image only. Keep iam-db at ≥ D1b (A1 is
one-way, plan §5).

## iam admits only `gateway-caller` on every verb (ADR-0972, ledger 1629)

**Breaking: a caller whose verified client certificate does not name
`gateway-caller` gets `PERMISSION_DENIED` on every `IamService` RPC.** No name
is refused too: `tls.clientAuth: "off"`, `optional` with no certificate, or a
cleartext listener. Each refusal increments `yadgar_iam_caller_refused_total`,
labelled `caller` with the presented name or `none`. A refused call reaches no
`iam-db` verb.

Before the roll, check the live gateway leaf. A wrong name is an
authentication outage once the gateway cache expires:

```bash
kubectl --context kind-yadgar -n yadgar get secret gateway-client-tls \
  -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -subject
```

Expect `CN = gateway-caller` exactly. The full A0 sequence — the iam-db
`iam-caller` check, and the `task-client-tls` wrong-name probe after the roll
— is in `yadgarhq/docs` `plans/admin-and-client-gaps.md` §1.

The key-identity check now reads iam-db's `PERMISSION_DENIED` as permanent,
at ERROR, naming iam-db's caller gate. The pod stays Ready (`NotYet`).

Revert is a straight `git revert`, or a pin back to the previous image.

## The broker hop's TLS switch is now required (B-N3, ADR-0852, ADR-0845, ADR-0885)

**Breaking: `nats.tls.enabled` must be set to `true` or `false` explicitly.**
The expand release (B-N3E) made it optional; this release makes it `required`
in the schema with no chart default, guarded in
`templates/render-checks.yaml` the same way `tls.enabled` and
`iamDb.tls.enabled` already are. A values source without it is refused at
`helm template` / `helm lint --strict` / an Argo sync, naming the key. The
binary refuses to boot when `NATS_URL` is set and `NATS_TLS_ENABLED` is
absent, empty, or not `1`/`0`.

- `yadgarhq/chart`'s `chart/ci/values.yaml` and `example/values.yaml` already
  state `iam.nats.tls.enabled: false` (chart#39, B-P2).
- `false` renders exactly what the expand rendered: `NATS_TLS_ENABLED="0"`
  and nothing else.
- `true` dials the broker over TLS. It verifies the broker against
  `nats.tls.caSecret` / `caSecretKey` (default `nats-tls` / `ca.crt`, one key
  mounted at `/var/run/config/nats-ca/ca.pem`) and nothing else. It refuses a
  broker that serves no TLS. It presents `nats.tls.clientCertSecret` when
  that is set (default `iam-client-tls`, mounted at its own path,
  `/var/run/secrets/nats-client-tls`). Set it only after platform's NATS
  serves TLS (B-N4.1). The flip is B-N4.2.
- **ADR-0885: a SEPARATE chart key from `iamDb.tls.clientCertSecret`, with
  its OWN mount.** `iam` does not share one client-identity mount across
  every upstream the way `gateway` does; its only client leaf mount before
  this release was `iam-db-client-cert`, gated on `iamDb.tls`. Turning
  `iamDb.tls` off or rotating `iamDb.tls.clientCertSecret` has no effect on
  the broker hop's identity, and vice versa — even though both key's
  defaults name the same underlying Secret, `iam-client-tls`.

Revert is a straight `git revert`.

## The broker password — this image first, the broker second (ledger 518)

`iam` can now present a credential to the broker it publishes D72's cache
invalidation on. **Nothing to run against the cluster from here**, and nothing in
this repository changes what the running deployment does until
`yadgarhq/deploy` gives the broker an `authorization` block.

**The ordering is not symmetric.** Merge this repository first and
`yadgarhq/deploy` second:

- **This image against a broker with no authorization block**: unchanged
  behaviour. `nats.passwordSecret` is empty by default, so the chart sends the
  binary no credential and `iam` connects exactly as it always did. It logs a
  warning at every boot saying the hop is unauthenticated, which is true and is
  the point.
- **The broker with an authorization block, under an image that predates this**:
  every connection is refused, `iam` starts anyway, and **no invalidation is ever
  published**. A revoked credential then keeps working at the gateway for the
  whole of `credentialCache.ttlSeconds`, which is exactly the failure D72's event
  exists to close. `iam` keeps authenticating, so nothing looks broken.

Argo auto-syncs `yadgarhq/deploy`, so that ordering is decided by which pull
request merges first.

**The three ways to be half-configured all fail the boot**, naming the variable:
`NATS_PASSWORD_FILE` pointing at a file that cannot be read, a file that is
empty, and a password with no `NATS_USER`. Each describes a deployment that asked
for authentication and cannot perform it, and the only alternative to refusing is
connecting anonymously — which succeeds and looks healthy.

**A broker that REFUSES the credential does not fail the boot**, and that
asymmetry is deliberate. `iam` is the authentication plane: refusing to start
would turn a broker fault into an estate-wide authentication outage once the
gateway's credential cache expired. It starts, logs the refusal as a deployment
error rather than as an outage — the two have different messages, because an
operator who reads "cannot reach the broker" for a wrong password goes looking
for a network fault that is not there — and D72's TTL is the backstop meanwhile.

**To revert**, clear `nats.passwordSecret` in the chart. That is one value and no
new image — but it is only the revert while the broker still accepts an
unauthenticated client, so revert `yadgarhq/deploy` first if the authorization
block has already landed.

## The ServiceAccount (ledger 511)

`iam` now runs under a ServiceAccount of its own with
`automountServiceAccountToken: false`, rather than the namespace's `default`.

**Nothing to run.** An ordinary GitOps sync creates the account and rolls the
Deployment onto it. It grants nothing: there is no Role and no RoleBinding,
because `iam` calls no Kubernetes API.

The one thing to know before reverting: if a future change needs `iam` to call
the API server, the token mount has to be turned back on in **two** places — this
chart's `serviceaccount.yaml` and the pod spec — because the pod spec wins where
they disagree.

## The inheritable setting — this image before any -db that enforces it (ledger 532)

`iam` now carries ADR-0522's `owner_reads_own_record` outward on
`ResolveCredential` and writes one level of it through `SetInheritedSetting`.
**Nothing to run against the cluster from here**, and nothing in this repository
changes what the running deployment does until a `-db` starts reading the
setting.

**The ordering is not symmetric.** Deploy this image before any `-db` that
enforces the setting:

- **This image against a `-db` that does not read the setting yet**: unchanged
  behaviour. The setting travels on the response and nothing consumes it.
- **A `-db` that enforces the setting, under an `iam` image that predates this**:
  the field is never populated, so the organisation's value arrives
  `SETTING_VALUE_UNSPECIFIED`. That is `INVALID_ARGUMENT` at the reader rather
  than a silent fall back to the strict policy, which is the refusal ADR-0522
  exists to make writable. Reads fail loudly instead of quietly narrowing.

**The new verb is inert today, and the ordering for it runs the other way.**
`iam` serves `SetInheritedSetting` on this image, and every call to it fails
today, on two independent counts:

- `iam-db` is pinned at proto **v1.8.0**, and its `IamDbService` declares
  thirteen RPCs with no `SetInheritedSetting`. The forward from `iam` therefore
  fails `UNIMPLEMENTED`, which the caller sees as `UNIMPLEMENTED` with the fixed
  message `the iam-db call failed`. The verb stays inert until `iam-db` pins
  **v1.9.0 or later and implements the RPC**.
- `gateway` is pinned at proto **v1.6.0**, and names neither
  `SetInheritedSetting` nor `owner_reads_own_record`. Nothing exposes the verb to
  an administrator, and the field reaches no reader, until `gateway` pins
  **v1.9.0 or later** as well.

So the write path needs `iam-db` first and the read path needs `gateway`, both
**after** this image rather than before it. Neither is a reason to hold this
image back: an inert verb changes nothing that runs today.

**A policy change is not instant, and there is no event to cut it short.** The
setting travels on the credential the gateway caches, and an organisation-level
write touches every cached credential in the deployment. No invalidation subject
on this contract says so — the ones `iam` publishes are keyed on a `user_id` a
setting write does not carry. **A deployment that tightens this policy waits the
cache out**, bounded by `credentialCache.ttlSeconds`.

**The write is unattributable, and that is a property of the contract.**
`SetInheritedSetting` carries no attested caller identity, in common with every
administrative RPC on this service. The authorisation check is the gateway's, on
D73's admin flag. **D73's bootstrap token must NOT be extended to this verb** —
it reaches `CreateUser` and `SetUserAdmin` and nothing else, and a token that
exists to create the first admin must not rewrite the read policy for the whole
deployment before an admin exists to notice.

**A release is needed for any of this to run anywhere.** Merging publishes no
image; a `v*` tag does.
