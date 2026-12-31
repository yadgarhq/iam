"""`rotateKeys`: the manual `iam rotate-keys` Job (ADR-0989, yaadgaar 1477).

Run with every iam replica scaled to 0 and the store backed up. The Job dials
iam-db exactly as the Deployment does (same env, same CA and client
certificate, so iam-db's `iam-caller` gate admits it, ADR-0972), mounts the
OLD key set from `keysSecret` and the NEW one from `rotateKeys.newKeysSecret`,
and runs once (`backoffLimit: 0`).

THE LABEL DECISION. iam-db's NetworkPolicy admits callers by `app: <client>`
(default `[iam]`), and that label is also the Deployment's selector. The Job
pod carries `app: iam`, so every iam-db policy already deployed admits it with
no change to iam-db, the parent chart or argocd. What the shared label could
pull in is held off here: the Service targets the NAMED port `grpc`, and the
Job container declares no ports, so no EndpointSlice ever lists the Job pod;
a ReplicaSet never adopts a pod another controller owns; the ScaledObject
scales the Deployment, not pods. `app.kubernetes.io/component: rotate-keys`
tells the Job pod apart for an operator.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "chart"
CI_VALUES = CHART / "ci" / "values.yaml"
NEW = "iam-keys-next"
ON = ("--set", "rotateKeys.enabled=true", "--set", f"rotateKeys.newKeysSecret={NEW}")
CLIENT_CERT = (
    "--set",
    "iamDb.tls.clientCertSecret=iam-client-tls",
    "--set",
    "iamDb.tls.clientKeySecretKey=tls.key",
)


def helm(*arguments: str) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("helm")
    # NOT A SKIP (ADR-0650): a pass reported without helm is a pass nobody earned.
    assert binary, "helm is not on PATH; install it rather than skipping"
    return subprocess.run([binary, *arguments], capture_output=True, text=True)


def render(*arguments: str) -> subprocess.CompletedProcess[str]:
    return helm("template", "x", str(CHART), "-f", str(CI_VALUES), *arguments)


def kinds(stdout: str, kind: str) -> list[dict]:
    return [
        d for d in yaml.safe_load_all(stdout) if isinstance(d, dict) and d.get("kind") == kind
    ]


def rendered(*arguments: str) -> tuple[dict, dict]:
    done = render(*ON, *arguments)
    assert done.returncode == 0, done.stderr
    jobs = kinds(done.stdout, "Job")
    assert len(jobs) == 1, f"expected one Job, rendered {len(jobs)}"
    deployments = kinds(done.stdout, "Deployment")
    assert len(deployments) == 1
    return jobs[0], deployments[0]


def container(workload: dict) -> dict:
    containers = workload["spec"]["template"]["spec"]["containers"]
    assert len(containers) == 1
    return containers[0]


def env(workload: dict) -> dict[str, str]:
    return {e["name"]: e.get("value") for e in container(workload).get("env", [])}


def iam_db_env(workload: dict) -> dict[str, str]:
    return {k: v for k, v in env(workload).items() if k.startswith("IAM_DB_")}


def volumes(workload: dict) -> dict[str, dict]:
    return {v["name"]: v for v in workload["spec"]["template"]["spec"].get("volumes", [])}


def mounts(workload: dict) -> dict[str, dict]:
    return {m["name"]: m for m in container(workload).get("volumeMounts", [])}


# ── OFF BY DEFAULT ───────────────────────────────────────────────────────────


def test_the_chart_ships_the_job_off():
    shipped = yaml.safe_load((CHART / "values.yaml").read_text())
    assert shipped["rotateKeys"]["enabled"] is False
    assert shipped["rotateKeys"]["newKeysSecret"] == ""


def test_the_default_render_has_no_job():
    done = render()
    assert done.returncode == 0, done.stderr
    assert kinds(done.stdout, "Job") == []


# ── THE JOB ──────────────────────────────────────────────────────────────────


def test_the_job_runs_rotate_keys_once():
    job, _ = rendered()
    assert job["spec"]["backoffLimit"] == 0
    assert job["spec"]["template"]["spec"]["restartPolicy"] == "Never"
    assert container(job)["args"] == ["rotate-keys"]


def test_the_job_mounts_the_old_and_the_new_keys():
    job, deployment = rendered()
    assert env(job)["ROTATE_KEYS_OLD_DIR"] == "/var/run/secrets/iam-keys-old"
    assert env(job)["ROTATE_KEYS_NEW_DIR"] == "/var/run/secrets/iam-keys-new"
    assert volumes(job)["keys-old"]["secret"]["secretName"] == (
        volumes(deployment)["keys"]["secret"]["secretName"]
    )
    assert volumes(job)["keys-new"]["secret"]["secretName"] == NEW
    assert mounts(job)["keys-old"] == {
        "name": "keys-old",
        "mountPath": "/var/run/secrets/iam-keys-old",
        "readOnly": True,
    }
    assert mounts(job)["keys-new"] == {
        "name": "keys-new",
        "mountPath": "/var/run/secrets/iam-keys-new",
        "readOnly": True,
    }


def test_the_job_dials_iam_db_exactly_as_the_deployment_does():
    """Every IAM_DB_* variable but the request timeout, and both TLS volumes
    and mounts, byte for byte. The client certificate is what iam-db's
    `iam-caller` gate admits (ADR-0972)."""
    job, deployment = rendered(*CLIENT_CERT)
    ours, theirs = iam_db_env(job), iam_db_env(deployment)
    ours.pop("IAM_DB_REQUEST_TIMEOUT_SECONDS")
    theirs.pop("IAM_DB_REQUEST_TIMEOUT_SECONDS")
    assert ours == theirs
    assert "IAM_DB_TLS_CLIENT_CERT_FILE" in ours, "the client certificate is rendered"
    for name in ("iam-db-ca", "iam-db-client-cert"):
        assert volumes(job)[name] == volumes(deployment)[name], name
        assert mounts(job)[name] == mounts(deployment)[name], name


def test_the_job_dials_iam_db_in_cleartext_when_the_deployment_does():
    job, deployment = rendered("--set", "iamDb.tls.enabled=false")
    assert env(job)["IAM_DB_TLS_ENABLED"] == "0"
    assert "iam-db-ca" not in volumes(job)
    assert "iam-db-ca" not in volumes(deployment)


def test_the_job_has_its_own_request_timeout_defaulting_to_the_dial_ceiling():
    job, deployment = rendered()
    assert env(job)["IAM_DB_REQUEST_TIMEOUT_SECONDS"] == "59"
    assert env(deployment)["IAM_DB_REQUEST_TIMEOUT_SECONDS"] == "14"
    job, _ = rendered("--set", "rotateKeys.requestTimeoutSeconds=30")
    assert env(job)["IAM_DB_REQUEST_TIMEOUT_SECONDS"] == "30"


def test_the_job_reads_nothing_the_service_reads():
    """No listener, no broker, no service key mount: the Job serves nothing."""
    job, _ = rendered()
    names = set(env(job))
    assert names == {
        "ROTATE_KEYS_OLD_DIR",
        "ROTATE_KEYS_NEW_DIR",
        *iam_db_env(job),
    }, names
    assert "keys" not in volumes(job)


def test_the_job_carries_the_deployments_identity_and_hardening():
    job, deployment = rendered()
    ours, theirs = job["spec"]["template"]["spec"], deployment["spec"]["template"]["spec"]
    for key in ("serviceAccountName", "automountServiceAccountToken", "securityContext"):
        assert ours[key] == theirs[key], key
    assert ours["automountServiceAccountToken"] is False
    for key in ("image", "imagePullPolicy", "securityContext", "resources"):
        assert container(job)[key] == container(deployment)[key], key


def test_the_job_pod_is_admitted_by_iam_dbs_policy_and_selected_by_no_service():
    """THE LABEL DECISION (module docstring). `app: iam` is what iam-db's
    NetworkPolicy admits; no port named `grpc` is what keeps the Service's
    EndpointSlices from listing the pod."""
    job, deployment = rendered()
    labels = job["spec"]["template"]["metadata"]["labels"]
    assert labels["app"] == deployment["spec"]["selector"]["matchLabels"]["app"] == "iam"
    assert labels["app.kubernetes.io/component"] == "rotate-keys"
    assert "ports" not in container(job), "a named port would put the pod behind the Service"
    done = render(*ON)
    (service,) = kinds(done.stdout, "Service")
    assert [p["targetPort"] for p in service["spec"]["ports"]] == ["grpc"]
    annotations = job["spec"]["template"]["metadata"].get("annotations") or {}
    assert "prometheus.io/scrape" not in annotations, "the Job serves no metrics"


# ── REFUSALS ─────────────────────────────────────────────────────────────────


def test_enabled_without_a_new_keys_secret_is_refused_by_name():
    for raw in ["", "null"]:
        done = render("--set", "rotateKeys.enabled=true", "--set", f"rotateKeys.newKeysSecret={raw}")
        assert done.returncode != 0, raw
        assert "rotateKeys.newKeysSecret" in done.stderr, done.stderr


def test_the_new_keys_secret_equal_to_keys_secret_is_refused():
    done = render("--set", "rotateKeys.enabled=true", "--set", "rotateKeys.newKeysSecret=iam-keys")
    assert done.returncode != 0
    assert "rotateKeys.newKeysSecret" in done.stderr and "keysSecret" in done.stderr, done.stderr


def test_a_non_boolean_toggle_is_refused_by_name():
    for flag, raw in [("--set-string", "true"), ("--set-string", "false"), ("--set", "1")]:
        done = render(flag, f"rotateKeys.enabled={raw}", "--set", f"rotateKeys.newKeysSecret={NEW}")
        assert done.returncode != 0, raw
        assert "rotateKeys.enabled" in done.stderr, done.stderr


def test_a_non_map_block_is_refused_by_name():
    done = render("--set", "rotateKeys=on")
    assert done.returncode != 0
    assert "rotateKeys" in done.stderr, done.stderr


def test_the_request_timeout_outside_the_dial_bounds_is_refused():
    for raw in ["13", "60"]:
        done = render(*ON, "--set", f"rotateKeys.requestTimeoutSeconds={raw}")
        assert done.returncode != 0, raw
        assert "requestTimeoutSeconds" in done.stderr, done.stderr


def test_the_schema_closes_the_block():
    schema = json.loads((CHART / "values.schema.json").read_text())
    block = schema["properties"]["rotateKeys"]
    assert block["additionalProperties"] is False
    assert block["properties"]["requestTimeoutSeconds"] == {
        "type": "integer",
        "minimum": 14,
        "maximum": 59,
    }
    done = render(*ON, "--set", "rotateKeys.newKeySecret=x")
    assert done.returncode != 0
    assert "newKeySecret" in done.stderr, done.stderr
