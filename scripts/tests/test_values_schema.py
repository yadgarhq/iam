"""`chart/values.schema.json` CLOSES THIS CHART'S OWN KEY SET (ADR-0847, ADR-0850, ledger 990).

Before this file, `chart/values.yaml` had no schema at all: a typo anywhere in a
values file — `autoscalng`, `autoscaling.enabeld`, `networkPolicy.scrapeFrom.namespac`
— rendered successfully and silently did nothing, because helm merges an unknown
key into `.Values` and no template ever reads it back. Measured on `origin/main`
before this change: `helm template x chart -f <root-typo.yaml>` exits 0. That is
the defect this schema closes.

CLOSURE IS PER CHART. This file declares and closes only what THIS chart owns:
every block in `chart/values.yaml`, plus `global` (which helm injects into every
subchart; this chart reads only `global.hostname`, in `templates/_hostname.tpl`)
and the two EXTRAS templates read that
`values.yaml` does not state. It says nothing about any other chart's key set —
ADR-0850 is explicit that closure is local.

TYPES ARE NOT THIS FILE'S JOB (ADR-0847). Every leaf here is `{}`: no `type`, no
`enum`, no `default`, no `required`. `templates/render-checks.yaml` owns the shape
of `autoscaling` and `autoscaling.enabled` (ledger 1135, `kindIs "map"` /
`kindIs "bool"`, both `hasKey`-guarded first), and this suite's render-neutrality
cases below exist to prove the schema stays out of that check's way rather than
pre-empting it with a `type` line that would refuse the chart's own default
render the day a value's shape changed.

THE TWO EXCEPTIONS (ADR-0845, C-SVb): `tls.enabled` and `iamDb.tls.enabled` now
carry `type: boolean`, and their parent blocks carry `required: [enabled]`.
The binary has no compiled-in default for either `LISTEN_TLS_ENABLED` or
`IAM_DB_TLS_ENABLED` any more, so this chart can have none for the values
that render them either — `required` alone passes a null value through
(K-1), which is why the leaf keeps its type too. `REQUIRED_NO_DEFAULT` below
is this pair, excluded from the untyped-leaf census for the reason stated on
it.

AND `tls.clientAuth` (ADR-0854, B-U5): `tls` carries it in `required`, for the
same reason as the pair, but the leaf stays an untyped `{}` (coordinator ruling
R1, ADR-0847) — a `type` or `enum` would pre-empt the render check's named
sentences for a bare `off`, a non-string and an unknown mode.
`REQUIRED_NO_DEFAULT_MODES` below.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "chart"
SCHEMA_PATH = CHART / "values.schema.json"
CI_VALUES = CHART / "ci" / "values.yaml"

# Blocks `values.yaml` holds as real mappings but this schema leaves UNCONSTRAINED
# (declared as `{}`, no `properties`, no closure) — `global` because helm injects it
# into every subchart whether read or not, `resources` and `rollingUpdate` because
# their shape is the Kubernetes API's own and this chart only forwards them.
OPEN_PATHS = ("global", "resources", "rollingUpdate")

# Leaves the schema declares that `chart/values.yaml` does not state at all — read
# straight off the templates (`grep -rhoE '\.Values(\.[A-Za-z0-9_-]+)+' templates`):
# `image.digest` is rewritten at package time by ci-release (D65, `deployment.yaml`);
# `networkPolicy.scrapeFrom.namespace` is read by `networkpolicy.yaml`, and
# `values.yaml` ships the parent block empty (`scrapeFrom: {}`).
#
# `tls.clientCaSecret` and `tls.clientCaSecretKey` join this set (B-U5E
# expand, kept by B-U5): optional, read only when `tls.enabled` is true and
# `clientCaSecret` names a Secret, and there is nothing for `values.yaml` to
# default — same shape as `image.digest` above (a template reads it; nothing
# ships it). `tls.clientAuth` LEFT this set for `REQUIRED_NO_DEFAULT_MODES`
# when B-U5 made it required.
#
EXTRAS = (
    "image.digest",
    "networkPolicy.scrapeFrom.namespace",
    "tls.clientCaSecret",
    "tls.clientCaSecretKey",
)

# `tls.enabled`, `iamDb.tls.enabled` (ADR-0845, C-SVb) and, from B-N3
# (ADR-0852, ADR-0885), `nats.tls.enabled`: leaves `values.yaml` DELIBERATELY
# ships no value for, because the knob's own absence is the property the
# schema exists to catch — a chart default here would be one more
# compiled-in default under the exact rule this unit enforces on the binary.
# Excluded from the values.yaml half of the key-set census (there is no
# value to find there) and from the untyped-leaf census below (the leaf
# keeps `type: boolean`, K-1). NOT an EXTRA: an extra is a key `values.yaml`
# omits by design with NO constraint attached; these three are omitted by
# design AND an adopter MUST choose one of exactly two values.
#
# `nats.tls`'s OTHER leaves (`caSecret`, `caSecretKey`, `clientCertSecret`,
# `clientCertSecretKey`, `clientKeySecretKey`) are untyped and carry real
# defaults in `values.yaml`, the same shape `iamDb.tls`'s equivalents take —
# so none of them join EXTRAS or REQUIRED_NO_DEFAULT; the census below finds
# them in `values.yaml` like any other leaf.
REQUIRED_NO_DEFAULT = ("tls.enabled", "iamDb.tls.enabled", "nats.tls.enabled")

# `tls.clientAuth` (B-U5, ADR-0854 extending ADR-0845): required with no
# default like the switches above, but a MODE rather than a switch, and its
# shape is the render check's to refuse BY NAME (coordinator ruling R1,
# ADR-0847): the leaf stays an untyped `{}` and only `required` is the
# schema's. A `type: string` would refuse a bare `off` (read as false) with
# helm's wording instead of the sentence telling the adopter to quote it; an
# `enum` would do the same to an unknown mode. Same exclusions as
# `REQUIRED_NO_DEFAULT`, for the same reasons.
REQUIRED_NO_DEFAULT_MODES = ("tls.clientAuth",)


def schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text())


def chart_values() -> dict:
    return yaml.safe_load((CHART / "values.yaml").read_text())


def helm(*arguments: str) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("helm")
    # NOT A SKIP (ADR-0650): a pass reported without helm is a pass nobody earned.
    assert binary, (
        "helm is not on PATH. This suite renders the chart — install helm rather "
        "than letting it report a pass it did not earn."
    )
    return subprocess.run([binary, *arguments], capture_output=True, text=True)


def render(chart: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    # `-f <chart>/ci/values.yaml` FIRST, ALWAYS, WHEN THE FILE EXISTS (ADR-0845,
    # C-SVb): `tls.enabled` and `iamDb.tls.enabled` carry no default any
    # more, so every bare render in this file needs the baseline this
    # chart's own `ci/values.yaml` states — read relative to WHICHEVER
    # `chart` directory is passed in, because some callers here render a
    # mutated COPY of the chart under a temp path, not the module-level
    # `CHART` constant. First, not last, so a case-specific `--values`/`--set`
    # in `*arguments` still wins on any key the two happen to share.
    ci_values = chart / "ci" / "values.yaml"
    override = ("-f", str(ci_values)) if ci_values.is_file() else ()
    return helm("template", "x", str(chart), *override, *arguments)


def objects(stdout: str) -> list[dict]:
    return [
        document
        for document in yaml.safe_load_all(stdout)
        if isinstance(document, dict) and document.get("apiVersion")
    ]


def values_file(path: Path, body) -> Path:
    path.write_text(body if isinstance(body, str) else yaml.safe_dump(body))
    return path


# ── STRUCTURAL, PURE (no helm) ───────────────────────────────────────────────


def declared_values_leaves(values: dict, open_paths=OPEN_PATHS, prefix: str = "") -> list[str]:
    """Every leaf path `values.yaml` states, stopping at an open path or an empty
    mapping rather than recursing into it. PURE.

    An open path (`OPEN_PATHS`) is a leaf for this purpose whatever it holds today
    — this schema makes no promise about what is under it. An empty mapping
    (`networkPolicy.scrapeFrom: {}`) is a leaf too: whether the schema later turns
    it into a closed block (because an EXTRA was declared under it) or leaves it
    `{}` is a question for `schema_leaves`/`EXTRAS`, not for this walk.
    """
    leaves: list[str] = []
    for key, value in values.items():
        path = f"{prefix}.{key}" if prefix else key
        if path in open_paths or not isinstance(value, dict) or not value:
            leaves.append(path)
        else:
            leaves.extend(declared_values_leaves(value, open_paths, path))
    return leaves


def schema_leaves(properties: dict, prefix: str = "") -> list[str]:
    """Every schema LEAF path — a node with no nested `properties` — dotted. PURE."""
    leaves: list[str] = []
    for key, subschema in (properties or {}).items():
        path = f"{prefix}.{key}" if prefix else key
        nested = (subschema or {}).get("properties")
        if isinstance(nested, dict) and nested:
            leaves.extend(schema_leaves(nested, path))
        else:
            leaves.append(path)
    return leaves


def every_object_with_properties(properties: dict, prefix: str = ""):
    """`(path, subschema)` for every node in the tree that declares `properties`."""
    for key, subschema in (properties or {}).items():
        path = f"{prefix}.{key}" if prefix else key
        nested = (subschema or {}).get("properties")
        if isinstance(nested, dict) and nested:
            yield path, subschema
            yield from every_object_with_properties(nested, path)


def node_at(doc: dict, path: str):
    """The schema node at a dotted path, walking `properties`, or `None`. PURE."""
    cursor = doc
    for step in path.split("."):
        properties = cursor.get("properties")
        if not isinstance(properties, dict) or step not in properties:
            return None
        cursor = properties[step]
    return cursor


def closed_at_every_level_failures(doc: dict) -> list[str]:
    """Every object with `properties` — root included — carries
    `additionalProperties: false`. No path is exempted: every open map this chart
    declares (`OPEN_PATHS`) is `{}`, with no `properties` at all, so this check
    never reaches one — `open_paths_stay_open_failures` is the gate on those.
    """
    failures = []
    if doc.get("additionalProperties") is not False:
        failures.append("root `additionalProperties` is not `false`")
    for path, subschema in every_object_with_properties(doc.get("properties", {})):
        if subschema.get("additionalProperties") is not False:
            failures.append(f"{path}: `additionalProperties` is not `false`")
    return failures


def global_declared_failures(doc: dict) -> list[str]:
    if node_at(doc, "global") is None:
        failures = ["`global` is not declared at the root"]
    else:
        failures = []
    return failures


def open_paths_stay_open_failures(doc: dict) -> list[str]:
    """Each of `OPEN_PATHS` is declared as a bare, unconstrained `{}` — no
    `properties`, no `additionalProperties`. A path CLOSED into a block still
    satisfies `closed_at_every_level_failures` (a closed empty block is still
    closed), so this is the only gate that would redden if `resources` or
    `rollingUpdate` or `global` were turned into a closed block instead of left
    open.
    """
    failures = []
    for path in OPEN_PATHS:
        node = node_at(doc, path)
        if node != {}:
            failures.append(f"{path} is declared as {node!r}, not the open map `{{}}`")
    return failures


def every_values_leaf_declared_failures(doc: dict, values: dict) -> list[str]:
    """Every leaf `values.yaml` states resolves to SOME node in the schema —
    closed block or bare leaf, it does not matter which. A leaf with no node at
    all is a key the chart ships that the schema would refuse outright.
    """
    failures = []
    for path in declared_values_leaves(values):
        if node_at(doc, path) is None:
            failures.append(f"{path} is in values.yaml and not declared in the schema")
    return failures


def every_extra_declared_failures(doc: dict) -> list[str]:
    failures = []
    for path in EXTRAS:
        if node_at(doc, path) is None:
            failures.append(f"{path} is an EXTRA and not declared in the schema")
    return failures


def every_schema_leaf_is_known_failures(doc: dict, values: dict) -> list[str]:
    """The reverse of `every_values_leaf_declared_failures`: every schema LEAF is
    either a `values.yaml` leaf, a declared EXTRA, a REQUIRED_NO_DEFAULT key,
    or an open path — never a phantom key nobody asked for.
    """
    known = (
        set(declared_values_leaves(values))
        | set(EXTRAS)
        | set(OPEN_PATHS)
        | set(REQUIRED_NO_DEFAULT)
        | set(REQUIRED_NO_DEFAULT_MODES)
    )
    failures = []
    for path in schema_leaves(doc.get("properties", {})):
        if path not in known:
            failures.append(
                f"{path} is a schema leaf that is in none of: values.yaml, EXTRAS, "
                "OPEN_PATHS, REQUIRED_NO_DEFAULT, REQUIRED_NO_DEFAULT_MODES"
            )
    return failures


def required_no_default_mode_failures(doc: dict) -> list[str]:
    """The mode half of K-1: each leaf in `REQUIRED_NO_DEFAULT_MODES` is in its
    parent's `required` list AND stays the untyped `{}` (ruling R1). A `type`
    or `enum` added here would pre-empt the render check's named sentences, so
    it is refused as surely as a dropped `required`."""
    failures = []
    for path in REQUIRED_NO_DEFAULT_MODES:
        node = node_at(doc, path)
        if node != {}:
            failures.append(
                f"{path} must be the untyped leaf {{}} so the render check names the "
                f"refusal (ruling R1, ADR-0847): {node!r}"
            )
        parent_path, _, leaf = path.rpartition(".")
        parent = node_at(doc, parent_path) if parent_path else doc
        if parent is None or leaf not in (parent.get("required") or []):
            failures.append(
                f"'{path}' is not in its parent block '{parent_path}'s `required` list"
            )
    return failures


def required_no_default_failures(doc: dict) -> list[str]:
    """ADR-0845's K-1: `required` ALONE passes a null value, so a leaf in
    `REQUIRED_NO_DEFAULT` must carry both `type: boolean` AND appear in its
    parent block's own `required` list — either half dropped lets the
    knob's absence (or a null) reach the template unrefused by the schema.
    """
    failures = []
    for path in REQUIRED_NO_DEFAULT:
        node = node_at(doc, path)
        if node != {"type": "boolean"}:
            failures.append(f"{path} is not declared as {{'type': 'boolean'}}: {node!r}")
        parent_path, _, leaf = path.rpartition(".")
        parent = node_at(doc, parent_path) if parent_path else doc
        if parent is None or leaf not in (parent.get("required") or []):
            failures.append(
                f"'{path}' is not in its parent block '{parent_path}'s `required` list"
            )
    return failures


def test_the_schema_is_closed_at_every_level():
    failures = closed_at_every_level_failures(schema())
    assert failures == [], "\n".join(failures)


def test_global_is_declared():
    failures = global_declared_failures(schema())
    assert failures == [], "\n".join(failures)


def test_the_open_paths_stay_open():
    failures = open_paths_stay_open_failures(schema())
    assert failures == [], "\n".join(failures)


def test_every_values_yaml_leaf_is_declared():
    failures = every_values_leaf_declared_failures(schema(), chart_values())
    assert failures == [], "\n".join(failures)


def test_every_extra_is_declared():
    failures = every_extra_declared_failures(schema())
    assert failures == [], "\n".join(failures)


def test_every_schema_leaf_is_known():
    failures = every_schema_leaf_is_known_failures(schema(), chart_values())
    assert failures == [], "\n".join(failures)


def test_the_required_no_default_leaves_are_typed_boolean_and_required():
    failures = required_no_default_failures(schema())
    assert failures == [], "\n".join(failures)


def test_the_request_timeout_is_a_bounded_required_integer():
    """ADR-0925 Q-C1, ledger 1490: `iamDb.requestTimeoutSeconds` ships a default
    (30) but is typed, bounded 14..=59 and `required`. The bounds are
    `yadgar_dial`'s; `tests/chart_request_timeout.rs` holds them to the pin."""
    block = schema()["properties"]["iamDb"]
    assert block["properties"]["requestTimeoutSeconds"] == {
        "type": "integer",
        "minimum": 14,
        "maximum": 59,
    }
    assert "requestTimeoutSeconds" in block["required"]


def test_the_required_no_default_modes_are_untyped_and_required():
    failures = required_no_default_mode_failures(schema())
    assert failures == [], "\n".join(failures)


def test_mutation_dropping_client_auth_from_required_reddens():
    mutated = copy.deepcopy(schema())
    mutated["properties"]["tls"]["required"] = ["enabled"]
    assert required_no_default_mode_failures(mutated) != []


def test_mutation_adding_a_client_auth_type_or_enum_reddens():
    for node in (
        {"type": "string"},
        {"enum": ["off", "optional", "required"]},
        {"type": "string", "enum": ["off", "optional", "required"]},
    ):
        mutated = copy.deepcopy(schema())
        mutated["properties"]["tls"]["properties"]["clientAuth"] = node
        assert required_no_default_mode_failures(mutated) != []


def test_every_required_no_default_key_has_no_default_in_values_yaml():
    """The other half of what `REQUIRED_NO_DEFAULT` claims: `values.yaml`
    really does not set it. A key that crept back into `values.yaml` would
    still pass `test_every_values_yaml_leaf_is_declared` (it would simply be
    a values.yaml leaf that is also a schema leaf), so this is the test that
    would catch it.
    """
    values = chart_values()
    for path in REQUIRED_NO_DEFAULT + REQUIRED_NO_DEFAULT_MODES:
        node = values
        present = True
        for step in path.split("."):
            if not isinstance(node, dict) or step not in node:
                present = False
                break
            node = node[step]
        assert not present, (
            f"{path} is in REQUIRED_NO_DEFAULT but values.yaml sets it — "
            "ADR-0845 asks for no default, not merely an unenforced one"
        )


# ── MUTATION CHECKS: each of the four structural gates above must redden ────


def test_deleting_root_additionalProperties_reddens():
    mutated = copy.deepcopy(schema())
    del mutated["additionalProperties"]
    assert closed_at_every_level_failures(mutated) != []


def test_deleting_global_reddens():
    mutated = copy.deepcopy(schema())
    del mutated["properties"]["global"]
    assert global_declared_failures(mutated) != []
    assert open_paths_stay_open_failures(mutated) != []


def test_deleting_an_extra_reddens():
    mutated = copy.deepcopy(schema())
    del mutated["properties"]["image"]["properties"]["digest"]
    assert every_extra_declared_failures(mutated) != []


def test_closing_an_open_map_reddens():
    """`resources` turned into a closed, empty block — still closed by
    `closed_at_every_level_failures`'s own rule, which is exactly why that check
    alone cannot catch this mutation and `open_paths_stay_open_failures` has to.
    """
    mutated = copy.deepcopy(schema())
    mutated["properties"]["resources"] = {"properties": {}, "additionalProperties": False}
    assert closed_at_every_level_failures(mutated) == []
    assert open_paths_stay_open_failures(mutated) != []


def test_mutation_dropping_tls_enabled_required_reddens():
    """ADR-0845's own mutation. Drop `tls.required: [enabled]` and the
    structural test must redden — `required` alone is what a chart
    default's absence depends on; see the render-level half of the same
    property below (`test_dropping_tls_required_degrades_the_bare_lint_message`).
    """
    mutated = copy.deepcopy(schema())
    del mutated["properties"]["tls"]["required"]
    assert required_no_default_failures(mutated) != []


def test_mutation_dropping_tls_enabled_type_reddens():
    """`required` alone passes a null value (K-1); the leaf must keep its
    `type: boolean` too, independently of the `required` mutation above.
    """
    mutated = copy.deepcopy(schema())
    mutated["properties"]["tls"]["properties"]["enabled"] = {}
    assert required_no_default_failures(mutated) != []


def test_mutation_dropping_iam_db_tls_enabled_required_reddens():
    mutated = copy.deepcopy(schema())
    del mutated["properties"]["iamDb"]["properties"]["tls"]["required"]
    assert required_no_default_failures(mutated) != []


def test_mutation_dropping_nats_tls_enabled_required_reddens():
    """B-N3's own version of the mutation above (ADR-0852, ADR-0845)."""
    mutated = copy.deepcopy(schema())
    del mutated["properties"]["nats"]["properties"]["tls"]["required"]
    assert required_no_default_failures(mutated) != []


# ── RENDER, THE RED-CASE TABLE (brief §5) ────────────────────────────────────
# Asserted on the KEY NAME and the PATH FRAGMENT, never on helm's wording: helm
# 3.18.4 prints `- <path>: Additional property X is not allowed`, helm 3.20.2 and
# 4.3.0 print `- at '/<path>': additional properties 'X' not allowed` — measured,
# both forms carry the key and the path, neither is this repository's to own.


def test_the_default_render_is_unchanged():
    """The render-neutrality floor every other case in this file is read
    against. `render()` now carries `chart/ci/values.yaml` (`tls.enabled`
    and `iamDb.tls.enabled` both `true`) by default — ADR-0845 left neither
    a chart default to render bare against — but turning TLS on adds fields
    inside the Deployment manifest, not a new Kubernetes object, so the
    count stays 4.
    """
    result = render(CHART)
    assert result.returncode == 0, result.stderr
    assert len(objects(result.stdout)) == 4


def env_value(manifest: str, name: str) -> str:
    """The `value:` line immediately under `- name: <name>`, stripped. PURE.

    Indentation-agnostic on purpose: this file's env block sits several
    levels deep in the Deployment's containers list, and a literal
    multi-line substring tied to that depth breaks the moment either line's
    indent changes for a reason that has nothing to do with the property
    under test.
    """
    lines = manifest.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == f"- name: {name}":
            return lines[i + 1].strip()
    raise AssertionError(f"{name} is not rendered at all")


# ── RED CASES: `tls.enabled` AND `iamDb.tls.enabled` CARRY NO DEFAULT (ADR-0845) ──
#
# Schema refusals below assert the key AND its path only, never helm's own
# wording (helm 3.18.4 phrases a `required`/`type` miss differently from
# 3.20.2 and 4.3.0 — correction #5 / the C-DB1 gotcha). Render-check
# refusals assert the exact designed sentence, because that text is this
# chart's own and does not vary by helm version.

# THE STABLE WRAPPER both helm 3.18.4 and 4.3.0 print around their own,
# differently-worded, per-leaf message (the C-DB1 gotcha: "tls: enabled is
# required" vs "missing property 'enabled'"). Asserted alongside the key
# and the path on every schema refusal below, never alone and never
# instead of them.
SCHEMA_WRAPPER = "values don't meet the specifications of the schema"

TLS_ENABLED_GUARD_SENTENCE = (
    "iam: tls.enabled must be set to true or false; it renders LISTEN_TLS_ENABLED "
    "(ADR-0845, ADR-0797)"
)
IAM_DB_TLS_ENABLED_GUARD_SENTENCE = (
    "iam: iamDb.tls.enabled must be set to true or false; it renders "
    "IAM_DB_TLS_ENABLED (ADR-0845, ADR-0797)"
)


def test_tls_null_refuses_with_the_designed_guard_sentence(tmp_path):
    """`tls: null` is the one non-absent shape that reaches
    `templates/render-checks.yaml`'s own guard rather than the schema:
    `tls: {enabled: null}` and `tls: {enabled: "true"}` are both caught by
    the schema's `required`/`type: boolean` before any template runs.
    """
    overlay = values_file(tmp_path / "tls-null.yaml", "tls: null\n")
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0, "tls: null must refuse rather than render"
    assert TLS_ENABLED_GUARD_SENTENCE in result.stderr, result.stderr


def test_iam_db_tls_null_refuses_with_the_designed_guard_sentence(tmp_path):
    overlay = values_file(tmp_path / "iamdb-tls-null.yaml", "iamDb:\n  tls: null\n")
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0, "iamDb.tls: null must refuse rather than render"
    assert IAM_DB_TLS_ENABLED_GUARD_SENTENCE in result.stderr, result.stderr


def test_tls_enabled_true_renders_the_variable_unconditionally():
    result = render(CHART, "--set", "tls.enabled=true")
    assert result.returncode == 0, result.stderr
    assert env_value(result.stdout, "LISTEN_TLS_ENABLED") == 'value: "1"'


def test_tls_enabled_false_renders_the_variable_too_rather_than_omitting_it():
    """The chart says "0" OUT LOUD now, because the binary refuses an absent
    value (ADR-0845). ADR-0975: `chart/ci/values.yaml` states `required`, and
    with TLS off the chart ignores it and renders the constant "off" for
    `LISTEN_TLS_CLIENT_AUTH` (the binary refuses it absent, and refuses any
    other value beside a cleartext listener). This is the D80 all-off shape."""
    result = render(CHART, "--set", "tls.enabled=false")
    assert result.returncode == 0, result.stderr
    assert env_value(result.stdout, "LISTEN_TLS_ENABLED") == 'value: "0"'
    assert env_value(result.stdout, "LISTEN_TLS_CLIENT_AUTH") == 'value: "off"'
    assert "LISTEN_TLS_CERT_FILE" not in result.stdout
    assert "LISTEN_TLS_CLIENT_CA_FILE" not in result.stdout


def test_both_switches_false_render_both_variables_as_zero():
    """K-1's own 0/1 case, over BOTH switches this chart carries."""
    result = render(CHART, "--set", "tls.enabled=false", "--set", "iamDb.tls.enabled=false")
    assert result.returncode == 0, result.stderr
    assert env_value(result.stdout, "LISTEN_TLS_ENABLED") == 'value: "0"'
    assert env_value(result.stdout, "IAM_DB_TLS_ENABLED") == 'value: "0"'
    assert env_value(result.stdout, "LISTEN_TLS_CLIENT_AUTH") == 'value: "off"'


# ADR-0975, THE GUARD: lifecycle `ServerTls::from_lookup` reads
# `LISTEN_TLS_CLIENT_AUTH` unconditionally. Absent it refuses to boot
# (`ClientAuthMissing`), and any value but "off" beside a cleartext listener
# refuses too (`ClientAuthWithoutTls`). So with TLS off EVERY user value,
# including none, renders the constant "off".
CLEARTEXT_CLIENT_AUTH_SHAPES = (
    ("off", 'tls: {enabled: false, clientAuth: "off"}\n'),
    ("required", 'tls: {enabled: false, clientAuth: "required"}\n'),
    ("optional", 'tls: {enabled: false, clientAuth: "optional"}\n'),
    ("bogus", 'tls: {enabled: false, clientAuth: "bogus"}\n'),
    ("wrong-case", 'tls: {enabled: false, clientAuth: "Required"}\n'),
    ("unquoted-off", "tls: {enabled: false, clientAuth: off}\n"),
    ("number", "tls: {enabled: false, clientAuth: 3}\n"),
    ("list", "tls: {enabled: false, clientAuth: [required]}\n"),
    ("null", "tls: {enabled: false, clientAuth: null}\n"),
    ("required-no-ca", 'tls: {enabled: false, clientAuth: "required", clientCaSecret: ""}\n'),
)


def test_with_tls_off_every_client_auth_value_renders_the_constant_off(tmp_path):
    """MUTATION: moving the env var back under `{{- if .Values.tls.enabled }}`
    turns every row red, and so does rendering the user's value on the cleartext
    side."""
    failures = []
    for label, body in CLEARTEXT_CLIENT_AUTH_SHAPES:
        overlay = values_file(tmp_path / f"{label}.yaml", body)
        result = render(CHART, "--values", str(overlay))
        if result.returncode != 0:
            failures.append(f"{label}: refused: {result.stderr.strip()[:200]}")
            continue
        if env_value(result.stdout, "LISTEN_TLS_CLIENT_AUTH") != 'value: "off"':
            failures.append(f"{label}: did not render the constant off")
        if "- name: LISTEN_TLS_CLIENT_CA_FILE" in result.stdout:
            failures.append(f"{label}: rendered a client CA beside a cleartext listener")
    assert failures == [], "\n".join(failures)


def test_with_tls_off_the_schema_still_requires_the_client_auth_key():
    """The key stays in `tls.required`, so deleting it is a schema refusal even
    with TLS off. That is the one shape the constant cannot cover."""
    result = bare("--set", "tls.enabled=false", "--set", "iamDb.tls.enabled=false",
                  "--set", "nats.tls.enabled=false")
    assert result.returncode != 0
    assert SCHEMA_WRAPPER in result.stderr and "clientAuth" in result.stderr, result.stderr


def test_iam_db_switch_false_renders_its_variable_as_zero():
    """K-1's 0/1 case over the switch that can still be false."""
    result = render(CHART, "--set", "tls.enabled=true", "--set", "iamDb.tls.enabled=false")
    assert result.returncode == 0, result.stderr
    assert env_value(result.stdout, "LISTEN_TLS_ENABLED") == 'value: "1"'
    assert env_value(result.stdout, "IAM_DB_TLS_ENABLED") == 'value: "0"'


def test_both_switches_true_render_both_variables_as_one():
    result = render(CHART, "--set", "tls.enabled=true", "--set", "iamDb.tls.enabled=true")
    assert result.returncode == 0, result.stderr
    assert env_value(result.stdout, "LISTEN_TLS_ENABLED") == 'value: "1"'
    assert env_value(result.stdout, "IAM_DB_TLS_ENABLED") == 'value: "1"'


def test_tls_enabled_wrong_type_is_refused_by_the_schema_naming_key_and_path(tmp_path):
    overlay = values_file(tmp_path / "wrong-type.yaml", {"tls": {"enabled": "true"}})
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0, result.stdout
    assert SCHEMA_WRAPPER in result.stderr, result.stderr
    assert "enabled" in result.stderr
    assert "tls" in result.stderr


def test_tls_enabled_null_is_refused_by_the_schema_naming_the_key(tmp_path):
    """`enabled: null` is NOT the same shape as the whole block set to
    null, above: `values.yaml` carries no default for `enabled` any more,
    so helm's null-key-deletion (which only drops a key the chart's OWN
    defaults also set) does not apply to it — the null survives into the
    merged values as a value, and the schema refuses it as the wrong type
    rather than as a missing key.
    """
    overlay = values_file(tmp_path / "null-enabled.yaml", {"tls": {"enabled": None}})
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0, result.stdout
    assert SCHEMA_WRAPPER in result.stderr, result.stderr
    assert "enabled" in result.stderr


def test_dropping_tls_required_degrades_the_bare_lint_message(tmp_path):
    """MUTATION. A fresh copy of the WHOLE chart, because `-f` cannot
    replace `values.schema.json` itself — only editing the file on disk can.

    MEASURED (project-db#54, and reproduced here): with the render
    UNCONDITIONAL (`ternary` rather than `if`), dropping `required` does
    NOT let a bare `helm lint --strict` pass. `enabled` is truly absent
    once there is no chart default behind it, so the render-check's own
    `hasKey` guard still fires its `fail` — but `lint` grades a template
    `fail` as INFO, never ERROR, and keeps rendering anyway. What then
    throws the ACTUAL error is sprig's own `ternary`, handed a non-bool
    (`nil`) third argument. The exit code does not move; the MESSAGE an
    operator reads degrades from this chart's own named sentence to
    sprig's. That degradation, not red-vs-green, is the property
    `required` buys and this asserts.

    ASSERTED ON THE WRAPPER SENTENCE ("values don't meet the specifications
    of the schema(s)"), NEVER ON HELM'S OWN PER-LEAF WORDING (the C-DB1
    gotcha): helm 4.3.0 prints "missing property 'enabled'", helm 3.18.4
    prints "tls: enabled is required". Both carry the wrapper.
    """
    copy_dir = tmp_path / "chart"
    shutil.copytree(CHART, copy_dir)
    schema_copy = copy_dir / "values.schema.json"
    mutated = json.loads(schema_copy.read_text())
    del mutated["properties"]["tls"]["required"]
    del mutated["properties"]["iamDb"]["properties"]["tls"]["required"]
    # B-N3 (ADR-0852, ADR-0845): `nats.tls.enabled` is REQUIRED_NO_DEFAULT
    # too now, and the mutation must drop every `required` the chart states
    # or the schema wrapper above keeps firing for THIS key while the
    # mutation under test is the other two — masking the degradation this
    # case exists to prove.
    del mutated["properties"]["nats"]["properties"]["tls"]["required"]
    schema_copy.write_text(json.dumps(mutated))

    # BARE, NO `-f CI_VALUES` — the whole point is the chart with no
    # override, the shape an adopter who has not yet read `chart/ci/
    # values.yaml` runs.
    before = helm("lint", "--strict", str(CHART))
    after = helm("lint", "--strict", str(copy_dir))

    assert before.returncode != 0, "the unmutated chart's bare lint must already refuse"
    assert after.returncode != 0, "dropping `required` must not turn the bare lint green"
    assert SCHEMA_WRAPPER in before.stdout + before.stderr, (
        "the unmutated chart must report the schema's own validation wrapper: "
        f"{before.stdout}{before.stderr}"
    )
    assert SCHEMA_WRAPPER not in after.stdout + after.stderr, (
        "dropping `required` on disk should have lost the schema's validation "
        f"wrapper, leaving only the template's own crash: {after.stdout}{after.stderr}"
    )


# ── B-U5: the `tls.clientAuth` CONTRACT (ADR-0854, extending ADR-0845) ──────
#
# REQUIRED, NO DEFAULT. The binary refuses an absent `LISTEN_TLS_CLIENT_AUTH`
# whether TLS is on or off, so the chart refuses an absent `tls.clientAuth`
# and renders the variable UNCONDITIONALLY — outside `tls.enabled`. The
# expand's "not enforced yet" refusal of `optional`/`required` is lifted.
#
# NO GOLDEN AGAINST origin/main (ADR-0874): render neutrality for
# `clientAuth: "off"` is measured at review through the parent render (K-8),
# not asserted here.
#
# WHICH REFUSAL FIRES IS MEASURED, NOT ASSUMED, on helm 4.3.0 and 3.18.4.
# The schema's `required` refuses an ABSENT key, so that case asserts the
# schema's stable wrapper plus the key. Everything else is the render
# check's, by NAME (coordinator ruling R1: the leaf carries no `type` or
# `enum`, so nothing pre-empts it): a bare `off`, any other non-string, an
# unknown mode, and the two cross-key refusals — a verifying mode with TLS
# off, and one with no CA Secret. Those cases assert the exact sentence, and
# none passes `--skip-schema-validation`: the schema runs and lets them by.

CLIENT_AUTH_NOT_A_STRING_SENTENCE = (
    'iam: tls.clientAuth must be set to a quoted string, "off", "optional" or '
    '"required"; it renders LISTEN_TLS_CLIENT_AUTH and has no default. YAML reads a '
    'bare off as false: write `clientAuth: "required"` (ADR-0854, ADR-0845, ADR-0797)'
)
# K1 (ADR-0972): `"off"` is refused by name.
CLIENT_AUTH_OFF_SENTENCE = (
    'iam: tls.clientAuth is "off", which iam refuses while tls.enabled is true: iam admits '
    'a caller by the name in its client certificate, and "off" verifies no certificate, so '
    'every RPC would be refused (ADR-0972). Set tls.clientAuth to "required", and name the client CA in '
    "tls.clientCaSecret and tls.clientCaSecretKey."
)
CLIENT_AUTH_UNKNOWN_SENTENCE = (
    'iam: tls.clientAuth is "{mode}", which is not off, optional or required.'
)

CLIENT_AUTH_WITHOUT_CA_SENTENCE = (
    'iam: tls.clientAuth is "{mode}" but tls.clientCaSecret names no Secret, so there '
    "is no authority to verify a client certificate against. Name the Secret holding "
    "the CA bundle in tls.clientCaSecret; it renders LISTEN_TLS_CLIENT_CA_FILE "
    "(ADR-0854)."
)

# Every switch a bare render needs EXCEPT `tls.clientAuth`, so the absent case
# sees no value from `chart/ci/values.yaml`.
SWITCHES_WITHOUT_CLIENT_AUTH = {
    "tls": {"enabled": True},
    "iamDb": {"tls": {"enabled": True}},
    "nats": {"tls": {"enabled": False}},
}


def bare(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Rendered WITHOUT `chart/ci/values.yaml`, over the arguments only."""
    return helm("template", "x", str(CHART), *arguments)


def test_ci_values_state_client_auth_required_with_the_client_ca():
    """K1 (ADR-0972): the module's own offline gates render with the key
    stated, quoted, at `required`, and the client CA named."""
    ci = yaml.safe_load(CI_VALUES.read_text())
    assert ci["tls"]["clientAuth"] == "required"
    assert ci["tls"]["clientCaSecret"]
    assert ci["tls"]["clientCaSecretKey"]


def test_client_auth_absent_is_refused_by_the_schema_naming_key_and_path(tmp_path):
    overlay = values_file(tmp_path / "absent.yaml", SWITCHES_WITHOUT_CLIENT_AUTH)
    result = bare("-f", str(overlay))
    assert result.returncode != 0, "an absent tls.clientAuth must refuse rather than render"
    assert SCHEMA_WRAPPER in result.stderr, result.stderr
    assert "clientAuth" in result.stderr, result.stderr
    assert "tls" in result.stderr, result.stderr


def test_client_auth_absent_is_refused_by_bare_lint_too():
    """The shape an adopter who has not read `chart/ci/values.yaml` runs."""
    result = helm(
        "lint",
        "--strict",
        str(CHART),
        "--set",
        "tls.enabled=true",
        "--set",
        "iamDb.tls.enabled=true",
    )
    assert result.returncode != 0
    assert "clientAuth" in result.stdout + result.stderr


def test_client_auth_unknown_mode_is_refused_by_name(tmp_path):
    """MUTATION: an `enum` re-added to the schema turns this red — helm's own
    wording would fire instead of the sentence."""
    for mode in ("bogus", "Required", "on"):
        overlay = values_file(
            tmp_path / f"{mode}.yaml", {"tls": {"enabled": True, "clientAuth": mode}}
        )
        result = render(CHART, "--values", str(overlay))
        assert result.returncode != 0, f"clientAuth: {mode} must refuse"
        assert CLIENT_AUTH_UNKNOWN_SENTENCE.format(mode=mode) in result.stderr, result.stderr
        assert SCHEMA_WRAPPER not in result.stderr, result.stderr


def test_client_auth_unquoted_off_is_refused_by_name(tmp_path):
    """UNQUOTED, DELIBERATELY: YAML 1.1 reads a bare `off` as the boolean
    `false`. The render check's `kindIs "string"` guard refuses it with the
    sentence telling the adopter to quote it (convention item 1).

    MUTATION: a `type: string` re-added to the schema turns this red."""
    overlay = values_file(tmp_path / "unquoted-off.yaml", "tls: {enabled: true, clientAuth: off}\n")
    result = render(CHART, "--values", str(overlay))
    assert result.returncode != 0
    assert CLIENT_AUTH_NOT_A_STRING_SENTENCE in result.stderr, result.stderr
    assert SCHEMA_WRAPPER not in result.stderr, result.stderr


def test_client_auth_non_string_is_refused_by_name(tmp_path):
    """Any other non-string — a number, a list, a map — meets the same
    sentence."""
    for shape in ("3", "[off]", "{mode: off}", "true"):
        overlay = values_file(
            tmp_path / "non-string.yaml", f"tls: {{enabled: true, clientAuth: {shape}}}\n"
        )
        result = render(CHART, "--values", str(overlay))
        assert result.returncode != 0, f"clientAuth: {shape} must refuse"
        assert CLIENT_AUTH_NOT_A_STRING_SENTENCE in result.stderr, result.stderr
        assert SCHEMA_WRAPPER not in result.stderr, result.stderr


def test_client_auth_off_is_refused_by_name(tmp_path):
    """K1 (ADR-0972), the constructed red case. `"off"` with TLS on is refused
    whatever sits beside it: a client CA named or not. The sentence is
    the render check's own, reached with schema validation ON.

    MUTATION: deleting the `eq .Values.tls.clientAuth "off"` arm turns this
    red, because the cross-checks no longer guard `"off"`."""
    for label, tls in (
        ("tls-on", 'tls: {enabled: true, clientAuth: "off"}\n'),
        (
            "tls-on-with-ca",
            'tls: {enabled: true, clientAuth: "off", clientCaSecret: iam-client-ca, '
            "clientCaSecretKey: ca.crt}\n",
        ),
    ):
        overlay = values_file(tmp_path / f"{label}.yaml", tls)
        result = render(CHART, "--values", str(overlay))
        assert result.returncode != 0, f"{label}: clientAuth: off must refuse"
        assert CLIENT_AUTH_OFF_SENTENCE in result.stderr, result.stderr
        assert SCHEMA_WRAPPER not in result.stderr, result.stderr


def test_client_auth_off_is_refused_by_name_over_bare_switches():
    """The same refusal with no `chart/ci/values.yaml` behind it, over the
    switches alone: what an adopter who writes `off` gets."""
    result = bare(
        "--set", "tls.enabled=true", "--set", "iamDb.tls.enabled=true",
        "--set", "nats.tls.enabled=false", "--set-string", "tls.clientAuth=off",
    )
    assert result.returncode != 0
    assert CLIENT_AUTH_OFF_SENTENCE in result.stderr, result.stderr


def test_optional_and_required_render_with_tls_and_a_ca_secret(tmp_path):
    """THE EXPAND'S "NOT ENFORCED YET" REFUSAL IS LIFTED: the binary verifies
    now, so both verifying modes render, with the CA env, the mount and the
    `ca.crt` item."""
    for mode in ("optional", "required"):
        overlay = values_file(
            tmp_path / f"{mode}.yaml",
            {
                "tls": {
                    "enabled": True,
                    "clientAuth": mode,
                    "clientCaSecret": "iam-client-ca",
                    "clientCaSecretKey": "ca.crt",
                },
                # `"optional"` needs the NetworkPolicy on (yaadgaar 1497).
                "networkPolicy": {"enabled": True},
            },
        )
        result = render(CHART, "--values", str(overlay))
        assert result.returncode == 0, result.stderr
        assert env_value(result.stdout, "LISTEN_TLS_CLIENT_AUTH") == f'value: "{mode}"'
        assert (
            env_value(result.stdout, "LISTEN_TLS_CLIENT_CA_FILE")
            == "value: /var/run/config/client-ca/ca.crt"
        )
        assert "mountPath: /var/run/config/client-ca" in result.stdout
        assert "secretName: iam-client-ca" in result.stdout
        assert "path: ca.crt" in result.stdout


def test_a_verifying_mode_without_a_ca_secret_is_refused_by_name(tmp_path):
    """An absent and an empty `clientCaSecret` are the same deployment. Rendered
    BARE: `chart/ci/values.yaml` names a CA, and would fill in an absent one."""
    for mode in ("optional", "required"):
        for tls in (
            {"enabled": True, "clientAuth": mode},
            {"enabled": True, "clientAuth": mode, "clientCaSecret": ""},
        ):
            body = dict(SWITCHES_WITHOUT_CLIENT_AUTH, tls=tls)
            overlay = values_file(tmp_path / f"{mode}-no-ca.yaml", body)
            result = bare("-f", str(overlay))
            assert result.returncode != 0, f"clientAuth: {mode} with no CA must refuse"
            assert (
                CLIENT_AUTH_WITHOUT_CA_SENTENCE.format(mode=mode) in result.stderr
            ), result.stderr


def test_client_ca_secret_renders_its_env_mount_and_item_only_when_named(tmp_path):
    overlay = values_file(
        tmp_path / "ca.yaml",
        'tls: {enabled: true, clientAuth: "required", clientCaSecret: iam-client-ca, '
        "clientCaSecretKey: ca.crt}\n",
    )
    result = render(CHART, "--values", str(overlay))
    assert result.returncode == 0, result.stderr
    assert "- name: LISTEN_TLS_CLIENT_CA_FILE" in result.stdout
    assert "value: /var/run/config/client-ca/ca.crt" in result.stdout
    assert "name: client-ca" in result.stdout
    assert "secretName: iam-client-ca" in result.stdout


def test_client_ca_secret_empty_string_renders_nothing(tmp_path):
    """`""` is falsy, so the CA env, mount and volume all stay absent, never a
    `secretName: ""` (TLS off, so no CA check applies, ADR-0975)."""
    overlay = values_file(
        tmp_path / "ca-empty.yaml", 'tls: {enabled: false, clientAuth: "required", clientCaSecret: ""}\n'
    )
    result = render(CHART, "--values", str(overlay))
    assert result.returncode == 0, result.stderr
    for absent in ("- name: LISTEN_TLS_CLIENT_CA_FILE", "secretName: \"\""):
        assert absent not in result.stdout


def test_client_ca_secret_with_tls_off_renders_no_ca(tmp_path):
    """The CA env, mount and volume stay nested under `tls.enabled`: a
    cleartext listener reads no CA, so none is mounted (ADR-0975)."""
    overlay = values_file(
        tmp_path / "ca-cleartext.yaml",
        'tls: {enabled: false, clientAuth: "required", clientCaSecret: iam-client-ca, '
        "clientCaSecretKey: ca.crt}\n",
    )
    result = render(CHART, "--values", str(overlay))
    assert result.returncode == 0, result.stderr
    for absent in ("LISTEN_TLS_CLIENT_CA_FILE", "client-ca"):
        assert absent not in result.stdout, f"{absent} rendered with tls.enabled false"


def test_root_typo_is_refused_by_name_at_the_root(tmp_path):
    overlay = values_file(tmp_path / "root-typo.yaml", {"autoscalng": {"enabled": True}})
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0
    assert "autoscalng" in result.stderr
    assert "''" in result.stderr or "(root)" in result.stderr


def test_one_level_down_typo_is_refused_under_its_parent(tmp_path):
    overlay = values_file(tmp_path / "one-down.yaml", {"autoscaling": {"enabeld": True}})
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0
    assert "enabeld" in result.stderr
    assert "autoscaling" in result.stderr


def test_two_levels_down_typo_is_refused_under_its_parent(tmp_path):
    overlay = values_file(
        tmp_path / "two-down.yaml",
        {"networkPolicy": {"scrapeFrom": {"namespac": "x"}}},
    )
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0
    assert "namespac" in result.stderr
    assert "scrapeFrom" in result.stderr


def test_wrong_type_toggle_is_a_render_check_not_a_schema_line(tmp_path):
    """`autoscaling.enabled` is a declared, UNTYPED leaf (ADR-0847): the schema lets
    a string through, and `render-checks.yaml`'s ledger-1135 `kindIs "bool"` guard
    is what refuses it. A schema line here would mean the schema grew a `type` on
    a toggle, which §3.8 forbids.
    """
    overlay = values_file(tmp_path / "toggle-type.yaml", {"autoscaling": {"enabled": "false"}})
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0
    assert "must be true or false" in result.stderr
    assert "additional propert" not in result.stderr.lower()


def test_block_scalar_is_a_render_check_not_a_schema_line(tmp_path):
    """A block has no `type` (§3.2): `autoscaling: "x"` passes the schema and
    reaches `render-checks.yaml`'s `kindIs "map"` guard instead.
    """
    overlay = values_file(tmp_path / "block-scalar.yaml", 'autoscaling: "x"\n')
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0
    assert "must be a map" in result.stderr
    assert "additional propert" not in result.stderr.lower()


def test_deleted_block_is_a_render_check_not_a_schema_line(tmp_path):
    overlay = values_file(tmp_path / "deleted-key.yaml", "autoscaling:\n")
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0
    assert "is absent from the values" in result.stderr
    assert "additional propert" not in result.stderr.lower()


def test_deleted_leaf_is_a_render_check_not_a_schema_line(tmp_path):
    overlay = values_file(tmp_path / "deleted-enabled.yaml", "autoscaling:\n  enabled:\n")
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0
    assert "`autoscaling.enabled` is absent" in result.stderr
    assert "additional propert" not in result.stderr.lower()


def test_open_maps_accept_anything_and_change_nothing_else(tmp_path):
    for label, body in (
        ("resources", {"resources": {"foo": {"bar": 1}}}),
        ("global", {"global": {"whatever": 1}}),
        ("rollingUpdate", {"rollingUpdate": {"partition": 1}}),
    ):
        overlay = values_file(tmp_path / f"{label}.yaml", body)
        result = render(CHART, "-f", str(overlay))
        assert result.returncode == 0, f"{label}: {result.stderr}"
        assert len(objects(result.stdout)) == 4, label


def test_an_extra_is_accepted(tmp_path):
    overlay = values_file(
        tmp_path / "extra.yaml", {"image": {"digest": "sha256:" + "a" * 64}}
    )
    result = render(CHART, "-f", str(overlay))
    assert result.returncode == 0, result.stderr
    assert len(objects(result.stdout)) == 4


def test_an_untyped_leaf_accepts_a_set_string():
    result = render(CHART, "--set-string", "replicaCount=2")
    assert result.returncode == 0, result.stderr


def test_lint_strict_refuses_the_same_root_typo_by_name(tmp_path):
    overlay = values_file(tmp_path / "root-typo.yaml", {"autoscalng": {"enabled": True}})
    result = helm("lint", "--strict", str(CHART), "-f", str(overlay))
    assert result.returncode != 0
    output = result.stdout + result.stderr
    assert "[ERROR]" in output
    assert "autoscalng" in output


def test_the_suite_reads_the_chart_this_repository_ships():
    assert CHART == REPO / "chart", CHART
    assert SCHEMA_PATH.exists(), SCHEMA_PATH
    assert json.loads(SCHEMA_PATH.read_text())["title"] == "yadgar/iam"


# ── THE CENSUS: NO type / enum / default / required ANYWHERE UNLESS LISTED ───
#
# ADR-0847 keeps `type`, `enum` and `default` out of this schema; ADR-0845 and
# ADR-1006 put a few back on purpose. The spot checks above pin SPECIFIC
# leaves. They do not stop a new `type`, `enum`, `default` or `required` landing
# on any OTHER node, nor an `enum` riding in on a leaf that is already typed. The
# census walks EVERY node and compares it with two data tables, so a deliberate
# schema change must edit the table in the same PR (yaadgaar 327).
#
# `TYPED_ON_PURPOSE` maps each leaf path that carries keywords to the exact node
# it must equal; every other leaf must be `{}`. `BLOCKS_ON_PURPOSE` maps each
# block path that carries keywords besides `properties` and
# `additionalProperties` to those keywords; every other block carries none. The
# ROOT is the block path `""`. Prose keys (`description`, `$comment`, `$schema`,
# `title`) are ignored: they decide nothing. `default` and `enum` are refused
# everywhere, also inside a nested sub-schema (`anyOf`, `items`), with no table
# to excuse them (ADR-0705: a consequential knob carries no default, and a
# schema `default` is a second source for the chart default).
# The tables are data so ADR-0705's REQUIRED list (yaadgaar 336) can extend them.
#
# ADR-1138 (accepted 2026-11-03, yaadgaar #327 ruling 4): the bare `type: object`
# on the block `nats.tls` is a deliberate exception to ADR-0847, kept as shipped
# and marked `# ADR-1138` in the table below. ADR-0845 / ADR-0852 / ADR-0885
# cover the `required: [enabled]` and the boolean leaf. Any other new type still
# needs its own ruling and edits this table in the PR.
# ADR-0847 keeps types out; ADR-0845 puts the TLS switches back; ADR-1006 covers
# `server.limits`; `iamDb.requestTimeoutSeconds` follows ADR-0925 / ADR-0569;
# `authEvents` is the audit plan's AU8 ruling (ADR-1697, ADR-1698, ADR-1804).

TYPED_ON_PURPOSE: dict[str, dict[str, Any]] = {
    "tls.enabled": {"type": "boolean"},
    "server.limits.maxConcurrentStreams": {"type": "integer", "minimum": 1, "maximum": 10000},
    "server.limits.keepaliveIntervalSeconds": {"type": "integer", "minimum": 2, "maximum": 3600},
    "server.limits.keepaliveTimeoutSeconds": {"type": "integer", "minimum": 1, "maximum": 600},
    "server.limits.maxHeaderListBytes": {"type": "integer", "minimum": 1024, "maximum": 1048576},
    "server.limits.maxConnectionAgeSeconds": {"type": "integer", "minimum": 1, "maximum": 86400},
    "iamDb.requestTimeoutSeconds": {"type": "integer", "minimum": 14, "maximum": 59},
    "authEvents.relayPollSeconds": {"type": "integer", "minimum": 1, "maximum": 60},
    "authEvents.relayRequestTimeoutSeconds": {"type": "integer", "minimum": 15, "maximum": 60},
    "iamDb.tls.enabled": {"type": "boolean"},
    "nats.tls.enabled": {"type": "boolean"},
    # yaadgaar 1477 (ADR-0989): the rotation Job's own iam-db timeout, the
    # shape and bounds of `iamDb.requestTimeoutSeconds` (ADR-0925 / ADR-0569).
    "rotateKeys.requestTimeoutSeconds": {"type": "integer", "minimum": 14, "maximum": 59},
}

BLOCKS_ON_PURPOSE: dict[str, dict[str, Any]] = {
    "tls": {"required": ["enabled", "clientAuth"]},
    "server": {"required": ["limits"]},
    "server.limits": {"required": ["maxConcurrentStreams", "keepaliveIntervalSeconds", "keepaliveTimeoutSeconds", "maxHeaderListBytes", "maxConnectionAgeSeconds"]},
    "iamDb": {"required": ["requestTimeoutSeconds"]},
    "authEvents": {"required": ["relayPollSeconds", "relayRequestTimeoutSeconds"]},
    "iamDb.tls": {"required": ["enabled"]},
    "nats.tls": {"type": "object", "required": ["enabled"]},  # ADR-1138
    "rotateKeys": {"required": ["requestTimeoutSeconds"]},  # yaadgaar 1477
}

BOUNDED_LEAF = "server.limits.maxConcurrentStreams"
CENSUS_PROSE = frozenset({"description", "$comment", "$schema", "title"})
CENSUS_STRUCTURE = frozenset({"properties", "additionalProperties"})


def _census_keywords(node: dict[str, Any], skip: frozenset[str]) -> dict[str, Any]:
    kept = {key: value for key, value in node.items() if key not in skip}
    if "required" in kept:
        kept["required"] = sorted(kept["required"])
    return kept


def _nested_refusals(node: Any, where: str) -> list[str]:
    """`default` or `enum` anywhere inside a keyword's value (`anyOf`, `items`,
    ...). A `properties` map is walked by the caller, so its keys are not
    keywords here. PURE."""
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("default", "enum"):
                found.append(f"{where}: carries a nested `{key}`")
            elif key != "properties":
                found.extend(_nested_refusals(value, where))
    elif isinstance(node, list):
        for item in node:
            found.extend(_nested_refusals(item, where))
    return found


def census_failures(
    schema: dict[str, Any],
    typed: dict[str, dict[str, Any]] | None = None,
    blocks: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Every node whose keywords differ from the tables above. PURE."""
    typed = TYPED_ON_PURPOSE if typed is None else typed
    blocks = BLOCKS_ON_PURPOSE if blocks is None else blocks
    failures: list[str] = []
    seen_leaves: set[str] = set()
    seen_blocks: set[str] = set()

    def walk(node: dict[str, Any], path: str) -> None:
        where = path or "<root>"
        if "default" in node:
            failures.append(f"{where}: carries a `default`")
        if "enum" in node:
            failures.append(f"{where}: carries an `enum`")
        failures.extend(
            _nested_refusals({k: v for k, v in node.items() if k not in ("default", "enum")}, where)
        )
        if "properties" in node:
            seen_blocks.add(path)
            expected = _census_keywords(blocks.get(path, {}), frozenset())
            actual = _census_keywords(node, CENSUS_PROSE | CENSUS_STRUCTURE)
            if actual != expected:
                failures.append(f"{where}: block keywords {actual} != {expected}")
            for key, child in node["properties"].items():
                walk(child, f"{path}.{key}" if path else key)
        else:
            seen_leaves.add(path)
            expected = _census_keywords(typed.get(path, {}), frozenset())
            actual = _census_keywords(node, CENSUS_PROSE)
            if actual != expected:
                failures.append(f"{where}: leaf {actual} != {expected}")

    walk(schema, "")
    for path in sorted(set(typed) - seen_leaves):
        failures.append(f"{path}: TYPED_ON_PURPOSE names a leaf the schema does not have")
    for path in sorted(set(blocks) - seen_blocks):
        failures.append(f"{path or '<root>'}: BLOCKS_ON_PURPOSE names a block the schema does not have")
    return failures


def a_census_untyped_leaf(schema: dict[str, Any]) -> str:
    """The first leaf path (sorted) that no table excuses. PURE."""
    leaves: list[str] = []

    def walk(node: dict[str, Any], path: str) -> None:
        if "properties" in node:
            for key, child in node["properties"].items():
                walk(child, f"{path}.{key}" if path else key)
        elif path not in TYPED_ON_PURPOSE and node == {}:
            leaves.append(path)

    walk(schema, "")
    return sorted(leaves)[0]


def census_node(schema: dict[str, Any], path: str) -> dict[str, Any]:
    node = schema
    for step in path.split(".") if path else []:
        node = node["properties"][step]
    return node


def test_the_census_is_clean_on_the_shipped_schema() -> None:
    assert census_failures(schema()) == []


def test_the_census_tables_name_only_nodes_that_carry_keywords() -> None:
    assert all(TYPED_ON_PURPOSE.values()), "an empty TYPED_ON_PURPOSE entry excuses nothing"
    assert all(BLOCKS_ON_PURPOSE.values()), "an empty BLOCKS_ON_PURPOSE entry excuses nothing"


ADR_1138_PATHS = (
    "nats.tls",
)


def test_each_adr_1138_exception_cites_the_adr_in_its_census_entry() -> None:
    """ADR-1138 (accepted 2026-11-03, yaadgaar #327 ruling 4) records these named types
    as deliberate exceptions to ADR-0847. Each census entry carries the citation."""
    lines = Path(__file__).read_text().splitlines()
    for path in ADR_1138_PATHS:
        entries = [line for line in lines if line.startswith(f'    "{path}": ')]
        assert len(entries) == 1, f"{path}: expected one census entry, found {len(entries)}"
        assert "ADR-1138" in entries[0], f"{path}: the census entry does not cite ADR-1138"


def test_the_census_ignores_prose() -> None:
    mutated = copy.deepcopy(schema())
    mutated["$comment"] = "reworded"
    census_node(mutated, "tls.enabled")["description"] = "reworded"
    census_node(mutated, a_census_untyped_leaf(mutated))["description"] = "reworded"
    assert census_failures(mutated) == []


def census_mutations() -> dict[str, Any]:
    """Name -> mutator(schema) for every row of the red table. Each must redden."""

    def on_untyped(change: dict[str, Any]):
        def mutate(schema: dict[str, Any]) -> None:
            census_node(schema, a_census_untyped_leaf(schema)).update(change)

        return mutate

    def on_node(path: str, change: dict[str, Any]):
        def mutate(schema: dict[str, Any]) -> None:
            census_node(schema, path).update(change)

        return mutate

    def delete_key(path: str, key: str):
        def mutate(schema: dict[str, Any]) -> None:
            del census_node(schema, path)[key]

        return mutate

    def replace_node(path: str, node: dict[str, Any]):
        def mutate(schema: dict[str, Any]) -> None:
            parent, _, leaf = path.rpartition(".")
            census_node(schema, parent)["properties"][leaf] = node

        return mutate

    def drop_required(path: str, name: str):
        def mutate(schema: dict[str, Any]) -> None:
            census_node(schema, path)["required"].remove(name)

        return mutate

    def nested_in_any_of(path: str, index: int, change: dict[str, Any]):
        def mutate(schema: dict[str, Any]) -> None:
            census_node(schema, path)["anyOf"][index].update(change)

        return mutate

    def drop_any_of_branch(path: str, index: int):
        def mutate(schema: dict[str, Any]) -> None:
            del census_node(schema, path)["anyOf"][index]

        return mutate

    def nested_in_items(path: str, change: dict[str, Any]):
        def mutate(schema: dict[str, Any]) -> None:
            census_node(schema, path)["items"].update(change)

        return mutate

    return {
        # keyword added where the table lists none
        "type on an untyped leaf": on_untyped({"type": "string"}),
        "enum on an untyped leaf": on_untyped({"enum": ["a", "b"]}),
        "default on an untyped leaf": on_untyped({"default": "x"}),
        "required on an untyped leaf": on_untyped({"required": ["x"]}),
        "minimum on an untyped leaf": on_untyped({"minimum": 1}),
        # keyword riding on a leaf that is already typed on purpose
        "default on tls.enabled": on_node("tls.enabled", {"default": True}),
        "enum on tls.enabled": on_node("tls.enabled", {"enum": [True]}),
        "default on a bounded integer": on_node(BOUNDED_LEAF, {"default": 5}),
        "enum on a bounded integer": on_node(BOUNDED_LEAF, {"enum": [5]}),
        # a typed leaf drifts
        "bound raised": on_node(BOUNDED_LEAF, {"maximum": TYPED_ON_PURPOSE[BOUNDED_LEAF]["maximum"] + 1}),
        "bound lowered": on_node(BOUNDED_LEAF, {"minimum": TYPED_ON_PURPOSE[BOUNDED_LEAF]["minimum"] + 1}),
        "bound dropped": delete_key(BOUNDED_LEAF, "maximum"),
        "type changed": on_node(BOUNDED_LEAF, {"type": "number"}),
        # a typed leaf loses its keywords (the reverse direction)
        "tls.enabled loses its type": replace_node("tls.enabled", {}),
        "bounded integer loses its type": replace_node(BOUNDED_LEAF, {}),
        # blocks
        "default on a block": on_node("tls", {"default": {}}),
        "type on a block that has none": on_node("tls", {"type": "object"}),
        "enum on a block": on_node("tls", {"enum": [{}]}),
        "extra required on a block": on_node("tls", {"required": ["enabled", "clientAuth", "clientCaSecret"]}),
        "enum on tls.clientAuth": on_node("tls.clientAuth", {"enum": ["off", "optional", "required"]}),
        "type on tls.clientAuth": on_node("tls.clientAuth", {"type": "string"}),
        "default on tls.clientAuth": on_node("tls.clientAuth", {"default": "off"}),
        "iamDb.requestTimeoutSeconds bound raised": on_node("iamDb.requestTimeoutSeconds", {"maximum": 60}),
        "iamDb.requestTimeoutSeconds bound lowered": on_node("iamDb.requestTimeoutSeconds", {"minimum": 15}),
        "iamDb.requestTimeoutSeconds loses its type": replace_node("iamDb.requestTimeoutSeconds", {}),
        "iamDb.tls.enabled loses its type": replace_node("iamDb.tls.enabled", {}),
        "nats.tls.enabled loses its type": replace_node("nats.tls.enabled", {}),
        "nats.tls loses its type": delete_key("nats.tls", "type"),
        "required dropped from nats.tls": delete_key("nats.tls", "required"),
        "required key dropped from iamDb": drop_required("iamDb", "requestTimeoutSeconds"),
        "required dropped from server": delete_key("server", "required"),
        "required key dropped from server.limits": drop_required("server.limits", "maxHeaderListBytes"),
        "required connection age dropped from server.limits": drop_required("server.limits", "maxConnectionAgeSeconds"),
        "connection age bound raised": on_node("server.limits.maxConnectionAgeSeconds", {"maximum": 86401}),
        "connection age bound lowered": on_node("server.limits.maxConnectionAgeSeconds", {"minimum": 2}),
        "required dropped from a block": delete_key("tls", "required"),
        "required key dropped from tls": drop_required("tls", "clientAuth"),
        # root
        "type on the root": on_node("", {"type": "object"}),
        "default on the root": on_node("", {"default": {}}),
        "required on the root": on_node("", {"required": ["tls"]}),
    }


@pytest.mark.parametrize("name", sorted(census_mutations()))
def test_the_census_reddens_on(name: str) -> None:
    mutated = copy.deepcopy(schema())
    census_mutations()[name](mutated)
    assert census_failures(mutated) != [], name


def test_a_stale_typed_entry_reddens_the_census() -> None:
    typed = {**TYPED_ON_PURPOSE, "no.such.leaf": {"type": "string"}}
    assert census_failures(schema(), typed=typed) != []


def test_a_stale_block_entry_reddens_the_census() -> None:
    blocks = {**BLOCKS_ON_PURPOSE, "no.such.block": {"required": ["x"]}}
    assert census_failures(schema(), blocks=blocks) != []


def test_a_typed_table_missing_an_entry_reddens_the_census() -> None:
    typed = {path: node for path, node in TYPED_ON_PURPOSE.items() if path != "tls.enabled"}
    assert census_failures(schema(), typed=typed) != []


def test_a_block_table_missing_an_entry_reddens_the_census() -> None:
    blocks = {path: node for path, node in BLOCKS_ON_PURPOSE.items() if path != "tls"}
    assert census_failures(schema(), blocks=blocks) != []


# ── THE OUTBOX RELAY (audit AU8; ADR-1697, ADR-1698) ─────────────────────────
#
# `authEvents.relayPollSeconds` and `authEvents.relayRequestTimeoutSeconds`
# ship defaults (2, 20) and are typed, bounded and `required`, the shape
# `iamDb.requestTimeoutSeconds` takes. The binary refuses to boot without
# either (`relay::Settings`), so the chart refuses to render without either,
# naming the key.

AUTH_EVENTS_KEYS = {
    "relayPollSeconds": "AUTH_EVENTS_RELAY_POLL_SECONDS",
    "relayRequestTimeoutSeconds": "AUTH_EVENTS_RELAY_REQUEST_TIMEOUT_SECONDS",
}


def test_the_relay_settings_are_bounded_required_integers():
    block = schema()["properties"]["authEvents"]
    assert block["properties"] == {
        "relayPollSeconds": {"type": "integer", "minimum": 1, "maximum": 60},
        "relayRequestTimeoutSeconds": {"type": "integer", "minimum": 15, "maximum": 60},
    }
    assert sorted(block["required"]) == sorted(AUTH_EVENTS_KEYS)
    assert block["additionalProperties"] is False
    assert chart_values()["authEvents"] == {
        "relayPollSeconds": 2,
        "relayRequestTimeoutSeconds": 20,
    }


def test_the_default_render_carries_both_relay_variables():
    result = render(CHART)
    assert result.returncode == 0, result.stderr
    assert env_value(result.stdout, "AUTH_EVENTS_RELAY_POLL_SECONDS") == 'value: "2"'
    assert env_value(result.stdout, "AUTH_EVENTS_RELAY_REQUEST_TIMEOUT_SECONDS") == 'value: "20"'


def test_each_relay_setting_absent_is_refused_naming_it(tmp_path):
    """`null` on a key `values.yaml` sets DELETES it (helm), so the merged
    values lack it and the schema's `required` refuses, naming the key."""
    for key in AUTH_EVENTS_KEYS:
        overlay = values_file(tmp_path / f"{key}.yaml", {"authEvents": {key: None}})
        result = render(CHART, "-f", str(overlay))
        assert result.returncode != 0, f"{key} absent must refuse: {result.stdout[:200]}"
        assert SCHEMA_WRAPPER in result.stderr, result.stderr
        assert key in result.stderr, result.stderr


def test_a_deleted_relay_block_is_refused_naming_the_key(tmp_path):
    overlay = values_file(tmp_path / "auth-events-null.yaml", "authEvents: null\n")
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0, "authEvents: null must refuse rather than render"
    assert "authEvents.relayPollSeconds must be set" in result.stderr, result.stderr


@pytest.mark.parametrize(
    "key,value",
    [
        ("relayPollSeconds", 0),
        ("relayPollSeconds", 61),
        ("relayPollSeconds", 2.5),
        ("relayRequestTimeoutSeconds", 14),
        ("relayRequestTimeoutSeconds", 61),
        ("relayRequestTimeoutSeconds", "20"),
    ],
)
def test_a_relay_setting_out_of_range_is_refused_naming_it(tmp_path, key, value):
    overlay = values_file(tmp_path / "out-of-range.yaml", {"authEvents": {key: value}})
    result = render(CHART, "-f", str(overlay))
    assert result.returncode != 0, f"{key}={value!r} must refuse"
    assert SCHEMA_WRAPPER in result.stderr, result.stderr
    assert key in result.stderr, result.stderr
