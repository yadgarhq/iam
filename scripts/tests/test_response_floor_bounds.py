"""THE RESPONSE-TIME FLOORS HAVE A RANGE, OR THE RENDER REFUSES NAMING THE KEY (yaadgaar 198, item 201).

RULED 2026-11-07 (Max): "iam chart render-checks refuse `login.responseFloorMs` below 250
and `redeemEnrolment.responseFloorMs` below 750, the measured floors. Lowering a floor is a
security change and needs a chart edit. Both also need a cap below the caller's 14 s
deadline: refuse 14000 or more."

Expected values come from that ruling, not from reading the render. Every case here is
the exact bound and its neighbour on each side. Both keys are asserted with the schema
skipped too (ADR-1150): the schema leaves these two keys open, so the render-check is the
only guard.

Run: python3 -m pytest scripts/tests/test_response_floor_bounds.py -q
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "chart"
CI_VALUES = CHART / "ci" / "values.yaml"

# (key, env var the binary reads, lowest renderable value)
FLOORS = [
    ("login.responseFloorMs", "LOGIN_RESPONSE_FLOOR_MS", 250),
    ("redeemEnrolment.responseFloorMs", "REDEEM_RESPONSE_FLOOR_MS", 750),
]
DEADLINE_MS = 14000  # the caller's 14 s deadline: refused at this value and above


def overlay(path: str, value) -> dict:
    body: dict = {}
    node = body
    *parents, leaf = path.split(".")
    for part in parents:
        node = node.setdefault(part, {})
    node[leaf] = value
    return body


def render(body: dict, tmp_path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("helm")
    # NOT A SKIP (ADR-0650): a pass reported without helm is a pass nobody earned.
    assert binary, "helm is not on PATH; install it rather than skipping"
    tmp_path.mkdir(parents=True, exist_ok=True)
    values = tmp_path / "values.yaml"
    values.write_text(yaml.safe_dump(body))
    return subprocess.run(
        [binary, "template", "x", str(CHART), "-f", str(CI_VALUES), "-f", str(values), *extra],
        capture_output=True,
        text=True,
    )


def rendered_env(body: dict, tmp_path: Path, *extra: str) -> dict[str, str]:
    result = render(body, tmp_path, *extra)
    assert result.returncode == 0, result.stderr
    docs = [d for d in yaml.safe_load_all(result.stdout) if isinstance(d, dict) and d.get("kind") == "Deployment"]
    (deployment,) = docs
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    return {e["name"]: e["value"] for e in container["env"] if "value" in e}


def refused(body: dict, key: str, tmp_path: Path, *extra: str) -> str:
    result = render(body, tmp_path, *extra)
    assert result.returncode != 0, result.stdout
    combined = result.stdout + result.stderr
    assert f"`{key}`" in combined, combined
    return combined


SKIP_SCHEMA = [(), ("--skip-schema-validation",)]


@pytest.mark.parametrize("extra", SKIP_SCHEMA, ids=["schema", "no-schema"])
@pytest.mark.parametrize("key,var,low", FLOORS)
def test_a_floor_below_its_measured_minimum_is_refused_and_the_minimum_renders(key, var, low, extra, tmp_path):
    for value in (low - 1, low - 1.0, str(low - 1), 0):
        combined = refused(overlay(key, value), key, tmp_path, *extra)
        assert f"must be at least {low}" in combined, combined
    for value in (low, float(low), str(low)):
        assert rendered_env(overlay(key, value), tmp_path, *extra)[var] == str(low)


@pytest.mark.parametrize("extra", SKIP_SCHEMA, ids=["schema", "no-schema"])
@pytest.mark.parametrize("key,var,low", FLOORS)
def test_a_floor_at_the_14_s_deadline_or_above_is_refused_and_one_below_renders(key, var, low, extra, tmp_path):
    for value in (DEADLINE_MS, float(DEADLINE_MS), str(DEADLINE_MS), DEADLINE_MS + 1, 1000000):
        combined = refused(overlay(key, value), key, tmp_path, *extra)
        assert f"must be at most {DEADLINE_MS - 1}" in combined, combined
    for value in (DEADLINE_MS - 1, str(DEADLINE_MS - 1)):
        assert rendered_env(overlay(key, value), tmp_path, *extra)[var] == str(DEADLINE_MS - 1)


@pytest.mark.parametrize("key,var,low", FLOORS)
def test_the_chart_defaults_sit_on_the_measured_floors(key, var, low, tmp_path):
    assert rendered_env({}, tmp_path)[var] == str(low)
