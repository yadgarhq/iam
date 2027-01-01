"""yaadgaar #1497: iam refuses `tls.clientAuth: "optional"` while
`networkPolicy.enabled` is false and `tls.enabled` is true.

WHY: iam admits a caller by the name in its verified client certificate.
`"optional"` lets a connection with no certificate through the handshake, and
with the NetworkPolicy off nothing else limits who may reach port 50052, so the
name check is the only wall. `"required"` makes the handshake itself refuse an
anonymous caller. The render refuses the pair and names both knobs (ADR-1804).

`"off"` is already refused with TLS on (K1, ADR-0972), so the new arm covers
`"optional"` only. With `tls.enabled` false the whole block is skipped, as the D80
all-off render needs (ADR-0975).

Run: python3 -m pytest scripts/tests/test_client_auth_network_policy.py -q
"""

from __future__ import annotations

from pathlib import Path

import yaml

from test_values_schema import CHART, CI_VALUES, helm

REFUSAL = "iam: tls.clientAuth is \"optional\" while networkPolicy.enabled is false"


def overlay(tmp_path: Path, body: dict) -> Path:
    path = tmp_path / "overlay.yaml"
    path.write_text(yaml.safe_dump(body))
    return path


def render(tmp_path: Path, body: dict):
    return helm("template", "x", str(CHART), "-f", str(CI_VALUES), "-f", str(overlay(tmp_path, body)))


def test_optional_with_policy_off_is_refused_naming_both_knobs(tmp_path):
    result = render(tmp_path, {"tls": {"clientAuth": "optional"}, "networkPolicy": {"enabled": False}})
    assert result.returncode != 0, result.stdout
    assert REFUSAL in result.stderr, result.stderr
    assert "networkPolicy.enabled" in result.stderr and "tls.clientAuth" in result.stderr


def test_optional_with_policy_unset_is_refused(tmp_path):
    result = render(tmp_path, {"tls": {"clientAuth": "optional"}})
    assert result.returncode != 0, result.stdout
    assert REFUSAL in result.stderr, result.stderr


def test_required_with_policy_off_renders(tmp_path):
    result = render(tmp_path, {"tls": {"clientAuth": "required"}, "networkPolicy": {"enabled": False}})
    assert result.returncode == 0, result.stderr


def test_optional_with_policy_on_renders(tmp_path):
    result = render(tmp_path, {"tls": {"clientAuth": "optional"}, "networkPolicy": {"enabled": True}})
    assert result.returncode == 0, result.stderr


def test_required_with_policy_on_renders(tmp_path):
    result = render(tmp_path, {"tls": {"clientAuth": "required"}, "networkPolicy": {"enabled": True}})
    assert result.returncode == 0, result.stderr


def test_off_with_tls_on_is_still_refused_by_the_k1_sentence(tmp_path):
    for policy in (True, False):
        result = render(tmp_path, {"tls": {"clientAuth": "off"}, "networkPolicy": {"enabled": policy}})
        assert result.returncode != 0, result.stdout
        assert "which iam refuses while tls.enabled is true" in result.stderr, result.stderr
        assert REFUSAL not in result.stderr, result.stderr


def test_tls_off_skips_the_check_for_the_d80_all_off_render(tmp_path):
    result = render(
        tmp_path,
        {"tls": {"enabled": False, "clientAuth": "optional"}, "networkPolicy": {"enabled": False}},
    )
    assert result.returncode == 0, result.stderr
