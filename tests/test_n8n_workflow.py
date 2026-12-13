"""
Structural checks on n8n/workflows/intellifuzz-scan.json.

These do NOT replace importing the workflow into a real n8n (done
manually during Phase 9 via `n8n import:workflow` - see
PROJECT_STATE.md for exactly what that did and didn't prove). They
guard the properties that can silently regress when someone edits the
JSON by hand: dangling node references, an input path that never
responds, a hardcoded secret, an unbounded retry, or the failed-scan
branch quietly disappearing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

WORKFLOW_PATH = Path(__file__).parent.parent / "n8n" / "workflows" / "intellifuzz-scan.json"


@pytest.fixture(scope="module")
def workflow():
    return json.loads(WORKFLOW_PATH.read_text())


@pytest.fixture(scope="module")
def nodes(workflow):
    return {n["name"]: n for n in workflow["nodes"]}


def _targets(workflow, source):
    return [t["node"] for branch in workflow["connections"].get(source, {}).get("main", []) for t in branch]


def test_has_id_and_name(workflow):
    # A missing top-level `id` is a real import failure in n8n 2.x
    # (SQLITE_CONSTRAINT: NOT NULL ... workflow_entity.id) - found the
    # hard way during Phase 9's real import test.
    assert workflow.get("id")
    assert workflow.get("name")


def test_node_names_are_unique(workflow):
    names = [n["name"] for n in workflow["nodes"]]
    assert len(names) == len(set(names))


def test_all_connection_references_resolve(workflow, nodes):
    for source, conn in workflow["connections"].items():
        assert source in nodes, f"connection source {source!r} is not a node"
        for branch in conn["main"]:
            for target in branch:
                assert target["node"] in nodes, f"{source!r} -> dangling target {target['node']!r}"


def test_every_node_has_clear_name_and_known_type(workflow):
    for node in workflow["nodes"]:
        assert node["name"].strip()
        assert node["type"].startswith("n8n-nodes-base.")


def test_webhook_trigger_is_post_and_responds_via_a_response_node(nodes):
    webhook = nodes["Webhook"]
    assert webhook["parameters"]["httpMethod"] == "POST"
    assert webhook["parameters"]["path"] == "intellifuzz-scan"
    assert webhook["parameters"]["responseMode"] == "responseNode"


def test_every_terminal_node_is_a_webhook_response(workflow, nodes):
    """Every path must end by answering the caller - otherwise a
    webhook request would just hang."""
    for name, node in nodes.items():
        if not _targets(workflow, name):
            assert node["type"] == "n8n-nodes-base.respondToWebhook", f"{name!r} is a dead end that never responds"


def test_all_nodes_reachable_from_the_webhook(workflow, nodes):
    seen, stack = set(), ["Webhook"]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        stack.extend(_targets(workflow, current))
    assert seen == set(nodes), f"unreachable nodes: {set(nodes) - seen}"


def test_no_hardcoded_secrets_or_embedded_credentials(workflow):
    text = json.dumps(workflow)
    for needle in ("alice-token", "bob-token", "sk-", "Bearer ", 'api_key":', 'password":'):
        assert needle not in text, f"workflow JSON contains {needle!r}"
    for node in workflow["nodes"]:
        assert "credentials" not in node, f"{node['name']!r} embeds credentials"


def test_scan_url_comes_from_environment_not_hardcoded(nodes):
    url = nodes["Run IntelliFuzz Scan"]["parameters"]["url"]
    assert "$env.INTELLIFUZZ_BASE_URL" in url
    assert "localhost" not in url and "http://" not in url


def test_retries_are_enabled_but_bounded(nodes):
    scan = nodes["Run IntelliFuzz Scan"]
    assert scan.get("retryOnFail") is True
    assert 1 < scan.get("maxTries", 1) <= 3  # "do not blindly retry security scans many times"


def test_invalid_input_is_rejected_with_a_400_and_never_reaches_the_scan(workflow, nodes):
    valid_branch, invalid_branch = workflow["connections"]["Validate Input"]["main"]
    assert [t["node"] for t in valid_branch] == ["Run IntelliFuzz Scan"]
    assert [t["node"] for t in invalid_branch] == ["Invalid Input"]
    assert nodes["Respond Invalid"]["parameters"]["options"]["responseCode"] == 400


def test_failed_scan_has_its_own_branch_and_is_not_reported_as_clean(workflow, nodes):
    """Regression: before this branch existed, a failed scan (which
    returns findings_detected=false) fell into the 'clean' branch and
    was reported as status=completed - a failed scan masquerading as a
    clean one. The gate must check status BEFORE findings."""
    assert _targets(workflow, "Run IntelliFuzz Scan") == ["Scan Succeeded?"]
    ok_branch, failed_branch = workflow["connections"]["Scan Succeeded?"]["main"]
    assert [t["node"] for t in ok_branch] == ["Findings Detected?"]
    assert [t["node"] for t in failed_branch] == ["Shape Failed Result"]

    failed = {a["name"]: a for a in nodes["Shape Failed Result"]["parameters"]["assignments"]["assignments"]}
    assert failed["findings_detected"]["value"] is False
    assert "error" in failed
    assert failed["status"]["value"] == "={{ $json.status }}"  # passed through, never hardcoded "completed"


def test_result_nodes_pass_status_through_instead_of_hardcoding_it(nodes):
    for name in ("Shape Findings Result", "Shape Clean Result"):
        status = next(a for a in nodes[name]["parameters"]["assignments"]["assignments"] if a["name"] == "status")
        assert status["value"] == "={{ $json.status }}"


def test_zero_findings_and_findings_paths_are_distinct(workflow, nodes):
    found, clean = workflow["connections"]["Findings Detected?"]["main"]
    assert [t["node"] for t in found] == ["Shape Findings Result"]
    assert [t["node"] for t in clean] == ["Shape Clean Result"]

    def flag(node_name):
        return next(
            a for a in nodes[node_name]["parameters"]["assignments"]["assignments"] if a["name"] == "findings_detected"
        )["value"]

    assert flag("Shape Findings Result") is True
    assert flag("Shape Clean Result") is False
