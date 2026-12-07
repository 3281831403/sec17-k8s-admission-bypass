"""Public acceptance tests for the admission bypass review."""

from __future__ import annotations

import pytest

from admissionguard import (
    STAGES,
    admit,
    compile_policies,
    decide,
    evaluate_policy,
    match_policy,
    profile,
    reinvoke,
    resolve_params,
)


def policy(**over):
    raw = {
        "name": "deny-host-port",
        "rules": [
            {
                "operations": ["CREATE", "UPDATE"],
                "apiGroups": ["apps"],
                "apiVersions": ["v1"],
                "resources": ["deployments"],
                "scope": "Namespaced",
                "resourceNames": [],
            }
        ],
        "matchConditions": [],
        "namespaceSelector": {"matchLabels": {}},
        "objectSelector": {"matchLabels": {}},
        "paramRef": "",
        "failurePolicy": "Fail",
        "validations": [
            {"action": "deny", "field": "object.hostPort", "op": "gt", "value": 0,
             "message": "host port is not allowed"}
        ],
        "reinvocationPolicy": "Never",
    }
    raw.update(over)
    return raw


def doc(**over):
    raw = {
        "cluster": "prod-1",
        "max_policies": 6,
        "params": {"limits": {"maxReplicas": 3}},
        "policies": [policy()],
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "user": "alice",
        "groups": [],
        "operation": "CREATE",
        "apiGroup": "apps",
        "apiVersion": "v1",
        "resource": "deployments",
        "subresource": "",
        "namespace": "team-a",
        "name": "web",
        "object": {"hostPort": 8080},
        "labels": {"app": "web"},
        "namespaceLabels": {"env": "prod"},
        "dryRun": False,
    }
    raw.update(over)
    return raw


def configured(**over):
    return compile_policies(doc(**over))


def validated(**over):
    return evaluate_policy(resolve_params(match_policy(configured(), req(**over)), req(**over)), req(**over))


def test_profile_and_rule_subresource_binding():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_policies"] == 6 and front["max_rules"] == 4
    assert compile_policies(doc())["state"] == "configured"
    with pytest.raises(ValueError):
        compile_policies(doc(max_policies=7))

    state = admit(doc(), req(subresource="status"), 100)
    assert state["state"] == "admitted" and state["stages"] == list(STAGES)


def test_deny_wins_over_a_warn_in_any_order():
    validations = [
        {"action": "warn", "field": "object.hostPort", "op": "gt", "value": 0, "message": "warn first"},
        {"action": "deny", "field": "object.hostPort", "op": "gt", "value": 0, "message": "deny second"},
    ]
    result = admit(doc(policies=[policy(validations=validations)]), req(), 100)
    assert result["state"] == "skipped" and result["reason"] == "deny"
    assert result["stages"] == list(STAGES[:4]) and result["denials"] == ["deny second"]


def test_dry_run_is_still_evaluated():
    result = admit(doc(), req(dryRun=True), 100)
    assert result["state"] == "skipped" and result["reason"] == "deny"
    assert result["stages"] == list(STAGES[:4])


def test_missing_parameter_obeys_the_failure_policy():
    strict = policy(paramRef="limits")
    result = admit(doc(params={}, policies=[strict]), req(), 100)
    assert result["state"] == "skipped" and result["reason"] == "param"
    assert result["stages"] == list(STAGES[:3])


def test_reinvocation_keeps_one_audit_annotation():
    audits = [
        {"action": "audit", "field": "object.hostPort", "op": "gt", "value": 0, "message": "audited once"},
        {"action": "audit", "field": "object.hostPort", "op": "gt", "value": 0, "message": "audited once"},
    ]
    both = policy(validations=audits, reinvocationPolicy="IfNeeded")
    result = admit(doc(policies=[both]), req(), 100)
    assert result["state"] == "admitted" and result["stages"] == list(STAGES)
    assert result["annotations"] == ["audited once"]
    assert result["handle"] == "admit_" + result["digest"] and result["stamp"] == 100
