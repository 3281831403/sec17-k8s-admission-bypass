"""Admission review over six ordered stages.

A request is parsed, matched against policy rules and selectors, bound to its
parameters, validated, reinvoked when the policy asks for it, and only then
decided.  A deny always wins over warn and audit records, a missing parameter
obeys the failure policy, and a dry-run request is never short-circuited.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid admission review"
STAGES = ("request", "match", "param", "validate", "reinvoke", "decide")
MAX_POLICIES = 6
MAX_RULES = 4
MAX_VALIDATIONS = 4
MAX_CONDITIONS = 3
OPS = ("CREATE", "UPDATE", "DELETE", "CONNECT")
SCOPES = ("Namespaced", "Cluster", "*")
DNS = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
API = re.compile(r"^(\*|[a-z0-9][a-z0-9.-]*)?$")
VERSION = re.compile(r"^(\*|v[0-9]+((alpha|beta)[0-9]+)?)$")
RESOURCE = re.compile(r"^(\*|[a-z][a-z0-9./*-]*)$")
SUB = re.compile(r"^([a-z][a-z0-9-]*)?$")
NAME = re.compile(r"^([a-z0-9]([-a-z0-9.]*[a-z0-9])?)?$")
USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}$")
LABEL = re.compile(r"^[a-z0-9][a-z0-9./-]{0,62}$")
KEY = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,31}$")
FIELD = re.compile(r"^(object|param)\.[A-Za-z][A-Za-z0-9.]*$")
VOP = ("eq", "ne", "gt", "lt", "in")

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def _rule(raw):
    body = _exact(raw, ("operations", "apiGroups", "apiVersions", "resources", "scope", "resourceNames"))
    operations = []
    for item in _items(body["operations"], 1, 4):
        if (item not in OPS and item != "*") or item in operations:
            _fail()
        operations.append(item)
    api_groups = []
    for item in _items(body["apiGroups"], 1, 3):
        if not isinstance(item, str) or API.match(item) is None or item in api_groups:
            _fail()
        api_groups.append(item)
    versions = []
    for item in _items(body["apiVersions"], 1, 3):
        if not isinstance(item, str) or VERSION.match(item) is None or item in versions:
            _fail()
        versions.append(item)
    resources = []
    for item in _items(body["resources"], 1, 4):
        if not isinstance(item, str) or RESOURCE.match(item) is None or item in resources:
            _fail()
        resources.append(item)
    if body["scope"] not in SCOPES:
        _fail()
    names = []
    for item in _items(body["resourceNames"], 0, 3):
        if not isinstance(item, str) or not item or NAME.match(item) is None or item in names:
            _fail()
        names.append(item)
    return {
        "operations": operations,
        "apiGroups": api_groups,
        "apiVersions": versions,
        "resources": resources,
        "scope": body["scope"],
        "resourceNames": names,
    }


def _selector(raw):
    body = _exact(raw, ("matchLabels",))
    if not isinstance(body["matchLabels"], dict) or len(body["matchLabels"]) > 4:
        _fail()
    labels = {}
    for key, value in body["matchLabels"].items():
        if not isinstance(key, str) or LABEL.match(key) is None:
            _fail()
        if not isinstance(value, str) or not value or not value.isascii():
            _fail()
        labels[key] = value
    return {"matchLabels": labels}


def _validation(raw):
    body = _exact(raw, ("action", "field", "op", "value", "message"))
    if body["action"] not in ("deny", "warn", "audit"):
        _fail()
    if not isinstance(body["field"], str) or FIELD.match(body["field"]) is None:
        _fail()
    if body["op"] not in VOP:
        _fail()
    message = _text(body["message"], 80)
    value = body["value"]
    if body["op"] in ("gt", "lt"):
        if isinstance(value, bool) or not isinstance(value, int):
            _fail()
    elif body["op"] == "in":
        value = list(_items(value, 1, 4))
        for item in value:
            if not isinstance(item, str) or not item.isascii():
                _fail()
    elif isinstance(value, bool) or not isinstance(value, (int, str)):
        _fail()
    return {"action": body["action"], "field": body["field"], "op": body["op"], "value": value, "message": message}


def profile():
    """Report the stage order and the numeric bounds of the review."""
    return {
        "stages": list(STAGES),
        "max_policies": MAX_POLICIES,
        "max_rules": MAX_RULES,
        "max_validations": MAX_VALIDATIONS,
        "operations": list(OPS),
    }


def compile_policies(document):
    """Validate the cluster policies and their parameter table."""
    raw = _exact(document, ("cluster", "policies", "params", "max_policies"))
    cluster = _text(raw["cluster"], 63)
    if DNS.match(cluster) is None:
        _fail()
    limit = _int(raw["max_policies"], 1, MAX_POLICIES)
    params = {}
    if not isinstance(raw["params"], dict) or len(raw["params"]) > 8:
        _fail()
    for key, value in raw["params"].items():
        if not isinstance(key, str) or DNS.match(key) is None:
            _fail()
        if not isinstance(value, dict) or len(value) > 4:
            _fail()
        for entry, number in value.items():
            if not isinstance(entry, str) or KEY.match(entry) is None:
                _fail()
            if isinstance(number, bool) or not isinstance(number, (int, str)):
                _fail()
        params[key] = dict(value)
    policies = []
    for item in _items(raw["policies"], 1, limit):
        entry = _exact(
            item,
            (
                "name",
                "rules",
                "matchConditions",
                "namespaceSelector",
                "objectSelector",
                "paramRef",
                "failurePolicy",
                "validations",
                "reinvocationPolicy",
            ),
        )
        name = _text(entry["name"], 63)
        if DNS.match(name) is None or any(seen["name"] == name for seen in policies):
            _fail()
        rules = [_rule(rule) for rule in _items(entry["rules"], 1, MAX_RULES)]
        conditions = []
        for condition in _items(entry["matchConditions"], 0, MAX_CONDITIONS):
            body = _exact(condition, ("key", "value"))
            if body["key"] not in ("user", "operation", "namespace", "name", "apiGroup"):
                _fail()
            conditions.append({"key": body["key"], "value": _text(body["value"], 63)})
        selector = _selector(entry["namespaceSelector"])
        object_selector = _selector(entry["objectSelector"])
        param_ref = _text(entry["paramRef"], 63, 0)
        if param_ref and DNS.match(param_ref) is None:
            _fail()
        if entry["failurePolicy"] not in ("Fail", "Ignore"):
            _fail()
        validations = [_validation(item) for item in _items(entry["validations"], 1, MAX_VALIDATIONS)]
        if entry["reinvocationPolicy"] not in ("Never", "IfNeeded"):
            _fail()
        policies.append(
            {
                "name": name,
                "rules": rules,
                "matchConditions": conditions,
                "namespaceSelector": selector,
                "objectSelector": object_selector,
                "paramRef": param_ref,
                "failurePolicy": entry["failurePolicy"],
                "validations": validations,
                "reinvocationPolicy": entry["reinvocationPolicy"],
            }
        )
    return {
        "state": "configured",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "cluster": cluster,
        "max_policies": limit,
        "params": params,
        "policies": policies,
    }


def _request(raw):
    body = _exact(
        raw,
        (
            "user",
            "groups",
            "operation",
            "apiGroup",
            "apiVersion",
            "resource",
            "subresource",
            "namespace",
            "name",
            "object",
            "labels",
            "namespaceLabels",
            "dryRun",
        ),
    )
    user = _text(body["user"], 64)
    if USER.match(user) is None:
        _fail()
    groups = []
    for item in _items(body["groups"], 0, 4):
        if not isinstance(item, str) or USER.match(item) is None or item in groups:
            _fail()
        groups.append(item)
    if body["operation"] not in OPS:
        _fail()
    api_group = _text(body["apiGroup"], 63, 0)
    if api_group and API.match(api_group) is None:
        _fail()
    version = _text(body["apiVersion"], 16)
    if VERSION.match(version) is None or version == "*":
        _fail()
    resource = _text(body["resource"], 63)
    if RESOURCE.match(resource) is None:
        _fail()
    subresource = _text(body["subresource"], 32, 0)
    if SUB.match(subresource) is None:
        _fail()
    namespace = _text(body["namespace"], 63, 0)
    if namespace and DNS.match(namespace) is None:
        _fail()
    name = _text(body["name"], 63, 0)
    if NAME.match(name) is None:
        _fail()
    if not isinstance(body["object"], dict) or len(body["object"]) > 6:
        _fail()
    obj = {}
    for key, value in body["object"].items():
        if not isinstance(key, str) or KEY.match(key) is None:
            _fail()
        if isinstance(value, bool):
            obj[key] = value
        elif isinstance(value, int):
            obj[key] = value
        elif isinstance(value, str) and value.isascii():
            obj[key] = value
        else:
            _fail()
    for key in ("labels", "namespaceLabels"):
        if not isinstance(body[key], dict) or len(body[key]) > 4:
            _fail()
        for label, value in body[key].items():
            if not isinstance(label, str) or LABEL.match(label) is None:
                _fail()
            if not isinstance(value, str) or not value.isascii():
                _fail()
    if not isinstance(body["dryRun"], bool):
        _fail()
    return {
        "user": user,
        "groups": groups,
        "operation": body["operation"],
        "apiGroup": api_group,
        "apiVersion": version,
        "resource": resource,
        "subresource": subresource,
        "namespace": namespace,
        "name": name,
        "object": obj,
        "labels": dict(body["labels"]),
        "namespaceLabels": dict(body["namespaceLabels"]),
        "dryRun": body["dryRun"],
    }


def _resource_key(body):
    """Whole-string resource coordinate of a request.

    A request carrying a subresource is bound as ``resource/subresource`` and
    must hit a rule entry declaring that exact whole string; a bare resource
    entry (``deployments``) never covers ``deployments/status``, and a
    subresource entry never matches a bare request.  The standalone ``*``
    resource entry is the only wildcard and matches every coordinate.
    """
    if body["subresource"]:
        return body["resource"] + "/" + body["subresource"]
    return body["resource"]


def _rule_hit(rule, body):
    if "*" not in rule["operations"] and body["operation"] not in rule["operations"]:
        return False
    if "*" not in rule["apiGroups"] and body["apiGroup"] not in rule["apiGroups"]:
        return False
    if "*" not in rule["apiVersions"] and body["apiVersion"] not in rule["apiVersions"]:
        return False
    resource = _resource_key(body)
    if "*" not in rule["resources"] and resource not in rule["resources"]:
        return False
    # Scope is decided by whether the request carries a namespace: a
    # Namespaced rule cannot hit a cluster-level request and a Cluster rule
    # cannot hit a namespaced one; "*" covers both.
    namespaced = bool(body["namespace"])
    if rule["scope"] == "Namespaced" and not namespaced:
        return False
    if rule["scope"] == "Cluster" and namespaced:
        return False
    if rule["resourceNames"] and body["name"] not in rule["resourceNames"]:
        return False
    return True


def _selector_hit(selector, labels):
    wanted = selector["matchLabels"]
    if not wanted:
        return True
    labels = labels or {}
    for key, value in wanted.items():
        # Exact label equality; a missing label set (or a missing key) makes
        # a non-empty selector fail closed instead of passing the request.
        if labels.get(key) != value:
            return False
    return True


def _conditions_hit(policy, body):
    for condition in policy["matchConditions"]:
        if condition["key"] == "user":
            left = body["user"]
        elif condition["key"] == "operation":
            left = body["operation"]
        elif condition["key"] == "namespace":
            left = body["namespace"]
        elif condition["key"] == "name":
            left = body["name"]
        else:
            left = body["apiGroup"]
        if left != condition["value"]:
            return False
    return True


def match_policy(configured, request):
    """Match rules, scope, conditions and both selectors without fail-open shortcuts."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    # Dry-run requests walk the exact same matching path as normal requests.
    hits = []
    for policy in configured["policies"]:
        if not any(_rule_hit(rule, body) for rule in policy["rules"]):
            continue
        if not _selector_hit(policy["namespaceSelector"], body["namespaceLabels"]):
            continue
        if not _selector_hit(policy["objectSelector"], body["labels"]):
            continue
        if not _conditions_hit(policy, body):
            continue
        hits.append(policy)
    state = dict(configured)
    state.update(
        {
            "state": "matched",
            "stage": "match",
            "stages": list(STAGES[:2]),
            "dry_run": body["dryRun"],
            "request": body,
            "policies": hits,
        }
    )
    return state


def resolve_params(matched, request):
    """Bind every matched policy to its parameters under the failure policy."""
    if matched.get("state") != "matched":
        return matched
    body = _request(request)
    resolved = {}
    policies = []
    for policy in matched["policies"]:
        ref = policy["paramRef"]
        if not ref:
            resolved[policy["name"]] = {}
            policies.append(policy)
            continue
        if ref not in matched["params"]:
            if policy["failurePolicy"] == "Fail":
                # A rejecting failure policy halts the chain at the param stage.
                return _skip("param", "param")
            # Ignore: tolerate the missing reference and keep the policy in the
            # chain with an empty parameter set; param.* lookups then surface as
            # evaluation errors that this same failure policy tolerates.
            resolved[policy["name"]] = {}
            policies.append(policy)
            continue
        resolved[policy["name"]] = dict(matched["params"][ref])
        policies.append(policy)
    state = dict(matched)
    state.update(
        {
            "state": "params",
            "stage": "param",
            "stages": list(STAGES[:3]),
            "policies": policies,
            "resolved": resolved,
            "dry_run": body["dryRun"],
        }
    )
    return state


def _evaluate(validation, obj, params):
    """Evaluate one validation expression.

    Returns True/False for a definite verdict and None for an evaluation
    error: the referenced field is missing or its type does not fit the
    operator / comparison literal.
    """
    field = validation["field"]
    scope, _, key = field.partition(".")
    source = obj if scope == "object" else params
    if not isinstance(source, dict) or key not in source:
        return None
    left = source[key]
    value = validation["value"]
    op = validation["op"]
    if op in ("gt", "lt"):
        if isinstance(left, bool) or not isinstance(left, int):
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        return left > value if op == "gt" else left < value
    if op == "in":
        # The compiled literal is a list of ASCII strings.
        if not isinstance(left, str):
            return None
        return left in value
    # eq / ne: comparison literals are int or ASCII str at compile time;
    # a field carrying a different type is a type mismatch, not a false hit.
    if isinstance(left, bool) or type(left) is not type(value):
        return None
    equal = left == value
    return equal if op == "eq" else not equal


def evaluate_policy(param_state, request):
    """Collect denials, warnings and audit records across the whole chain.

    Every validation of every matched policy is evaluated before any verdict
    is returned: a warning never interrupts collection of later denials and
    the document order cannot change the conclusion.  A definite deny always
    takes effect (it is not governed by the policy failure policy) and wins
    over warnings, audits and evaluation errors.  Evaluation errors obey the
    failure policy: a Fail-policy error halts at the validate stage once the
    full collection pass has finished.
    """
    if param_state.get("state") != "params":
        return param_state
    body = _request(request)
    denials = []
    warnings = []
    audits = []
    evaluation_failed = False
    for policy in param_state["policies"]:
        failure_policy = policy["failurePolicy"]
        params = param_state["resolved"].get(policy["name"], {})
        for validation in policy["validations"]:
            verdict = _evaluate(validation, body["object"], params)
            if verdict is None:
                if failure_policy == "Fail":
                    evaluation_failed = True
                continue
            if not verdict:
                continue
            action = validation["action"]
            if action == "deny":
                denials.append(validation["message"])
            elif action == "warn":
                warnings.append(validation["message"])
            else:
                audits.append(validation["message"])
    if denials:
        state = dict(param_state)
        state.update(
            {
                "state": "skipped",
                "stage": "validate",
                "stages": list(STAGES[:4]),
                "allowed": False,
                "reason": "deny",
                "denials": sorted(denials),
            }
        )
        return state
    if evaluation_failed:
        return _skip("validate", "error")
    state = dict(param_state)
    state.update(
        {
            "state": "validated",
            "stage": "validate",
            "stages": list(STAGES[:4]),
            "warnings": sorted(warnings),
            "annotations": sorted(audits),
        }
    )
    return state


def reinvoke(validated, request):
    """Re-evaluate audit validations of IfNeeded policies once and merge.

    The second evaluation appends its audit messages to the ones collected at
    the validate stage; the merged annotation stream is deduplicated by
    message so a re-evaluated or duplicated rule yields one annotation.
    """
    if validated.get("state") != "validated":
        return validated
    body = _request(request)
    extra = []
    if any(policy["reinvocationPolicy"] == "IfNeeded" for policy in validated["policies"]):
        for policy in validated["policies"]:
            params = validated["resolved"][policy["name"]]
            for validation in policy["validations"]:
                if validation["action"] != "audit":
                    continue
                if _evaluate(validation, body["object"], params) is True:
                    extra.append(validation["message"])
    annotations = sorted(set(list(validated.get("annotations", [])) + extra))
    state = dict(validated)
    state.update(
        {
            "state": "reinvolved",
            "stage": "reinvoke",
            "stages": list(STAGES[:5]),
            "annotations": annotations,
            "reinvolved": bool(extra),
        }
    )
    return state


def decide(reinvolved, now):
    """Bind an admitted request to a digest and a handle."""
    if reinvolved.get("state") not in ("validated", "reinvolved"):
        return reinvolved
    stamp = _int(now, 0, 10 ** 9)
    body = reinvolved["request"]
    names = ",".join(sorted(policy["name"] for policy in reinvolved["policies"]))
    material = "|".join(
        [
            reinvolved["cluster"],
            body["user"],
            body["operation"],
            body["apiGroup"],
            body["resource"],
            body["subresource"],
            body["namespace"],
            body["name"],
            names,
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(reinvolved)
    state.update(
        {
            "state": "admitted",
            "stage": "decide",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "admit_" + digest,
            "stamp": stamp,
            "annotations": list(reinvolved["annotations"]),
        }
    )
    return state


def admit(document, request, now):
    """Drive request, match, param, validate, reinvoke and decide."""
    try:
        configured = compile_policies(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("request", "malformed_policy")
    try:
        matched = match_policy(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("match", "malformed_request")
    if matched["state"] != "matched":
        return matched
    try:
        param_state = resolve_params(matched, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("param", "malformed_param")
    if param_state["state"] != "params":
        return param_state
    try:
        validated = evaluate_policy(param_state, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("validate", "malformed_validate")
    if validated["state"] == "skipped":
        return validated
    try:
        reinvoked = reinvoke(validated, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("reinvoke", "malformed_reinvoke")
    try:
        return decide(reinvoked, now)
    except (ValueError, TypeError):
        return _rejected("decide", "malformed_decide")
