from collections.abc import Iterable, Mapping
from typing import Any

from .models import POLICY_FIELDS, PolicyRule, RuleRequest


def _values(value: Any) -> tuple[str, ...]:
    if value is None:
        return ("any",)
    if isinstance(value, str):
        values = (value,)
    else:
        values = tuple(str(item) for item in value)
    normalized = tuple(sorted({item.strip() for item in values if item and item.strip()}))
    return normalized or ("any",)


def normalize_request(payload: Mapping[str, Any], default_device_group: str, default_rulebase: str) -> RuleRequest:
    def field(name: str) -> tuple[str, ...]:
        return _values(payload.get(name))

    return RuleRequest(
        device_group=str(payload.get("device_group") or default_device_group),
        rulebase=str(payload.get("rulebase") or default_rulebase),
        source_zones=field("source_zones"),
        source_addresses=field("source_addresses"),
        destination_zones=field("destination_zones"),
        destination_addresses=field("destination_addresses"),
        applications=field("applications"),
        services=field("services"),
        action=str(payload.get("action") or "allow").lower(),
    )


def rule_from_mapping(data: Mapping[str, Any], position: int) -> PolicyRule:
    return PolicyRule(
        name=str(data.get("name") or data.get("@name") or f"rule-{position}"),
        position=position,
        action=str(data.get("action") or "allow").lower(),
        source_zones=_values(data.get("source_zones")),
        source_addresses=_values(data.get("source_addresses")),
        destination_zones=_values(data.get("destination_zones")),
        destination_addresses=_values(data.get("destination_addresses")),
        applications=_values(data.get("applications")),
        services=_values(data.get("services")),
        disabled=str(data.get("disabled", "no")).lower() in {"yes", "true"},
        tags=_values(data.get("tags")) if data.get("tags") else (),
        raw=dict(data),
    )


def _contains(existing: Iterable[str], requested: Iterable[str]) -> bool:
    left, right = set(existing), set(requested)
    return "any" in left or left.issuperset(right)


def _intersects(left: Iterable[str], right: Iterable[str]) -> bool:
    a, b = set(left), set(right)
    return "any" in a or "any" in b or bool(a & b)


def _covers(rule: PolicyRule, request: RuleRequest) -> bool:
    return all(_contains(getattr(rule, field), getattr(request, field)) for field in POLICY_FIELDS)


def _exact(rule: PolicyRule, request: RuleRequest) -> bool:
    return all(set(getattr(rule, field)) == set(getattr(request, field)) for field in POLICY_FIELDS)


def _overlaps(rule: PolicyRule, request: RuleRequest) -> bool:
    return all(_intersects(getattr(rule, field), getattr(request, field)) for field in POLICY_FIELDS)


def classify_rule(rule: PolicyRule, request: RuleRequest) -> str | None:
    if rule.disabled:
        return None
    if _exact(rule, request):
        return "exact-duplicate" if rule.action == request.action else "conflict"
    if _covers(rule, request):
        return "covered-by-existing-rule" if rule.action == request.action else "conflict"
    if _overlaps(rule, request):
        return "partial-overlap"
    return None


def search_policy(rules: Iterable[PolicyRule], request: RuleRequest) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    for rule in rules:
        classification = classify_rule(rule, request)
        if classification:
            matches.append({
                "classification": classification,
                "rule": rule.as_dict(),
                "reason": _reason(classification, rule, request),
            })
    return matches


def _reason(classification: str, rule: PolicyRule, request: RuleRequest) -> str:
    if classification == "exact-duplicate":
        return "all normalized match fields and the action are equal"
    if classification == "covered-by-existing-rule":
        return "the existing rule is equal or broader on every match field and has the same action"
    if classification == "conflict":
        return f"the existing rule matches the request before a new rule would run and has action {rule.action}"
    return "the existing rule overlaps the request on every normalized match field"


def preclear(rules: Iterable[PolicyRule], request: RuleRequest) -> dict[str, Any]:
    matches = search_policy(rules, request)
    blocking = [item for item in matches if item["classification"] in {
        "exact-duplicate", "covered-by-existing-rule", "conflict"
    }]
    return {
        "status": "blocked" if blocking else "review-required",
        "request": {
            "device_group": request.device_group,
            "rulebase": request.rulebase,
            "source_zones": list(request.source_zones),
            "source_addresses": list(request.source_addresses),
            "destination_zones": list(request.destination_zones),
            "destination_addresses": list(request.destination_addresses),
            "applications": list(request.applications),
            "services": list(request.services),
            "action": request.action,
        },
        "matches": matches,
        "operational_checks": {
            "candidate_changes": "not_collected",
            "configuration_locks": "not_collected",
            "commit_queue": "not_collected",
            "human_approval": "required",
        },
        "next_step": (
            "Resolve the blocking match before proposing a new rule."
            if blocking
            else "Review the evidence and collect Panorama operational state before any change."
        ),
    }
