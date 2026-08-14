from panorama_mcp.models import PolicyRule
from panorama_mcp.policy import normalize_request, preclear, search_policy


def rule(name: str, action: str = "allow", **kwargs) -> PolicyRule:
    defaults = {
        "source_zones": ("app",),
        "source_addresses": ("reporting-subnet",),
        "destination_zones": ("data",),
        "destination_addresses": ("postgres-prod",),
        "applications": ("postgresql",),
        "services": ("service-postgresql",),
    }
    defaults.update(kwargs)
    return PolicyRule(name=name, position=1, action=action, **defaults)


def request(**overrides):
    payload = {
        "source_zones": ["app"],
        "source_addresses": ["reporting-subnet"],
        "destination_zones": ["data"],
        "destination_addresses": ["postgres-prod"],
        "applications": ["postgresql"],
        "services": ["service-postgresql"],
        "action": "allow",
    }
    payload.update(overrides)
    return normalize_request(payload, "shared", "pre-rulebase")


def test_exact_duplicate_is_blocking():
    matches = search_policy([rule("existing")], request())
    assert matches[0]["classification"] == "exact-duplicate"
    assert preclear([rule("existing")], request())["status"] == "blocked"


def test_broader_rule_covers_request():
    existing = rule("broader", source_addresses=("any",), services=("any",))
    matches = search_policy([existing], request())
    assert matches[0]["classification"] == "covered-by-existing-rule"


def test_earlier_deny_is_a_conflict():
    matches = search_policy([rule("deny-first", action="deny")], request())
    assert matches[0]["classification"] == "conflict"
    assert preclear([rule("deny-first", action="deny")], request())["status"] == "blocked"


def test_partial_overlap_requires_review():
    existing = rule("partial", source_zones=("app", "batch"))
    requested = request(source_zones=["app", "ops"])
    matches = search_policy([existing], requested)
    assert matches[0]["classification"] == "partial-overlap"
    assert preclear([existing], requested)["status"] == "review-required"


def test_disabled_rules_do_not_block():
    existing = rule("disabled", disabled=True)
    assert search_policy([existing], request()) == []


def test_request_lists_are_canonicalized():
    normalized = request(source_zones=["app", "app"], applications=["postgresql", "ssl"])
    assert normalized.source_zones == ("app",)
    assert normalized.applications == ("postgresql", "ssl")
