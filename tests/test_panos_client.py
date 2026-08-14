import pytest

from panorama_mcp.panos_client import PanoramaClient


def test_xpath_rejects_injection_characters():
    with pytest.raises(ValueError):
        PanoramaClient._rules_xpath("shared' or '1'='1", "pre-rulebase")


def test_rule_xpath_contains_expected_panorama_path():
    xpath = PanoramaClient._rules_xpath("apps", "pre-rulebase")
    assert xpath.endswith("/device-group/entry[@name='apps']/pre-rulebase/security/rules")


def test_shared_rules_use_shared_configuration_path():
    xpath = PanoramaClient._rules_xpath("shared", "pre-rulebase")
    assert xpath == "/config/shared/pre-rulebase/security/rules"
