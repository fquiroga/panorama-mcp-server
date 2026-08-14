from __future__ import annotations

from typing import Any
from xml.etree import ElementTree as ET

import httpx


class PanoramaApiError(RuntimeError):
    """Raised when Panorama returns an API or transport error."""


def _xpath_value(value: str) -> str:
    if not value or any(char in value for char in "'\"\n\r"):
        raise ValueError("Panorama names must be non-empty and cannot contain quotes or newlines")
    return value


def _members(node: ET.Element | None) -> list[str]:
    if node is None:
        return []
    return [member.text or "" for member in node.findall("./member")]


def _rule_mapping(entry: ET.Element) -> dict[str, Any]:
    def members(name: str) -> list[str]:
        return _members(entry.find(f"./{name}"))

    return {
        "name": entry.attrib.get("name", ""),
        "source_zones": members("from"),
        "source_addresses": members("source"),
        "destination_zones": members("to"),
        "destination_addresses": members("destination"),
        "applications": members("application"),
        "services": members("service"),
        "action": entry.findtext("./action", default="allow"),
        "disabled": entry.findtext("./disabled", default="no"),
        "tags": members("tag"),
    }


class PanoramaClient:
    def __init__(self, url: str, api_key: str, verify_tls: bool = True, timeout: float = 20):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.verify_tls = verify_tls
        self.timeout = timeout

    async def _request(self, params: dict[str, str]) -> ET.Element:
        params = {**params, "key": self.api_key}
        try:
            async with httpx.AsyncClient(verify=self.verify_tls, timeout=self.timeout) as client:
                response = await client.post(f"{self.url}/api", params=params)
                response.raise_for_status()
        except httpx.HTTPError as exc:
            raise PanoramaApiError("Panorama API request failed") from exc

        try:
            root = ET.fromstring(response.text)
        except ET.ParseError as exc:
            raise PanoramaApiError("Panorama returned invalid XML") from exc

        if root.attrib.get("status") != "success":
            message = " ".join(root.findall(".//msg/line")[0].itertext()) if root.findall(".//msg/line") else "unknown API error"
            raise PanoramaApiError(f"Panorama rejected the request: {message}")
        return root

    @staticmethod
    def _rules_xpath(device_group: str, rulebase: str) -> str:
        dg = _xpath_value(device_group)
        rb = _xpath_value(rulebase)
        if dg == "shared":
            return f"/config/shared/{rb}/security/rules"
        return (
            "/config/devices/entry[@name='localhost.localdomain']"
            f"/device-group/entry[@name='{dg}']/{rb}/security/rules"
        )

    async def list_device_groups(self) -> list[str]:
        xpath = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry"
        root = await self._request({"type": "config", "action": "show", "xpath": xpath})
        return [entry.attrib["name"] for entry in root.findall(".//device-group/entry") if "name" in entry.attrib]

    async def get_security_rules(self, device_group: str, rulebase: str) -> list[dict[str, Any]]:
        root = await self._request({
            "type": "config",
            "action": "show",
            "xpath": self._rules_xpath(device_group, rulebase),
        })
        entries = root.findall(".//rules/entry")
        return [_rule_mapping(entry) for entry in entries if entry.attrib.get("name")]

    async def raw_config_show(self, xpath: str) -> str:
        _xpath_value(xpath)
        root = await self._request({"type": "config", "action": "show", "xpath": xpath})
        return ET.tostring(root, encoding="unicode")
