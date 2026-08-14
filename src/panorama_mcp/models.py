from dataclasses import dataclass, field
from typing import Any

POLICY_FIELDS = (
    "source_zones",
    "source_addresses",
    "destination_zones",
    "destination_addresses",
    "applications",
    "services",
)


@dataclass(frozen=True)
class RuleRequest:
    device_group: str
    rulebase: str
    source_zones: tuple[str, ...] = ("any",)
    source_addresses: tuple[str, ...] = ("any",)
    destination_zones: tuple[str, ...] = ("any",)
    destination_addresses: tuple[str, ...] = ("any",)
    applications: tuple[str, ...] = ("any",)
    services: tuple[str, ...] = ("any",)
    action: str = "allow"


@dataclass(frozen=True)
class PolicyRule:
    name: str
    position: int
    action: str
    source_zones: tuple[str, ...] = ("any",)
    source_addresses: tuple[str, ...] = ("any",)
    destination_zones: tuple[str, ...] = ("any",)
    destination_addresses: tuple[str, ...] = ("any",)
    applications: tuple[str, ...] = ("any",)
    services: tuple[str, ...] = ("any",)
    disabled: bool = False
    tags: tuple[str, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "position": self.position,
            "action": self.action,
            "source_zones": list(self.source_zones),
            "source_addresses": list(self.source_addresses),
            "destination_zones": list(self.destination_zones),
            "destination_addresses": list(self.destination_addresses),
            "applications": list(self.applications),
            "services": list(self.services),
            "disabled": self.disabled,
            "tags": list(self.tags),
        }
