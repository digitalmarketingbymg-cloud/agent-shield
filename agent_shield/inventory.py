"""Load a user-supplied software inventory.

The inventory is a JSON file the operator supplies. Agent Shield never
invents one and never reads anyone else's. Two shapes are accepted:

Shape A (components with packages):

  {
    "components": [
      {
        "name": "my-app",
        "ecosystem": "npm",
        "packages": [
          {"name": "lodash", "version": "4.17.20", "scope": "prod"}
        ],
        "runtimes": [
          {"name": "node", "version": "20.11.0"}
        ]
      }
    ]
  }

Shape B (flat package list):

  {
    "packages": [
      {"name": "requests", "version": "2.28.0", "ecosystem": "pypi",
       "component": "billing-service"}
    ]
  }

A package entry may carry its own "ecosystem"; otherwise the
component's ecosystem applies. Runtimes are matched as packages in
the "runtime" ecosystem.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass
class Package:
    name: str
    version: str
    ecosystem: str
    component: str
    scope: str = "prod"

    def key(self):
        return (self.ecosystem.lower(), self.name.lower())


@dataclass
class Inventory:
    packages: list = field(default_factory=list)
    source: str = ""

    def __len__(self):
        return len(self.packages)


def _packages_from_component(component):
    out = []
    comp_name = component.get("name", "unnamed-component")
    comp_eco = component.get("ecosystem", "")
    for raw in component.get("packages", []) or []:
        out.append(
            Package(
                name=str(raw["name"]),
                version=str(raw["version"]),
                ecosystem=str(raw.get("ecosystem", comp_eco)),
                component=comp_name,
                scope=str(raw.get("scope", "prod")),
            )
        )
    for raw in component.get("runtimes", []) or []:
        out.append(
            Package(
                name=str(raw["name"]),
                version=str(raw["version"]),
                ecosystem="runtime",
                component=comp_name,
                scope="runtime",
            )
        )
    return out


def load_inventory(path):
    """Load and normalize an inventory JSON file into an Inventory."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    inv = Inventory(source=str(path))
    if isinstance(data, dict) and "components" in data:
        for component in data["components"]:
            inv.packages.extend(_packages_from_component(component))
    elif isinstance(data, dict) and "packages" in data:
        for raw in data["packages"]:
            inv.packages.append(
                Package(
                    name=str(raw["name"]),
                    version=str(raw["version"]),
                    ecosystem=str(raw.get("ecosystem", "")),
                    component=str(raw.get("component", "inventory")),
                    scope=str(raw.get("scope", "prod")),
                )
            )
    elif isinstance(data, list):
        # A bare list is treated as components.
        for component in data:
            if isinstance(component, dict) and "packages" in component:
                inv.packages.extend(_packages_from_component(component))
    else:
        raise ValueError(
            "inventory file must contain a 'components' list or a 'packages' list"
        )
    return inv
