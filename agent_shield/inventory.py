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
        # Whitespace is clerical, not identity: a padded name must
        # still match the feed (round-3 campaign, D3-5).
        return (self.ecosystem.strip().lower(), self.name.strip().lower())


@dataclass
class Inventory:
    packages: list = field(default_factory=list)
    source: str = ""

    def __len__(self):
        return len(self.packages)


def _require_entry(raw, what):
    if not isinstance(raw, dict) or "name" not in raw or "version" not in raw:
        raise ValueError(
            "every {0} entry needs at least a 'name' and a 'version'".format(what)
        )
    return raw


def _packages_from_component(component):
    if not isinstance(component, dict):
        raise ValueError("every component entry must be a JSON object")
    out = []
    comp_name = component.get("name", "unnamed-component")
    comp_eco = component.get("ecosystem", "")
    for raw in component.get("packages", []) or []:
        _require_entry(raw, "package")
        out.append(
            Package(
                name=str(raw["name"]).strip(),
                version=str(raw["version"]),
                ecosystem=str(raw.get("ecosystem", comp_eco)).strip(),
                component=comp_name,
                scope=str(raw.get("scope", "prod")),
            )
        )
    for raw in component.get("runtimes", []) or []:
        _require_entry(raw, "runtime")
        out.append(
            Package(
                name=str(raw["name"]).strip(),
                version=str(raw["version"]),
                ecosystem="runtime",
                component=comp_name,
                scope="runtime",
            )
        )
    return out


def _flat_package(raw):
    _require_entry(raw, "package")
    return Package(
        name=str(raw["name"]).strip(),
        version=str(raw["version"]),
        ecosystem=str(raw.get("ecosystem", "")).strip(),
        component=str(raw.get("component", "inventory")),
        scope=str(raw.get("scope", "prod")),
    )


def load_inventory(path):
    """Load and normalize an inventory JSON file into an Inventory."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    inv = Inventory(source=str(path))
    if isinstance(data, dict) and ("components" in data or "packages" in data):
        # Both shapes may appear in one file; every package in the
        # file is assessed. The earlier loader took "components"
        # only and silently dropped a flat "packages" list riding
        # alongside it, shrinking the assessed set without a word
        # (round-2 campaign, D2-3).
        components = data.get("components") or []
        if not isinstance(components, list):
            raise ValueError("inventory 'components' must be a list")
        for component in components:
            inv.packages.extend(_packages_from_component(component))
        flat = data.get("packages") or []
        if not isinstance(flat, list):
            raise ValueError("inventory 'packages' must be a list")
        for raw in flat:
            inv.packages.append(_flat_package(raw))
    elif isinstance(data, list):
        # A bare list is treated as components. An entry that is not
        # a component-shaped object is a malformed inventory, not a
        # zero: silently skipping entries would let a bad file read
        # as an empty inventory (round-2 campaign, D2-3).
        for component in data:
            if not isinstance(component, dict) or "packages" not in component:
                raise ValueError(
                    "every entry in a bare-list inventory must be a "
                    "component object with a 'packages' list"
                )
            inv.packages.extend(_packages_from_component(component))
    else:
        raise ValueError(
            "inventory file must contain a 'components' list or a 'packages' list"
        )
    return inv
