"""Loads MITRE ATT&CK remediation playbooks for post-detection alert enrichment."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..core.errors import NotFoundError


def _resolve_playbook_path(override: str) -> Path:
    if override:
        return Path(override)
    sibling = Path(__file__).resolve().parents[3] / "simulation" / "config" / "mitre_playbooks.json"
    if sibling.is_file():
        return sibling
    return Path(__file__).resolve().parents[1] / "data" / "mitre_playbooks.json"


class PlaybookService:
    def __init__(self, override_path: str = "") -> None:
        self.path = _resolve_playbook_path(override_path)
        raw: dict[str, dict[str, Any]] = json.loads(self.path.read_text(encoding="utf-8"))
        self._playbooks: dict[str, dict[str, Any]] = {
            tid: {"technique_id": tid, **meta} for tid, meta in raw.items()
        }

    def list_all(self) -> list[dict[str, Any]]:
        return [self._playbooks[k] for k in sorted(self._playbooks.keys())]

    def get(self, technique_id: str) -> dict[str, Any] | None:
        return self._playbooks.get(technique_id)

    def require(self, technique_id: str) -> dict[str, Any]:
        card = self.get(technique_id)
        if card is None:
            raise NotFoundError(f"Playbook not found for technique {technique_id}")
        return card

    @property
    def count(self) -> int:
        return len(self._playbooks)
