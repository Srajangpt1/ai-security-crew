"""Per-session memory: what the user said and what looked like an injection."""

import json
import os
import re
from pathlib import Path
from typing import Any

from mcp_security_review.guard.clip import clip

MAX_PROMPTS = 5
# Flagged content stays for the session; the cap only stops runaway growth, and
# an attacker would need this many separate flagged injections to push one out.
MAX_FLAGGED = 20
MAX_TEXT = 4000
MAX_WRITTEN = 100
MAX_CONTENT = 12_000
_KEYS = ("prompts", "flagged", "written", "notices")


def guard_home() -> Path:
    """Folder for guard state; ASC_GUARD_HOME overrides the default."""
    override = os.environ.get("ASC_GUARD_HOME")
    return Path(override) if override else Path.home() / ".ai-security-crew" / "guard"


class SessionStore:
    """Small JSON file per session. Tool output never counts as user text."""

    def __init__(self, session_id: str, home: Path | None = None) -> None:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id) or "unknown"
        self.path = (home or guard_home()) / "sessions" / f"{safe}.json"

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {**{k: [] for k in _KEYS}, "contents": {}}
        out: dict[str, Any] = {k: [str(x) for x in data.get(k, [])] for k in _KEYS}
        contents = data.get("contents")
        out["contents"] = contents if isinstance(contents, dict) else {}
        return out

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(self.path)

    def add_prompt(self, text: str) -> None:
        """Remember a message the user typed."""
        data = self._load()
        data["prompts"] = [*data["prompts"], clip(text, MAX_TEXT, 0.6)][-MAX_PROMPTS:]
        self._save(data)

    def add_flagged(self, text: str) -> None:
        """Remember content that tried to instruct the agent."""
        data = self._load()
        data["flagged"] = [*data["flagged"], clip(text, MAX_TEXT)][-MAX_FLAGGED:]
        self._save(data)

    def prompts(self) -> list[str]:
        """The user's most recent messages, oldest first."""
        return self._load()["prompts"]

    def flagged(self) -> list[str]:
        """Content flagged earlier in this session."""
        return self._load()["flagged"]

    def add_written(self, path: str, content: str | None = None) -> None:
        """Remember a file the agent wrote, so later commands that run it are
        judged with its content."""
        data = self._load()
        written = [p for p in data["written"] if p != path]
        data["written"] = [*written, path][-MAX_WRITTEN:]
        contents = {k: v for k, v in data["contents"].items() if k in data["written"]}
        if content is not None:
            contents[path] = clip(content, MAX_CONTENT)
        data["contents"] = contents
        self._save(data)

    def written_content(self, path: str) -> str | None:
        """What the agent wrote to `path` with the Write tool, if known."""
        value = self._load()["contents"].get(path)
        return value if isinstance(value, str) else None

    def written(self) -> list[str]:
        """Absolute paths of files the agent wrote in this session."""
        return self._load()["written"]

    def first_notice(self, key: str) -> bool:
        """True the first time `key` is seen in this session."""
        data = self._load()
        if key in data["notices"]:
            return False
        data["notices"] = [*data["notices"], key]
        self._save(data)
        return True
