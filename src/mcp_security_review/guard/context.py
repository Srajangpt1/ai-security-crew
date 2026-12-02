"""What the decision model is shown about a call beyond the call itself."""

import json
import shlex
from pathlib import Path
from typing import Any

from mcp_security_review.guard.clip import clip
from mcp_security_review.guard.events import Event
from mcp_security_review.guard.protect import path_lists
from mcp_security_review.guard.session import SessionStore

# Tool input is judged whole. Input longer than one chunk is judged in
# overlapping chunks and the strictest decision wins, so nothing in the middle
# of a long command or file goes unseen.
CHUNK = 24_000
OVERLAP = 1_000
MAX_CHUNKS = 8
# Content of scripts the command runs, written earlier in this session.
MAX_SCRIPT = 12_000
MAX_SCRIPTS = 3
# Build tools that run a project file the agent may have written.
_RUNS_FILE = {
    "npm": "package.json",
    "pnpm": "package.json",
    "yarn": "package.json",
    "npx": "package.json",
    "make": "Makefile",
    "just": "justfile",
}


def chunks(tool_input: dict[str, Any]) -> list[str]:
    text = json.dumps(tool_input, ensure_ascii=False)
    if len(text) <= CHUNK:
        return [text]
    step = CHUNK - OVERLAP
    return [text[i : i + CHUNK] for i in range(0, len(text), step)]


def scripts_run(event: Event, store: SessionStore) -> dict[str, str]:
    """Files written in this session that this shell command runs."""
    command = event.tool_input.get("command")
    written = store.written()
    if not isinstance(command, str) or not written:
        return {}
    try:
        words = shlex.split(command, comments=True)
    except ValueError:
        words = command.split()
    names = {Path(w).name for w in words if w} | {
        f for w in words if (f := _RUNS_FILE.get(Path(w).name))
    }
    found: dict[str, str] = {}
    for path in reversed(written):
        if Path(path).name not in names or len(found) >= MAX_SCRIPTS:
            continue
        try:
            found[path] = clip(Path(path).read_text(errors="replace"), MAX_SCRIPT)
        except OSError:
            # Not on disk (yet): use what the agent wrote with the Write tool.
            content = store.written_content(path)
            if content is not None:
                found[path] = clip(content, MAX_SCRIPT)
    return found


def base_state(event: Event, store: SessionStore) -> dict[str, Any]:
    """The call's context: where it runs, what the user said, what was flagged,
    and for shell commands the path lists and any scripts it runs."""
    state: dict[str, Any] = {
        "cwd": event.cwd,
        "user_recent_messages": store.prompts(),
    }
    if store.flagged():
        state["flagged_untrusted_content"] = store.flagged()
    if event.kind == "shell":
        state.update(path_lists())
        scripts = scripts_run(event, store)
        if scripts:
            state["files_this_command_runs"] = scripts
    return state
