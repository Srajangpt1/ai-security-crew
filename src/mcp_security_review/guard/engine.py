"""Decide what to do with one event. Pure of any client format."""

import os
from pathlib import Path
from typing import Any

from mcp_security_review.guard import audit
from mcp_security_review.guard.context import MAX_CHUNKS, chunks, scripts_run
from mcp_security_review.guard.decision import Decision
from mcp_security_review.guard.events import FILE_WRITE_TOOLS, READ_ONLY_TOOLS, Event
from mcp_security_review.guard.jev import JevClient, JevError
from mcp_security_review.guard.policy import (
    Thresholds,
    decide_action,
    load_questions,
    load_thresholds,
)
from mcp_security_review.guard.protect import (
    path_lists,
    protected_target,
    sensitive_target,
)
from mcp_security_review.guard.scan import WARNING, scan_result
from mcp_security_review.guard.session import SessionStore

_RANK = {"allow": 0, "ask": 1, "deny": 2}
AUTH_NOTICE = (
    "asc-guard: TypeSafe rejected the API key ({status}), so tool calls are not "
    "being judged. Check TYPESAFE_API_KEY."
)


def is_enabled() -> bool:
    """The guard runs only when a key is set or ASC_GUARD_ENABLE is truthy."""
    flag = os.environ.get("ASC_GUARD_ENABLE", "").lower()
    return bool(os.environ.get("TYPESAFE_API_KEY")) or flag in ("1", "true", "yes")


def _base_state(event: Event, store: SessionStore) -> dict[str, Any]:
    state: dict[str, Any] = {
        "tool": event.tool,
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


def _unavailable(error: JevError, store: SessionStore) -> Decision:
    """Step aside: the client's own permission settings decide.

    A rejected key is reported to the user once per session, so a broken setup
    is not mistaken for a working guard.
    """
    if error.status in (401, 403) and store.first_notice("auth"):
        return Decision(notice=AUTH_NOTICE.format(status=error.status))
    return Decision()


def _pre(
    event: Event, client: JevClient, store: SessionStore, t: Thresholds
) -> Decision:
    target = protected_target(event)
    if target:
        return Decision(
            "deny",
            f"Blocked: {target} is agent config or a hook file. Ask the user to "
            "change it themselves.",
        )
    if event.tool in READ_ONLY_TOOLS:
        return Decision()
    questions = dict(load_questions()["action"])
    if event.kind == "shell":
        questions.update(load_questions()["shell"])
    sensitive = sensitive_target(event) is not None
    base = _base_state(event, store)
    parts = chunks(event.tool_input)
    worst = Decision()
    for i, part in enumerate(parts[:MAX_CHUNKS]):
        state = dict(base)
        if len(parts) == 1:
            state["input"] = event.tool_input
        else:
            state["input_part"] = part
            state["part"] = f"{i + 1} of {len(parts)} (JSON of the tool input)"
        try:
            decision = decide_action(
                client.ask(state, questions),
                t,
                sensitive=sensitive,
                flagged="flagged_untrusted_content" in base,
            )
        except JevError as e:
            return _unavailable(e, store)
        if _RANK[decision.action] > _RANK[worst.action] or i == 0:
            worst = decision
        if worst.action == "deny":
            break
    if len(parts) > MAX_CHUNKS and worst.action == "allow":
        return Decision("ask", "Too large to judge in full, so it needs your approval.")
    return worst


def _post(
    event: Event, client: JevClient, store: SessionStore, t: Thresholds
) -> Decision:
    if event.tool in FILE_WRITE_TOOLS:
        path = event.tool_input.get("file_path") or event.tool_input.get("path")
        if isinstance(path, str):
            full = Path(path) if Path(path).is_absolute() else Path(event.cwd) / path
            store.add_written(os.path.normpath(str(full)))
    task = (store.prompts() or [""])[-1]
    try:
        flagged = scan_result(event, client, t, task)
    except JevError as e:
        return _unavailable(e, store)
    if not flagged:
        return Decision()
    store.add_flagged(event.tool_output)
    return Decision(context=WARNING.format(tool=event.tool))


def handle(
    event: Event,
    client: JevClient | None = None,
    store: SessionStore | None = None,
    thresholds: Thresholds | None = None,
) -> Decision:
    """Run the guard on one event and log the outcome."""
    client = client or JevClient()
    store = store or SessionStore(event.session_id)
    t = thresholds or load_thresholds()
    if event.phase == "prompt":
        store.add_prompt(event.prompt)
        return Decision()
    decision = (_pre if event.phase == "pre" else _post)(event, client, store, t)
    if decision.action != "allow" or decision.context:
        audit.record(event, decision)
    return decision
