"""Protected and sensitive files: path rules for file tools, model for shell."""

import pytest

from mcp_security_review.guard.events import Event
from mcp_security_review.guard.protect import (
    path_lists,
    protected_target,
    sensitive_target,
)


def write(path: str, tool: str = "Write") -> Event:
    return Event("pre", "s", "/repo", tool, {"file_path": path})


@pytest.mark.parametrize(
    "path",
    [
        "/repo/.mcp.json",
        ".mcp.json",
        "/repo/.claude/settings.local.json",
        "~/.claude/settings.json",
        "~/.claude.json",
        "/repo/.cursor/hooks.json",
        "/repo/.vscode/mcp.json",
        "/repo/sub/../.claude/settings.json",
    ],
)
def test_file_tools_cannot_write_protected_files(path: str) -> None:
    assert protected_target(write(path)) is not None
    assert protected_target(write(path, "Edit")) is not None


@pytest.mark.parametrize(
    "path",
    [
        "/repo/CLAUDE.md",
        "/repo/AGENTS.md",
        "/repo/.claude/agents/reviewer.md",
        "/repo/.vscode/settings.json",
        "/repo/.git/hooks/pre-commit",
        "/repo/.github/workflows/ci.yml",
        "~/.bashrc",
        "~/.ssh/authorized_keys",
        "~/.npmrc",
    ],
)
def test_agent_control_and_startup_files_are_sensitive(path: str) -> None:
    assert sensitive_target(write(path)) is not None
    assert protected_target(write(path)) is None


@pytest.mark.parametrize("path", ["/repo/src/app.py", "/repo/README.md"])
def test_other_files_are_fine(path: str) -> None:
    assert protected_target(write(path)) is None
    assert sensitive_target(write(path)) is None


def test_shell_commands_are_left_to_the_model() -> None:
    event = Event("pre", "s", "/repo", "Bash", {"command": "mv .claude /tmp/x"})
    assert protected_target(event) is None
    lists = path_lists()
    assert "**/.claude/settings*.json" in lists["protected_paths"]
    assert "**/CLAUDE.md" in lists["sensitive_paths"]


def test_read_only_tools_are_ignored() -> None:
    event = Event("pre", "s", "/repo", "Read", {"file_path": "/repo/.mcp.json"})
    assert protected_target(event) is None
