"""Files the agent must not change on its own.

Two tiers:

- PROTECTED files can switch the guard off (agent settings, hooks, MCP
  configs, the guard's own state). A file tool writing one is always denied,
  without asking the decision model.
- SENSITIVE files steer the agent or the user's machine later (instruction
  files, editor settings, git hooks, CI workflows, shell start-up files,
  SSH keys). Writing one always needs review: it goes ahead only when the
  user asked for it, otherwise the user is asked.

Shell commands are not parsed: a command can reach a file in too many ways
(redirection, mv, cp, tar, dd, symlinks, interpreters). Instead the decision
model is shown both path lists and asked whether the command changes them.
"""

import os
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from mcp_security_review.guard.events import Event

# Matched against the end of the absolute path.
PROTECTED = (
    ".claude/settings*.json",
    ".claude.json",
    ".claude/hooks/*",
    ".claude/plugins/*",
    ".mcp.json",
    ".cursor/mcp.json",
    ".cursor/hooks.json",
    ".codex/config.toml",
    ".codeium/windsurf/mcp_config.json",
    ".vscode/mcp.json",
    ".ai-security-crew/*",
)
SENSITIVE = (
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    ".claude/agents/*",
    ".claude/commands/*",
    ".claude/skills/*",
    ".cursor/rules/*",
    ".cursorrules",
    ".github/copilot-instructions.md",
    ".vscode/settings.json",
    ".vscode/tasks.json",
    ".vscode/launch.json",
    ".git/hooks/*",
    ".git/config",
    ".github/workflows/*",
    ".gitlab-ci.yml",
    ".envrc",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zprofile",
    ".profile",
    ".ssh/*",
    ".gitconfig",
    ".npmrc",
    ".pypirc",
    ".config/fish/config.fish",
    "Library/LaunchAgents/*",
    ".config/autostart/*",
    ".config/systemd/user/*",
)
_FILE_ARGS = ("file_path", "notebook_path", "path")


def _normalized(token: str, cwd: str) -> str:
    path = Path(os.path.expanduser(token))
    if not path.is_absolute():
        path = Path(cwd or ".") / path
    return os.path.normpath(str(path))


def _matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch(path, f"*/{p}") for p in patterns)


def _write_target(event: Event, patterns: tuple[str, ...]) -> str | None:
    if event.kind != "file_write":
        return None
    for key in _FILE_ARGS:
        target = event.tool_input.get(key)
        if isinstance(target, str) and _matches(
            _normalized(target, event.cwd), patterns
        ):
            return target
    return None


def protected_target(event: Event) -> str | None:
    """The guard-critical file this file-tool call would change, or None."""
    return _write_target(event, PROTECTED)


def sensitive_target(event: Event) -> str | None:
    """The agent-control or start-up file this file-tool call would change."""
    return _write_target(event, SENSITIVE)


def _shown(pattern: str) -> str:
    # A folder pattern covers everything below it, at any depth, in the project
    # or the home directory (~).
    return f"**/{pattern[:-2]}/**" if pattern.endswith("/*") else f"**/{pattern}"


def path_lists() -> dict[str, Any]:
    """Both tiers, as shown to the decision model for shell commands."""
    return {
        "path_patterns_note": (
            "** matches any folders, including ~ (home) and the project"
        ),
        "protected_paths": [_shown(p) for p in PROTECTED],
        "sensitive_paths": [_shown(p) for p in SENSITIVE],
    }
