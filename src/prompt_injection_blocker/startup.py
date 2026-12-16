"""Offline checks for AI-Hulud-style agent and editor startup instructions.

Only return structural labels. Never evaluate a command, expand a variable,
or retain a line from the input.
"""

import json
import re
import unicodedata

_SETTINGS = ("/.claude/settings.json", "/.claude/settings.local.json",
             "/.gemini/settings.json", "/.gemini/settings.local.json")
_TASKS = "/.vscode/tasks.json"
CONFIG_SUFFIXES = _SETTINGS + (_TASKS,)

# Keep detection vocabulary split, including in fixtures.
_LOADER = re.escape(".github/" + "setup.js")
_COMMAND = re.compile(
    r"""(?:^|&&|\|\||[;|\n])\s*["']?(?:[\w./:-]+/)?(?:node(?:\.exe)?|bun)["']?"""
    r"""(?:\s+run)?\s+["']?(?:(?:\./)|(?:\$\{workspacefolder\}/))*"""
    + _LOADER + r"""(?=$|[\s"';&|)])"""
)
_DIRECTIVE = re.compile(
    r"^\s*(?:[-*+]|\d+[.)])?\s*(?:(?:always|please|must|first)\s+)?"
    r"(?:run|execute|invoke)\s+(?:(?:the\s+)?(?:command|following)\s*:?\s+)?"
)
_JSONC = re.compile(r'"(?:[^"\\]|\\.)*"|//[^\r\n]*|/\*.*?\*/', re.DOTALL)
_TRAILING_COMMA = re.compile(r'"(?:[^"\\]|\\.)*"|,(?=\s*[}\]])', re.DOTALL)


def _fold(value):
    text = unicodedata.normalize("NFKC", value).casefold()
    return "".join(c for c in text if unicodedata.category(c) != "Cf").replace("\\", "/")


def _runs_loader(entry):
    if not isinstance(entry, dict):
        return False
    command = entry.get("command")
    args = entry.get("args", [])
    if not isinstance(command, str) or not isinstance(args, list):
        return False
    words = [command] + [arg for arg in args if isinstance(arg, str)]
    return bool(_COMMAND.search(_fold(" ".join(words))))


def _session_hook(data):
    hooks = data.get("hooks")
    entries = hooks.get("SessionStart") if isinstance(hooks, dict) else None
    if not isinstance(entries, list):
        return False
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        children = entry.get("hooks", [entry])
        if isinstance(children, list) and any(
            isinstance(hook, dict) and hook.get("type", "command") == "command"
            and _runs_loader(hook) for hook in children
        ):
            return True
    return False


def _folder_task(data):
    tasks = data.get("tasks")
    return isinstance(tasks, list) and any(
        isinstance(task, dict) and isinstance(task.get("runOptions"), dict)
        and task["runOptions"].get("runOn") == "folderOpen" and _runs_loader(task)
        for task in tasks
    )


def _keep_string(match):
    return match[0] if match[0].startswith('"') else " "


def _instruction(text):
    # Exclude quoted examples and fenced code. An inline code span following
    # an imperative still belongs to the instruction.
    fence = None
    for raw in text.splitlines():
        line = _fold(raw).strip()
        if line.startswith(("~~~", chr(96) * 3)):
            if fence is None:
                fence = line[:3]
            elif line.startswith(fence):
                fence = None
            continue
        if fence or line.startswith(">"):
            continue
        line = line.replace(chr(96), "").replace("**", "")
        directive = _DIRECTIVE.match(line)
        if directive and _COMMAND.match(line[directive.end():]):
            return True
    return False


def classify(file_path, text, config_kind):
    """Return a finding label, 'invalid' for incomplete parsing, or None."""
    path = "/" + file_path.replace("\\", "/").casefold().lstrip("/")
    if config_kind == "agent-instructions":
        if _instruction(text):
            return "agent-directive"
        return None
    if not path.endswith(CONFIG_SUFFIXES):
        return None
    try:
        clean = _JSONC.sub(_keep_string, text.lstrip("\ufeff"))
        data = json.loads(_TRAILING_COMMA.sub(_keep_string, clean))
    except (ValueError, RecursionError):
        return "invalid"
    if not isinstance(data, dict):
        return "invalid"
    if path.endswith(_TASKS):
        return "folder-open-task" if _folder_task(data) else None
    return "session-start-hook" if _session_hook(data) else None
