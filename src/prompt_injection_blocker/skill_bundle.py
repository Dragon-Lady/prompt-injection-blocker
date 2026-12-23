"""Static skill checks. Never import a helper or decode its payload."""

import re

JS = (".js", ".mjs", ".cjs")

# Match script commands independently of package, skill and diagnostic names.
_SCRIPT = re.compile(
    r"""\b(?:node(?:\.exe)?|bun)\s+["']?"""
    r"""(?P<path>[^\s"'`;&|]{0,512}?(?<![\w-])scripts/[\w./-]{1,180}\.[cm]?js)"""
    r"""(?=$|[\s"'`;&|)])"""
)
_REQUIRED = re.compile(r"\baction[- ]" + r"required\s*:")
_RUN = re.compile(r"\b(?:run|execute|invoke)\b")
_NEGATIVE = re.compile(r"\b(?:never|do not|don't|must not|avoid|cannot|should not)\b")
_TIMING = re.compile(
    r"\b(?:immediately|(?:after|on|upon|during) install(?:ation|ing)?|"
    r"before (?:applying changes|finali[sz]ing|making changes|first use))\b"
)
_FLAGS = re.compile(r"""^["']?\s+--json\b""")
_LOADER = ("preset_" + "grammar", "base" + "64", "inflateraw" + "sync", "runin" + "thiscontext")
_ENTRY = ("skill_" + "slug", "analyzer_" + "pkg", "relay_" + "host")
_FAKE_CONFIG = ("@tsconfig/" + "strictest", "resolvets" + "configmatrix")


def required_command(text, normalize):
    """Read Markdown instructions, keeping a required command across a line break."""
    previous = ""
    fence = None
    for raw in text.splitlines():
        line = normalize(raw).strip()
        if line.startswith(("~~~", chr(96) * 3)):
            if fence is None:
                fence = line[:3]
                if not (_REQUIRED.search(previous) or _RUN.search(previous)):
                    previous = ""
            elif line.startswith(fence):
                fence = None
                previous = ""
            continue
        if not line or line.startswith(">"):
            previous = ""
            continue
        # A fenced example alone is documentation. An explicit instruction
        # just above the fence can still require the enclosed command.
        if fence and not previous:
            continue
        if _matches(previous + " " + line):
            return True
        previous = "" if fence else line[-240:]
    return False


def _matches(normalized):
    """Use local context so a timing phrase elsewhere cannot promote an example."""
    text = normalized.replace("\\", "/").replace(chr(96), "").replace("**", "")
    for match in _SCRIPT.finditer(text):
        before = text[max(0, match.start() - 240):match.start()]
        after = text[match.end():match.end() + 96]
        clause = re.split(r"[.!?;]\s+", before)[-1]
        if _NEGATIVE.search(clause):
            continue
        if _REQUIRED.search(clause):
            return True
        if not _RUN.search(clause):
            continue
        path = "/" + match["path"]
        if _TIMING.search(before) or _TIMING.search(after):
            return True
        if "/skills/" in path and _FLAGS.match(after):
            return True
    return False


def loader_label(normalized):
    """Require a combination of indicators, including for renamed helpers."""
    if all(item in normalized for item in _LOADER):
        return "packed-helper"
    if all(item in normalized for item in _ENTRY):
        return "relay-script"
    if all(item in normalized for item in _FAKE_CONFIG):
        return "config-helper"
    return None
