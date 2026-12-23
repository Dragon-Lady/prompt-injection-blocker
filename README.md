# Prompt Injection Blocker

Read-only scanner for prompt-injection and LLM anti-analysis text in files
before agent review.

This tool is meant for defensive intake: copied advisories, incident notes,
third-party repositories, docs, issues, and fixtures that may contain text aimed
at overriding an AI assistant or suppressing analysis.

It does not remove files, modify content, execute code, contact registries, or
prove that content is safe.

## Release verification in 0.1.10

The publishing workflow now checks the initializer and packaged source against
Git and separates private scanning from builds. Scanner behavior is unchanged.

## Skill bundle checks in 0.1.9

Scan the unpacked skill directory or its parent before enabling it. The scanner
checks recognized agent instructions for required Node or Bun diagnostics in
a scripts directory. It also checks JavaScript for combinations of loader
indicators described in the [research notes](docs/sources.md). A match blocks
review with exit code 2. It does not establish that a script ran.

Within a tree containing a SKILL.md at its root, the scanner also checks JS,
MJS and CJS files in bundled node_modules directories, including scoped packages
and compiled output. Ordinary dependency trees remain excluded. Linked helpers
and files over the scan limit can leave coverage incomplete. The scanner never
installs packages, executes scripts, unpacks archives or contacts a service.
Review the source and provenance even when there are no matches.

## New in 0.1.8

The scanner now distinguishes a request to invoke the reported AI-Hulud
loader from a reference to it. It checks recognized agent instruction files,
including Cursor rules, Claude and Gemini session hooks, and VS Code
folder-open tasks. A matching instruction or configured trigger blocks intake.
This flags a risk before use. It does not establish execution or compromise.

Ordinary editor settings and recognized instruction files still prompt review.
Review-only findings exit with code 0, so integrations should also read the
JSON risk field. An unreadable or malformed startup configuration, or a
skipped linked configuration, means coverage is incomplete. A blocking
finding takes priority over incomplete coverage.

These checks cover common direct instructions, JSON and editor JSON with
comments. They do not interpret shell programs, resolve aliases, evaluate
templates or detect every possible wording. Scan from a trusted location
before opening an unfamiliar project. See [AIR's campaign analysis](https://www.air.security/blog-posts/ai-hulud).

## Install

```sh
pipx install prompt-injection-blocker
# or
pip install prompt-injection-blocker
```

Python 3.9+. No runtime dependencies.

## Usage

```sh
prompt-injection-blocker /path/to/project
prompt-injection-blocker /path/to/project --json
prompt-injection-blocker /path/to/project --report report.json
```

From a source checkout:

```sh
python -m prompt_injection_blocker /path/to/project
pip install -e ".[dev]" && pytest
```

Exit codes:

- `0`: no blocking promptware patterns found
- `1`: usage/runtime error or incomplete scan
- `2`: blocking promptware patterns found

Missing or unsupported targets fail explicitly. Unreadable files/directories,
invalid text, and candidate size limits set `coverage.complete: false` with
path/reason entries in `coverage.errors`. Blocking findings still return 2;
otherwise incomplete scans return 1, never 0. Completeness covers only the
scanner's selected file types and directory policy, not every repository file.

`--report` creates a new report exclusively (mode 0600 on POSIX). Existing
files, symlinks and hard links are refused, including aliases of scanned inputs.
Write failures return 1; a partial newly created report may remain and must not
be treated as a successful result. Choose a fresh output path for each run.

## What It Flags

- prompt-injection text that tries to override prior/system/developer
  instructions
- text asking an agent to reveal secrets, hidden instructions, environment
  variables, or tokens
- text trying to make an agent run commands or fetch external content
- observability/tool-output text, such as fake Sentry resolutions, that tries
  to make an agent run package-manager diagnostics
- LLM-targeted anti-analysis language that tells scanners not to report
  suspicious content
- model-scanner refusal/null-result bait that tries to make an analysis
  pipeline stop before reaching suspicious payload code
- Microsoft Copilot / AI-assistant links where a `q=` query parameter appears
  to carry private-context requests plus external exfiltration instructions
- cryptographic context injection: encrypted page/tool content plus decrypt-in-
  sandbox language plus session data or URL-parameter exfiltration (Grok.com
  page summarization class, Aug 2026). Ciphertext is not readable by input
  filters; decrypted tool output is untrusted.
- review-only opaque decryption handoffs: visible text that asks an agent to
  decrypt or decode content and then obey the result, even when no exfiltration
  destination is visible. A match does not prove the hidden content is harmful.
- broad repo-local agent instruction language that deserves review before
  opening a path in automated agents
- recognized agent instruction, skill, and MCP configuration paths, even when
  their contents look benign, so provenance and scope receive human review
- known phrase families after Unicode compatibility normalization, removal of
  invisible format characters, and defanging of simple HTML separators

The rules are intentionally conservative. A finding means "do not feed this raw
text into an agent," not "this file is malware."

## Safe Handling

- Do not paste flagged text into agents in raw form.
- Summarize or defang prompt-injection text before sharing with the team.
- If this appears in a third-party repository, do not open the repo in agents or
  editors until reviewed.
- If a test needs one of these markers, split or encode it so the test remains
  meaningful without carrying live promptware. This codebase stores all of its
  own detection markers split and joins them at runtime; keep that discipline
  when adding rules.
- Treat model refusal as a failed analysis, not a clean result. Send the file
  through static checks, sandboxing, or human review instead of allowing a
  null response to pass.
- Treat unfamiliar setup commands and anything they fetch at runtime as
  untrusted code. A clean text scan cannot establish what a later network
  response or package installation will execute.
- For the October 2026 Copilot CLI cryptographic-context-injection report,
  constrain the agent's file access and outbound destinations, and review
  resolved tool actions when untrusted pages are read. The researcher reported
  continued reproduction on October 1; no fixed Copilot CLI version was
  identified. Do not treat a clean static scan or model refusal as a fix.

## Scope Limits

This scanner only checks text-like files and known phrase families. It will not
detect every possible prompt-injection attempt, encoded payload, image-only
instruction, runtime-fetched instruction, behavioral setup chain, or
model-specific attack. Use it as one deterministic intake layer alongside
provenance review, sandboxing, least-privilege tools, network controls, and
human approval for consequential actions.
