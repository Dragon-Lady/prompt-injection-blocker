# Changelog

## 0.1.10 — 2026-12-22

- Check the release commit and package initializer before import. Compare
  distributed Python modules with Git and separate private scanning from builds.

## 0.1.9 — 2026-12-22

- Flag mandatory skill diagnostics and matching JavaScript loader patterns.
- Inspect JavaScript dependencies bundled with skills, including scoped helpers.
- Report linked skill helpers as incomplete without following them.

## 0.1.8

- Block AI-Hulud-style loader directives and configured startup commands in recognized files.
- Review Gemini settings, VS Code tasks, legacy Cursor rules and Copilot instructions.
- Report incomplete coverage for linked configurations and unparseable startup documents.
- Keep new finding evidence structural and preserve blocking exit priority.

## 0.1.6 - 2026-10-07

- Add a review-only signal for opaque content that asks an agent to decrypt or
  decode it and then follow the result, without claiming to detect hidden
  instructions or credential theft.
- Clarify the Copilot CLI cryptographic-context-injection report and the
  runtime controls needed when static text matching cannot inspect ciphertext.

## 0.1.5 - 2026-08-25

- Detect cryptographic context injection (Adversa / Grok.com, Aug 2026):
  ciphertext plus decrypt-in-runtime language plus session or URL-parameter
  exfiltration. Does not store or reproduce attack payloads.

## 0.1.4 - 2026-08-16

- Normalize Unicode format characters and simple HTML separators before
  deterministic matching.
- Report recognized agent instruction, skill, and MCP configuration files for
  provenance review.
- Replace matched-text report evidence with structural marker identifiers.
- Return an error for missing targets or multiple target arguments.
- Add pinned CI coverage and require tests plus distribution checks in the
  Trusted Publishing workflow.
- Adopt current SPDX license metadata and include the changelog plus defensive
  source notes in source distributions.
- Document defense-in-depth limits for runtime-fetched behavior and poisoned
  repository setup chains.

## 0.1.3 - 2026-06-15

- Add Microsoft Copilot query-parameter exfiltration detection.

## 0.1.1 - 2026-06-14

- Add model-scanner refusal and null-result evasion detection.

## 0.1.0 - 2026-06-11

- Initial Python and PyPI release with split-marker defensive rules.
