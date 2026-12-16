# Prompt Injection Blocker 0.1.8

Scan unfamiliar repositories before opening them in an editor or coding agent.

- Blocks direct instructions to invoke the reported AI-Hulud loader in recognized agent files, including Cursor rules.
- Checks Claude and Gemini session hooks and VS Code folder-open tasks. A description alone does not trigger the new block.
- Keeps benign recognized settings at review level. Reports incomplete coverage for malformed startup configurations and skipped configuration links.
- Keeps command text out of the new findings. No new runtime dependencies.

Use the JSON risk field to distinguish a review request from a clear scan. Exit 2 takes priority for blocking findings. Incomplete coverage without a block exits 1.

These targeted text and configuration checks cannot establish whether a command ran. See [AIR's research](https://www.air.security/blog-posts/ai-hulud) for the campaign details.
