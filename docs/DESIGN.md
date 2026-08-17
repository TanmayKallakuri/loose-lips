# loose-lips — design notes

**Problem.** The moment before a repo goes public is when personal details leak:
a build log with `C:\Users\<you>\...` in it, your OS username in a script, an
email in a fixture, a token pasted "temporarily". Secret scanners catch keys;
almost nothing looks for the information that identifies *you*.

**Shape.** A single-purpose CLI, stdlib only (a privacy tool should not pull in
a dependency tree). Scan a directory, print findings with file:line:column,
exit non-zero when anything at or above the threshold is found — which makes it
a CI gate and a git pre-push hook for free.

## Detector model

Every detector is a compiled regex plus an optional validator (used to reject
placeholder secrets and reserved IP ranges) and a severity:

| severity | meaning | examples |
|---|---|---|
| high | credential material — fails the scan | AWS/GitHub/Slack/Anthropic/OpenAI keys, private key blocks, `password = "…"` |
| medium | identifies a person — fails the scan | home-directory paths, your username, emails, JWTs, watched terms |
| low | context, not identity — reported only | public IPv4 addresses, your hostname |

The personal detectors are built at runtime from the machine that runs the
scan (`getpass.getuser()`, `Path.home()`, `socket.gethostname()`), so the tool
looks for *the current user's* identity without any configuration. They are
injectable (`PersonalContext`) so tests never depend on the machine they run on.

## Decisions worth recording

- **Dedup by specificity.** `C:\Users\alice\x` is simultaneously a generic home
  path, the user's own home path, and contains the username. Overlapping spans
  on one line collapse to the most specific finding, so one leak reads as one
  line in the report.
- **Redaction.** High-severity matches are truncated (`ghp_x…67 (40 chars)`) —
  a leak report must not itself become a leak when pasted into an issue.
- **Default allowlist.** RFC 2606 documentation domains (`example.com`, `.test`,
  `.invalid`), `noreply@` senders, and GitHub's `users.noreply` addresses are
  ignored out of the box; reserved/private IP ranges never fire.
- **Fail threshold.** Defaults to `medium` so low-severity context never blocks
  a push, configurable via `fail_on` in `.looselips.toml` or `--fail-on`.
- **Self-scan.** CI runs `looselips .` on this repo; the repo's own
  `.looselips.toml` excludes test fixtures and allowlists the README's sample
  findings. Dogfood or it doesn't ship.

## Out of scope (v0.1)

Git history scanning (the tool guards the *next* push; use BFG for the past),
entropy-based secret detection, and editor integrations.
