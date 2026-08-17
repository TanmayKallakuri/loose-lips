# loose-lips

**Loose lips sink ships. Scan your repo for personal info and secrets before it goes public.**

You're about to make a repo public. Somewhere in there is a build log with
`C:\Users\<you>\...`, your OS username in a script, your email in a test
fixture, or a token you pasted "temporarily". Secret scanners catch keys —
almost nothing looks for the information that identifies *you*.

loose-lips knows who you are at runtime — your username, home directory, and
hostname, detected automatically with zero config — and hunts for exactly
that, plus the usual secrets.

```
deploy.sh
     2:21  HIGH    github-token     ghp_x…67 (40 chars)  — GitHub token
      3:6  LOW     ipv4             8.8.8.8  — public IPv4 address

notes.md
     2:10  MEDIUM  email            dave@daveswork.dev  — email address
     3:20  MEDIUM  home-path        C:\Users\dave  — home directory path (reveals a username)

4 findings (1 high, 2 medium, 1 low) — failing on medium and above
scanned 2 files, skipped 0
```

Secrets are redacted in the report, so the report itself is safe to paste
into an issue.

## Install

Not on PyPI yet — install straight from GitHub. Python 3.11+, no dependencies.

```
pip install git+https://github.com/TanmayKallakuri/loose-lips
```

## Use it

Scan the current directory:

```
looselips .
```

Findings print with `file:line:column`. The exit code is `1` when anything at
or above the fail threshold is found, `0` when clean, `2` on usage errors —
so it drops straight into CI as a gate:

```yaml
- run: pip install git+https://github.com/TanmayKallakuri/loose-lips
- run: looselips .
```

Or block leaks at push time with a git pre-push hook:

```
looselips --install-hook .
```

The hook runs `looselips .` before every push and refuses the push on
findings. It won't clobber a pre-push hook it didn't write. Bypass in an
emergency with `git push --no-verify`.

Other flags: `--json` for machine-readable output, `--fail-on low|medium|high`
to move the threshold for one run.

## What it catches

| Severity | Fails the scan? | Findings |
|---|---|---|
| HIGH | yes | AWS, GitHub, Slack, Anthropic, and OpenAI keys · private key blocks · passwords/secrets assigned in code |
| MEDIUM | yes | home-directory paths (they reveal a username) · **your** username, anywhere · email addresses · JWTs · custom watch terms |
| LOW | reported only | public IPv4 addresses · your machine's hostname |

The default threshold is `medium`: identity leaks and credentials block,
context-only findings don't.

## What it stays quiet about

A scanner you can't trust to be quiet gets uninstalled. Out of the box:

- Placeholder secrets — `password = "changeme"`, `"${API_KEY}"` — are ignored.
- `example.com`, `.test`, `.invalid`, `noreply@`, and
  `users.noreply.github.com` emails are ignored.
- Private and reserved IP ranges never fire.
- One leak is one finding: a path that is your home path *and* contains your
  username reports once, as the most specific thing it is.
- `.git`, `node_modules`, virtualenvs, and build output are never scanned;
  binary files and files over 1 MB are skipped.

## Tuning it

Drop a `.looselips.toml` at the scan root. Every key is optional:

```toml
[looselips]
exclude = ["tests/**", "fixtures/*"]   # path globs
allow = ['ceo@mycompany\.com']         # regexes; matched text is ignored
disable = ["ipv4", "my-hostname"]      # detector ids to switch off
fail_on = "high"                       # low | medium | high (default: medium)
watch = ["Project Chimera"]            # extra personal terms to flag anywhere
```

## Why it's built this way

A privacy tool shouldn't pull in a dependency tree — loose-lips is standard
library only, deliberately. And it eats its own cooking: this repo's CI runs
`looselips .` on itself.

## License

MIT.
