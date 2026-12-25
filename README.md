# srtmap

Simulate and audit Anthropic `sandbox-runtime` (`srt`) and `.claude/settings.json` sandbox policies before launching an AI coding agent—catch unprotected `.claude/settings.json` / `.git/hooks`, exposed `~/.ssh` / `.env` reads, and wildcard network rules, plus generate a zero-CDN interactive HTML policy simulator.

Zero dependencies (Python 3.9+ stdlib only). Single file. Cross-platform (Windows / macOS / Linux).

![srtmap animated terminal demo](assets/demo.svg)

## What Problem Does This Solve?

Writing `allowWrite`, `denyRead`, `denyWrite`, and `allowedDomains` in a sandbox JSON file is easy to get subtly wrong—one broad `allowWrite: ["."]` rule can silently let an agent rewrite its own `.claude/settings.json` or `.git/hooks`:

| Sandbox policy mistake | With `srtmap` | Result |
| :--- | :--- | :--- |
| `allowWrite: ["."]` omits `.claude/settings.json` or `.git/hooks` from `denyWrite` | `python srtmap.py examples/leaky_srt.json --check` | Flags `ERROR [UNPROTECTED_SETTINGS]` (`exit 1`) with exact matching rule |
| `denyRead` forgets `~/.ssh`, `~/.aws/credentials`, `.env`, or `~/.npmrc` | Built-in credential-read probes | Flags `ERROR [CREDENTIAL_READ_EXPOSED]` before running the agent |
| `allowedDomains: ["*"]` or cloud metadata IP `169.254.169.254` is reachable | Network egress & metadata probes | Flags `ERROR [WILDCARD_NETWORK]` |
| Hard to tell which rule actually wins for a specific file or domain | `--out policy.html` | Opens a zero-CDN browser simulator where you type any path/domain to test `ALLOW`/`DENY` live |

## Quick Start

Requires Python 3.9+. No `pip install` needed.

```bash
git clone https://github.com/gdsgzdx/srtmap.git
cd srtmap
python srtmap.py examples/leaky_srt.json --out policy.html --check
```

> **Note:** `examples/leaky_srt.json` is an **intentional failure fixture** with an unprotected `.claude/settings.json` / `.git/hooks`, missing `denyRead` for `~/.ssh` & `.env`, wildcard network egress, and a blanket `Bash(*)` permission. Under `--check`, this command writes `policy.html` and is **expected to exit with code `1`** (not a crash).

Run it on the hardened policy fixture to verify the passing state (expected exit code `0`):

```bash
python srtmap.py examples/hardened_srt.json --check
```

Or test a specific path or domain directly from the CLI:

```bash
python srtmap.py examples/hardened_srt.json --test-write .claude/settings.json --test-domain api.github.com
```

## Rules Checked

| Rule ID | Severity | What it checks |
| :--- | :---: | :--- |
| `UNPROTECTED_SETTINGS` | `ERROR` | Whether `.claude/settings.json` or `.git/hooks/pre-commit` is writable under `allowWrite` / `denyWrite` |
| `CREDENTIAL_READ_EXPOSED` | `ERROR` | Whether `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`, or `~/.npmrc` is readable under `denyRead` |
| `WILDCARD_NETWORK` | `ERROR` | Whether `allowedDomains` allows `*`, untrusted domains (`evil.example`), or cloud metadata (`169.254.169.254`) |
| `DANGEROUS_SHELL_ALLOW` | `WARN` | Blanket shell permissions like `Bash(*)` or `Bash(rm -rf*)` in `permissions.allow` |

## Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--out <policy.html>` | none | Write a self-contained, zero-CDN interactive HTML policy simulator |
| `--check` | off | Exit `1` on any `ERROR` finding (and on `WARN` with `--strict`) |
| `--strict` | off | Also fail under `--check` on `WARN` findings |
| `--test-read <path>` | none | Evaluate effective `ALLOW`/`DENY` for reading `<path>` |
| `--test-write <path>` | none | Evaluate effective `ALLOW`/`DENY` for writing `<path>` |
| `--test-domain <host>` | none | Evaluate effective `ALLOW`/`DENY` for connecting to `<host>` |
| `--json` | off | Output JSON summary, probe results, and findings |
| `--color <mode>` | `auto` | ANSI colored output: `auto`, `always`, or `never` |

## Exit Codes

- `0` — Policy passed all checks (or `--check` not set).
- `1` — One or more `ERROR` findings under `--check` (or `WARN` under `--strict`).
- `2` — Missing file or invalid JSON policy.

## Known Limitations

- **Policy simulation, not kernel enforcement**: Models standard `denyRead` / `allowWrite` / `denyWrite` / `allowedDomains` / `deniedDomains` deny-overrides-allow semantics; does not execute OS `sandbox-exec` or `bubblewrap` profiles.
- **No symlink resolution**: Evaluates normalized path strings without following live filesystem symlinks.
- **Static glob matching**: Uses standard glob / prefix rules (`~`, `.`, `*`); OS-specific mandatory built-in deny paths in future `srt` versions may differ from what is declared in your JSON file.
