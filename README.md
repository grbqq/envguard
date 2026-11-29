# envguard

**Catch secrets in `.env` and config files before they reach a commit — with a reason, a masked value, entropy, and a way to silence the false positives you have reviewed.**

[![CI](https://github.com/grbqq/envguard/actions/workflows/ci.yml/badge.svg)](https://github.com/grbqq/envguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%20%7C%203.11%20%7C%203.12-blue.svg)](pyproject.toml)

Türkçe: [README.tr.md](README.tr.md)

## Why?

An AWS key that reaches git history is public the moment the repository is.
Deleting it later does not help: the commit still holds it. The only good moment
to catch a secret is **before the commit exists**.

This repository is its own proof. When it was first pushed, GitHub refused it:

```
error: GH013: Repository rule violations found
  - commit: 5f86dbf
    path: tests/test_envguard.py
  (?) To push, remove secret from commit(s) ...
```

GitHub's secret scanning mistook the fake AWS/GitHub test keys for real ones.
That is exactly the failure envguard is built to prevent — with one difference:
envguard runs on your machine, before anything leaves it.

### Before / after

| Without envguard | With envguard |
|---|---|
| Secret committed, pushed, leaked | Commit blocked locally, secret never leaves the laptop |
| `grep -r "AKIA"` and a lot of hope | 21 rules, entropy scoring, placeholder/noise filtering |
| Scan everything on every commit (slow) | Hook scans **only staged files** (`git diff --cached`) |
| Noisy tool you end up disabling | `.envguardignore` silences reviewed false positives — and still reports the count |

## Quick start

```bash
pip install .
envguard install-hook          # pre-commit hook: scans staged files only
envguard scan --fail-on high   # or run on demand / in CI
```

`python -m envguard.cli ...` keeps working exactly the same.

## Usage

```bash
# scan the current directory
envguard scan

# specific paths, only high severity
envguard scan --path src .env --min-severity high

# exclude test/example files
envguard scan --exclude "tests/*" "*.lock"

# CI: exit code 1 if any high finding
envguard scan --fail-on high

# machine-readable
envguard scan --json

# only files staged in git (what the pre-commit hook does)
envguard scan --staged

# list the rules
envguard rules
```

### Output

```
[HIGH  ] src/config.py:1  AWS Access Key ID
         neden : AWS erişim anahtarı; hesabınıza tam erişim verebilir
         değer : AKIA************MPLE  (entropi 3.68)

1 bulgu · 5 dosya tarandı · 0 dosya atlandı
```

(Real output: five files, one fake AWS key. The value is masked — this is the
AWS documentation example key, not a credential.)

Values are **always masked** — the tool cannot become the leak it prevents.

## The pre-commit hook scans only staged files

Earlier versions ran `scan --path .` from the hook, which scanned the whole
working tree on every commit: slow, and it reported files you were not about to
commit.

The hook now runs:

```bash
python -m envguard.cli scan --staged --fail-on high
```

`--staged` resolves the file list with
`git diff --cached --name-only --diff-filter=ACM`, so:

- only files in the index are scanned;
- deleted files are ignored (`--diff-filter=ACM` keeps added/copied/modified);
- an empty index exits `0` without scanning anything.

Verified end to end: with a secret staged, the hook prints the finding and the
commit is refused (HEAD unchanged).

## Suppressing reviewed false positives: `.envguardignore`

Create `.envguardignore` in the repository root (or pass `--ignore-file`):

```gitignore
# test fixtures contain fake keys on purpose
tests/fixtures/*.env

# one specific line
config/settings.py:12

# a rule that is irrelevant for this project
rule:generic_secret

# a masked value you have reviewed
pattern:AKIA****************
```

Rules:

| Line | Silences |
|---|---|
| `path/glob` | every finding in matching files (path or basename) |
| `path/file.py:12` | only findings on that line |
| `rule:<id or name>` | every finding from that rule |
| `pattern:<glob>` | findings whose **masked** value matches |

Suppressed findings are **not discarded**: they are counted and reported.

```
temiz: 2 dosya tarandı, sır bulunamadı
1 bulgu .envguardignore ile susturuldu (.envguardignore)
```

`--no-ignore` disables the file entirely (useful when auditing why something was
silenced).

## Rules (21)

| Group | Examples |
|---|---|
| Cloud / API | AWS Access & Secret, GitHub (classic + fine-grained PAT), GitLab, Slack, Stripe, OpenAI, Anthropic, Google, SendGrid, Twilio, npm, PyPI |
| Keys | private keys (RSA/EC/OpenSSH/DSA/PGP), JWT |
| Connection | database URLs with passwords, basic-auth URLs |
| Generic | high-entropy `api_key=`, `password=`, `secret=` assignments |

14 high severity, 7 medium.

## Reducing false positives

- **Placeholder filter**: `changeme`, `xxxx`, `${TOKEN}`, `<your_key>` are skipped
- **Noise-key filter**: field names like `password_min_length`, `token_url` are skipped
- **Entropy threshold**: the generic rule only fires on random-looking values
- **Masking**: the full value is never printed

## Real-world check

Run over an **11 796-file** working tree (the workspace this tool lives in),
excluding test fixtures:

```
[HIGH  ] github-projeler/logmask/README.md:99  AWS Access Key ID
         değer : AKIA************MPLE  (entropi 3.68)

1 bulgu · 6.794 dosya tarandı · 817 dosya atlandı      (65 saniye)
```

The single hit is the **AWS documentation example key**
(`…EXAMPLE`), reproduced verbatim in another repository's README — a true
pattern match, not a leaked credential. That is exactly the case
`.envguardignore` exists for.

Scanning this repository itself (without the test fixtures):

```
temiz: 11 dosya tarandı, sır bulunamadı
```

## Tests

```bash
python -m pytest tests/ -q      # 51 tests
```

Covers rule matching, entropy, masking, placeholder/noise filtering, the CLI,
`.envguardignore` parsing and suppression, `--staged` behaviour in a real
temporary git repository, and the generated hook content.

> Test fixtures build fake keys from fragments at runtime
> (`"AKIA" + "IOSFODNN7EXAMPL" + "E"`). The full key never appears in the source,
> so GitHub's secret scanning does not block pushes — while the rule still sees a
> real pattern at run time. Keep this approach when adding tests.

## Limitations

- The entropy-based generic rule can still be noisy; start with `--min-severity medium`
- It does **not** scan git history, only the working tree / index (for history use
  `git log -p` plus a filter, or a dedicated history scanner)
- Binary files are skipped
- Files larger than 2 MB are skipped
- `.envguardignore` matches on paths and masked values, not on file contents
- The hook runs whatever `python` is first on `PATH`; in virtualenv-heavy setups
  install envguard into the same environment your commits use

## License

MIT
