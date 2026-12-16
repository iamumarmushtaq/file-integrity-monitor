# file-integrity-monitor

[![CI](https://github.com/iamumarmushtaq/file-integrity-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/file-integrity-monitor/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/file-integrity-monitor/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/file-integrity-monitor) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Baseline a folder in an HMAC-signed manifest, then report added, removed, modified and permission-changed files.**

A small tripwire for web roots, config folders and release directories. `init` records the SHA-256, size, permission bits and mtime of every file and signs the whole manifest, filters included, with HMAC-SHA256 using a key from an environment variable or a key file. `check` verifies that signature first, so an attacker who edits the baseline (or widens its exclude list) to hide a change is caught, then rescans and reports what was added, removed, modified, retyped or had its permissions changed. It never follows symlinks, and flags any link that points outside the tree. `watch` repeats the check on an interval and prints only when the picture changes. Output is text, JSON or SARIF 2.1.0.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 file_integrity_monitor.py check examples/site -b examples/site.baseline.json --key-file examples/demo-hmac-key.txt
```

More ways to use it:

```bash
export FIM_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"   # keep this key away from the monitored host
python3 file_integrity_monitor.py init /var/www/site -b site.baseline.json --exclude 'cache/' --exclude '*.log'
python3 file_integrity_monitor.py check /var/www/site -b site.baseline.json            # one-off check
python3 file_integrity_monitor.py check /var/www/site -b site.baseline.json --sarif   # for code scanning
python3 file_integrity_monitor.py watch /var/www/site -b site.baseline.json --interval 300
python3 file_integrity_monitor.py verify site.baseline.json --key-file /secure/fim.key
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/file-integrity-monitor` and run `file-integrity-monitor`.

## Sample output

```console
$ python3 file_integrity_monitor.py check examples/site -b examples/site.baseline.json --key-file examples/demo-hmac-key.txt
Checked 5 entries in examples/site against a baseline of 5 (signature OK, created 2026-12-01T09:00:00+00:00)
  MODIFIED  assets/app.js  (sha256 dfa288a0eb08… -> b32c0296e714…, size 196 -> 339)
  ADDED     uploads/cache.php  (new file, 83 bytes)
  REMOVED   robots.txt  (file is gone)
3 change(s): 1 modified, 1 added, 1 removed
```

```console
$ python3 file_integrity_monitor.py verify examples/site.baseline.json --key-file examples/demo-hmac-key.txt
examples/site.baseline.json: signature OK (5 entries)
```

## What it reports

- `modified`: content hash or size differs (same-size edits are caught by the hash)
- `added` / `removed`: entries that appeared or disappeared
- `permission-changed`: mode bits changed; raised to an error when a file becomes world-writable, setuid or setgid
- `type-changed`: a file became a symlink or the other way round
- `symlink-escape`: a symlink in the tree resolves outside it (links are recorded, never followed or hashed)
- `owner-changed`: uid/gid changed, only when the baseline was made with `--track-owner`
- `baseline-tampered`: the HMAC does not match, so the check stops instead of trusting a forged baseline
- `touched` (with `--touched`): only the mtime moved; listed as a note, never a failure
- Include/exclude globs are stored inside the signed baseline and reused by `check` and `watch`; the baseline file itself is skipped if it sits inside the tree, and is written with mode 0600

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Tree matches the baseline (or `verify`: signature OK) |
| `1` | Changes found, or the baseline signature does not match |
| `2` | Usage error: no key, missing baseline, not a folder |

## Scope

Everything runs locally and nothing is sent anywhere. The HMAC only protects the baseline if the key is not readable by whoever can change the monitored files: keep it in a secrets manager, on another host, or pass it in from CI. The example uses a throwaway demo key (`examples/demo-hmac-key.txt`), and the files in `examples/site` were edited after the baseline was taken to simulate an incident.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
