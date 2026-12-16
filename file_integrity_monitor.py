"""file-integrity-monitor: baseline a folder in an HMAC-signed manifest, then report added, removed, modified and permission-changed files."""
from __future__ import annotations

import argparse
import datetime as _dt
import fnmatch
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
import time

__version__ = "0.1.0"

FORMAT = "file-integrity-monitor/1"
DEFAULT_KEY_ENV = "FIM_KEY"
MIN_KEY_BYTES = 16
CHUNK = 1 << 16
INFO_URI = "https://github.com/iamumarmushtaq/file-integrity-monitor"

# kind -> (SARIF rule id, default level, short description)
RULES = {
    "baseline-tampered": ("FIM000", "error", "The baseline's HMAC signature does not match its contents"),
    "modified": ("FIM001", "error", "File content changed since the baseline"),
    "added": ("FIM002", "warning", "File appeared since the baseline"),
    "removed": ("FIM003", "error", "File disappeared since the baseline"),
    "permission-changed": ("FIM004", "warning", "File permission bits changed"),
    "type-changed": ("FIM005", "error", "Entry changed type (for example a file became a symlink)"),
    "owner-changed": ("FIM006", "warning", "File owner or group changed"),
    "symlink-escape": ("FIM007", "error", "Symlink inside the tree points outside it"),
    "unreadable": ("FIM008", "warning", "File could not be read"),
    "touched": ("FIM009", "note", "Only the modification time changed"),
}
ORDER = list(RULES)


class UsageError(Exception):
    """Bad input: missing key, unreadable baseline, wrong folder."""


# ---------------------------------------------------------------- keys and signatures
def load_key(key_file: str | None = None, env_name: str = DEFAULT_KEY_ENV, environ=None) -> bytes:
    """Return the HMAC key from --key-file or the environment. Refuses short keys."""
    environ = os.environ if environ is None else environ
    if key_file:
        try:
            with open(key_file, "rb") as fh:
                key = fh.read().rstrip(b"\r\n")
        except OSError as exc:
            raise UsageError(f"cannot read key file {key_file}: {exc.strerror}") from exc
        source = key_file
    else:
        val = environ.get(env_name)
        if not val:
            raise UsageError(f"no key: set ${env_name} or pass --key-file (a random string of {MIN_KEY_BYTES}+ bytes)")
        key = val.encode("utf-8")
        source = "$" + env_name
    if len(key) < MIN_KEY_BYTES:
        raise UsageError(f"key from {source} is {len(key)} bytes; use at least {MIN_KEY_BYTES}")
    return key


def canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(body: dict, key: bytes) -> str:
    unsigned = {k: v for k, v in body.items() if k != "hmac"}
    return hmac.new(key, canonical(unsigned), hashlib.sha256).hexdigest()


def verify(doc: dict, key: bytes) -> bool:
    got = doc.get("hmac")
    if not isinstance(got, str):
        return False
    return hmac.compare_digest(got, sign(doc, key))


# ---------------------------------------------------------------- filters
class Filter:
    """Include/exclude globs matched against the path relative to the root (posix separators).

    A pattern matches when it matches the whole relative path or the base name. A pattern ending
    in "/" (or naming a folder) excludes everything below that folder.
    """

    def __init__(self, include=None, exclude=None):
        self.include = list(include or [])
        self.exclude = list(exclude or [])

    @staticmethod
    def _hit(rel: str, pat: str) -> bool:
        p = pat.rstrip("/")
        if not p:
            return False
        name = rel.rsplit("/", 1)[-1]
        if fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(name, p):
            return True
        # "logs" or "logs/" also covers everything under logs/
        parts = rel.split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            if fnmatch.fnmatchcase(prefix, p) or ("/" not in p and fnmatch.fnmatchcase(parts[i - 1], p)):
                return True
        return False

    def excluded(self, rel: str) -> bool:
        return any(self._hit(rel, p) for p in self.exclude)

    def wanted(self, rel: str) -> bool:
        if self.excluded(rel):
            return False
        return not self.include or any(self._hit(rel, p) for p in self.include)


# ---------------------------------------------------------------- scanning
def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives on Windows
        return False


def _entry(full: str, st: os.stat_result, real_root: str, track_owner: bool) -> dict:
    mode = stat.S_IMODE(st.st_mode)
    e: dict = {"mode": f"{mode:04o}", "mtime": round(st.st_mtime, 6)}
    if track_owner:
        e["uid"], e["gid"] = st.st_uid, st.st_gid
    if stat.S_ISLNK(st.st_mode):
        target = os.readlink(full)
        e.update(type="symlink", target=target)
        # realpath only evaluates the link; nothing outside the tree is opened or hashed
        e["escapes"] = not _inside(os.path.realpath(full), real_root)
    elif stat.S_ISREG(st.st_mode):
        e.update(type="file", size=st.st_size, sha256=sha256_file(full))
    else:
        e.update(type="special")
    return e


def scan_tree(root: str, flt: Filter, skip: set[str] | None = None, track_owner: bool = False):
    """Walk `root` without following symlinks. Returns (entries, errors) keyed by relative path."""
    real_root = os.path.realpath(root)
    skip = {os.path.realpath(s) for s in (skip or set())}
    entries: dict[str, dict] = {}
    errors: dict[str, str] = {}

    def walk(dirpath: str, reldir: str) -> None:
        try:
            with os.scandir(dirpath) as it:
                items = sorted(it, key=lambda d: d.name)
        except OSError as exc:
            errors[reldir or "."] = exc.strerror or str(exc)
            return
        for d in items:
            rel = f"{reldir}/{d.name}" if reldir else d.name
            full = os.path.join(dirpath, d.name)
            if os.path.realpath(full) in skip and not d.is_symlink():
                continue
            try:
                is_dir = d.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            if is_dir:
                if not flt.excluded(rel):
                    walk(full, rel)
                continue
            if not flt.wanted(rel):
                continue
            try:
                st = os.lstat(full)
                entries[rel] = _entry(full, st, real_root, track_owner)
            except OSError as exc:
                errors[rel] = exc.strerror or str(exc)

    walk(root, "")
    return entries, errors


# ---------------------------------------------------------------- baseline documents
def build_baseline(root: str, key: bytes, include=None, exclude=None, track_owner: bool = False,
                   skip: set[str] | None = None, now: str | None = None) -> dict:
    flt = Filter(include, exclude)
    entries, errors = scan_tree(root, flt, skip, track_owner)
    body = {
        "format": FORMAT,
        "algorithm": "HMAC-SHA256",
        "created": now or _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
        "root": os.path.basename(os.path.abspath(root)) or root,
        "include": flt.include,
        "exclude": flt.exclude,
        "track_owner": track_owner,
        "files": entries,
        "unreadable": sorted(errors),
    }
    body["hmac"] = sign(body, key)
    return body


def write_baseline(doc: dict, path: str) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".fim-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def read_baseline(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError as exc:
        raise UsageError(f"baseline {path} does not exist (create it with `init`)") from exc
    except (OSError, ValueError) as exc:
        raise UsageError(f"baseline {path} is not readable JSON: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("files"), dict):
        raise UsageError(f"{path} is not a {FORMAT} baseline")
    return doc


# ---------------------------------------------------------------- comparison
def _risky_mode(mode: str) -> list[str]:
    m = int(mode, 8)
    out = []
    if m & stat.S_IWOTH:
        out.append("world-writable")
    if m & stat.S_ISUID:
        out.append("setuid")
    if m & stat.S_ISGID:
        out.append("setgid")
    return out


def compare(old: dict[str, dict], new: dict[str, dict], errors: dict[str, str] | None = None,
            report_touched: bool = False) -> list[dict]:
    """Diff two {path: entry} maps. Every change is a dict with kind, path, level and detail."""
    changes: list[dict] = []

    def add(kind, path, detail, level=None, **extra):
        changes.append({"kind": kind, "path": path, "level": level or RULES[kind][1], "detail": detail, **extra})

    for path in sorted(set(old) | set(new)):
        a, b = old.get(path), new.get(path)
        if a is None:
            if path in (errors or {}):
                continue
            what = b["type"]
            detail = f"new {what}" + (f", {b['size']} bytes" if what == "file" else "")
            if what == "symlink":
                detail += f" -> {b['target']}"
            add("added", path, detail, after=b)
        elif b is None:
            if path in (errors or {}):
                add("unreadable", path, errors[path])
            else:
                add("removed", path, f"{a['type']} is gone", before=a)
        elif a["type"] != b["type"]:
            add("type-changed", path, f"{a['type']} -> {b['type']}", before=a, after=b)
        else:
            if a["type"] == "file" and (a.get("sha256") != b.get("sha256") or a.get("size") != b.get("size")):
                add("modified", path, f"sha256 {a['sha256'][:12]}… -> {b['sha256'][:12]}…, "
                                      f"size {a['size']} -> {b['size']}", before=a, after=b)
            elif a["type"] == "symlink" and a.get("target") != b.get("target"):
                add("modified", path, f"symlink target {a['target']} -> {b['target']}", before=a, after=b)
            elif report_touched and a.get("mtime") != b.get("mtime"):
                add("touched", path, "content identical, mtime changed", before=a, after=b)
            if a.get("mode") != b.get("mode"):
                risky = [r for r in _risky_mode(b["mode"]) if r not in _risky_mode(a["mode"])]
                detail = f"mode {a['mode']} -> {b['mode']}" + (f" (now {', '.join(risky)})" if risky else "")
                add("permission-changed", path, detail, level="error" if risky else None, before=a, after=b)
            if (a.get("uid"), a.get("gid")) != (b.get("uid"), b.get("gid")) and "uid" in a and "uid" in b:
                add("owner-changed", path, f"uid:gid {a['uid']}:{a['gid']} -> {b['uid']}:{b['gid']}")
    for path in sorted(new):
        e = new[path]
        if e["type"] == "symlink" and e.get("escapes"):
            add("symlink-escape", path, f"points outside the tree: {e['target']}")
    for path in sorted(errors or {}):
        if path not in old and path not in new:
            add("unreadable", path, errors[path])
    changes.sort(key=lambda c: (ORDER.index(c["kind"]), c["path"]))
    return changes


def check(root: str, baseline: dict, key: bytes, baseline_path: str | None = None,
          report_touched: bool = False) -> dict:
    """Verify the baseline signature, rescan with the signed filters and diff."""
    if not os.path.isdir(root):
        raise UsageError(f"{root} is not a folder")
    if not verify(baseline, key):
        ch = {"kind": "baseline-tampered", "path": baseline_path or "baseline", "level": "error",
              "detail": "signature mismatch: the baseline was edited or a different key was used; "
                        "nothing else can be trusted until it is re-created from a known-good state"}
        return {"root": root, "baseline_valid": False, "changes": [ch], "scanned": 0, "summary": {ch["kind"]: 1}}
    flt = Filter(baseline.get("include"), baseline.get("exclude"))
    skip = {baseline_path} if baseline_path else set()
    entries, errors = scan_tree(root, flt, skip, bool(baseline.get("track_owner")))
    changes = compare(baseline["files"], entries, errors, report_touched)
    summary: dict[str, int] = {}
    for c in changes:
        summary[c["kind"]] = summary.get(c["kind"], 0) + 1
    return {"root": root, "baseline_valid": True, "baseline_created": baseline.get("created"),
            "scanned": len(entries), "baselined": len(baseline["files"]), "changes": changes, "summary": summary}


def is_finding(change: dict) -> bool:
    return change["level"] != "note"


# ---------------------------------------------------------------- output
def render_text(rep: dict) -> str:
    lines = []
    if not rep["baseline_valid"]:
        c = rep["changes"][0]
        return f"BASELINE TAMPERED  {c['path']}\n  {c['detail']}"
    lines.append(f"Checked {rep['scanned']} entries in {rep['root']} against a baseline of "
                 f"{rep['baselined']} (signature OK, created {rep['baseline_created']})")
    if not rep["changes"]:
        lines.append("No changes.")
        return "\n".join(lines)
    width = max(len(c["kind"]) for c in rep["changes"])
    for c in rep["changes"]:
        lines.append(f"  {c['kind'].upper():<{width}}  {c['path']}  ({c['detail']})")
    counts = ", ".join(f"{n} {k}" for k, n in rep["summary"].items())
    lines.append(f"{sum(rep['summary'].values())} change(s): {counts}")
    return "\n".join(lines)


def json_safe(rep: dict) -> dict:
    out = dict(rep)
    out["changes"] = [{k: v for k, v in c.items() if k not in ("before", "after")} |
                      ({"before": c["before"]} if "before" in c else {}) |
                      ({"after": c["after"]} if "after" in c else {}) for c in rep["changes"]]
    return out


def to_sarif(rep: dict) -> dict:
    used = sorted({c["kind"] for c in rep["changes"]}, key=ORDER.index)
    rules = [{"id": RULES[k][0], "name": k, "shortDescription": {"text": RULES[k][2]},
              "defaultConfiguration": {"level": RULES[k][1]}} for k in used]
    results = []
    for c in rep["changes"]:
        uri = c["path"].replace(os.sep, "/")
        results.append({
            "ruleId": RULES[c["kind"]][0],
            "level": c["level"],
            "message": {"text": f"{c['kind']}: {c['detail']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "file-integrity-monitor", "version": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "results": results,
        }],
    }


def emit(rep: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(json_safe(rep), indent=2)
    if fmt == "sarif":
        return json.dumps(to_sarif(rep), indent=2)
    return render_text(rep)


# ---------------------------------------------------------------- watch loop
def watch(root: str, baseline: dict, key: bytes, baseline_path: str, interval: float, iterations: int,
          fmt: str, report_touched: bool, out=None, sleep=time.sleep, clock=None) -> int:
    """Re-check every `interval` seconds; print only when the set of changes differs from the last run."""
    out = out or sys.stdout
    clock = clock or (lambda: _dt.datetime.now().replace(microsecond=0).isoformat(sep=" "))
    last_sig = None
    rep = None
    n = 0
    while True:
        n += 1
        rep = check(root, baseline, key, baseline_path, report_touched)
        sig = json.dumps([(c["kind"], c["path"], c["detail"]) for c in rep["changes"]])
        if sig != last_sig:
            if fmt == "text":
                head = f"[{clock()}] "
                if rep["changes"]:
                    print(head + f"{len(rep['changes'])} change(s) against the baseline", file=out)
                    for c in rep["changes"]:
                        print(f"  {c['kind'].upper()}  {c['path']}  ({c['detail']})", file=out)
                else:
                    print(head + "clean", file=out)
            else:
                rep_out = dict(rep, time=clock())
                print(json.dumps(json_safe(rep_out)), file=out)
            out.flush()
            last_sig = sig
        if not rep["baseline_valid"] or (iterations and n >= iterations):
            break
        sleep(interval)
    return 1 if any(is_finding(c) for c in rep["changes"]) else 0


# ---------------------------------------------------------------- CLI
def _key_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--key-file", help="file holding the HMAC key (default: the environment variable)")
    p.add_argument("--key-env", default=DEFAULT_KEY_ENV, help=f"environment variable holding the key (default {DEFAULT_KEY_ENV})")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="file-integrity-monitor", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="scan a folder and write a signed baseline")
    i.add_argument("root")
    i.add_argument("-b", "--baseline", required=True, help="where to write the baseline JSON")
    i.add_argument("--include", action="append", default=[], metavar="GLOB", help="only track matching paths (repeatable)")
    i.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths or folders (repeatable)")
    i.add_argument("--track-owner", action="store_true", help="also record uid/gid and report owner changes")
    i.add_argument("--force", action="store_true", help="overwrite an existing baseline")
    i.add_argument("--json", action="store_true", help="print a JSON summary")
    _key_args(i)

    for name, helptext in (("check", "compare a folder with its baseline once"),
                           ("watch", "re-check on an interval and print changes as they appear")):
        c = sub.add_parser(name, help=helptext)
        c.add_argument("root")
        c.add_argument("-b", "--baseline", required=True)
        c.add_argument("--json", action="store_true", help="JSON output")
        c.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 output")
        c.add_argument("--touched", action="store_true", help="also list files whose only change is the mtime")
        _key_args(c)
        if name == "watch":
            c.add_argument("--interval", type=float, default=60.0, help="seconds between checks (default 60)")
            c.add_argument("--iterations", type=int, default=0, help="stop after N checks (default 0: run forever)")

    v = sub.add_parser("verify", help="only check the baseline's signature")
    v.add_argument("baseline")
    v.add_argument("--json", action="store_true")
    _key_args(v)
    return p


def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    try:
        key = load_key(a.key_file, a.key_env)
        if a.cmd == "init":
            if not os.path.isdir(a.root):
                raise UsageError(f"{a.root} is not a folder")
            if os.path.exists(a.baseline) and not a.force:
                raise UsageError(f"{a.baseline} already exists (use --force to replace it)")
            doc = build_baseline(a.root, key, a.include, a.exclude, a.track_owner, skip={a.baseline})
            write_baseline(doc, a.baseline)
            summary = {"baseline": a.baseline, "files": len(doc["files"]), "unreadable": doc["unreadable"],
                       "include": doc["include"], "exclude": doc["exclude"]}
            if a.json:
                print(json.dumps(summary, indent=2))
            else:
                print(f"Baseline of {len(doc['files'])} entries written to {a.baseline} (HMAC-SHA256 signed)")
                for u in doc["unreadable"]:
                    print(f"  could not read: {u}")
            return 0
        if a.cmd == "verify":
            doc = read_baseline(a.baseline)
            ok = verify(doc, key)
            if a.json:
                print(json.dumps({"baseline": a.baseline, "valid": ok, "files": len(doc["files"])}, indent=2))
            else:
                print(f"{a.baseline}: signature {'OK' if ok else 'MISMATCH'} ({len(doc['files'])} entries)")
            return 0 if ok else 1
        if a.json and a.sarif:
            raise UsageError("choose one of --json and --sarif")
        fmt = "json" if a.json else "sarif" if a.sarif else "text"
        doc = read_baseline(a.baseline)
        if a.cmd == "watch":
            if a.interval < 0 or a.iterations < 0:
                raise UsageError("--interval and --iterations must not be negative")
            return watch(a.root, doc, key, a.baseline, a.interval, a.iterations, fmt, a.touched)
        rep = check(a.root, doc, key, a.baseline, a.touched)
        print(emit(rep, fmt))
        return 1 if any(is_finding(c) for c in rep["changes"]) else 0
    except UsageError as exc:
        print(f"file-integrity-monitor: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
