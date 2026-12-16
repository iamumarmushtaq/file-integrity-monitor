import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import file_integrity_monitor as fim

KEY = b"unit-test-key-0123456789abcdef"
EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def write(path, data="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(data)


def run(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env or {}, clear=False), redirect_stdout(out), redirect_stderr(err):
        code = fim.main(argv)
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "tree")
        write(os.path.join(self.root, "a.txt"), "alpha\n")
        write(os.path.join(self.root, "sub", "b.py"), "print('b')\n")
        write(os.path.join(self.root, "logs", "app.log"), "noise\n")
        for p in ("a.txt", "sub/b.py", "logs/app.log"):
            os.chmod(os.path.join(self.root, p), 0o644)
        self.bl = os.path.join(self.tmp.name, "baseline.json")

    def tearDown(self):
        self.tmp.cleanup()

    def kinds(self, rep):
        return [(c["kind"], c["path"]) for c in rep["changes"]]


class KeyTests(Base):
    def test_key_from_env_and_file(self):
        self.assertEqual(fim.load_key(environ={"FIM_KEY": "k" * 20}), b"k" * 20)
        kf = os.path.join(self.tmp.name, "key")
        with open(kf, "wb") as fh:
            fh.write(b"z" * 32 + b"\n")
        self.assertEqual(fim.load_key(kf, environ={}), b"z" * 32)

    def test_missing_or_short_key_is_refused(self):
        with self.assertRaises(fim.UsageError):
            fim.load_key(environ={})
        with self.assertRaises(fim.UsageError):
            fim.load_key(environ={"FIM_KEY": "short"})


class BaselineTests(Base):
    def test_baseline_records_hash_size_mode(self):
        doc = fim.build_baseline(self.root, KEY)
        e = doc["files"]["a.txt"]
        self.assertEqual(e["type"], "file")
        self.assertEqual(e["size"], 6)
        self.assertEqual(e["mode"], "0644")
        self.assertEqual(len(e["sha256"]), 64)
        self.assertTrue(fim.verify(doc, KEY))

    def test_tampering_breaks_signature(self):
        doc = fim.build_baseline(self.root, KEY)
        doc["files"]["a.txt"]["sha256"] = "0" * 64
        self.assertFalse(fim.verify(doc, KEY))
        doc2 = fim.build_baseline(self.root, KEY, exclude=["*.py"])
        doc2["exclude"] = ["*"]  # an attacker widening the filters is caught too
        self.assertFalse(fim.verify(doc2, KEY))
        self.assertFalse(fim.verify(fim.build_baseline(self.root, KEY), b"another-key-0123456789"))

    def test_include_and_exclude_globs(self):
        doc = fim.build_baseline(self.root, KEY, exclude=["logs/"])
        self.assertEqual(sorted(doc["files"]), ["a.txt", "sub/b.py"])
        doc = fim.build_baseline(self.root, KEY, include=["*.py"])
        self.assertEqual(sorted(doc["files"]), ["sub/b.py"])

    def test_written_baseline_is_private_and_skipped_when_inside_tree(self):
        inside = os.path.join(self.root, ".fim.json")
        code, out, _ = run(["init", self.root, "-b", inside], {"FIM_KEY": KEY.decode()})
        self.assertEqual(code, 0, out)
        self.assertEqual(stat.S_IMODE(os.stat(inside).st_mode), 0o600)
        self.assertNotIn(".fim.json", fim.read_baseline(inside)["files"])
        code, _, _ = run(["check", self.root, "-b", inside], {"FIM_KEY": KEY.decode()})
        self.assertEqual(code, 0)

    def test_init_refuses_to_overwrite(self):
        env = {"FIM_KEY": KEY.decode()}
        self.assertEqual(run(["init", self.root, "-b", self.bl], env)[0], 0)
        self.assertEqual(run(["init", self.root, "-b", self.bl], env)[0], 2)
        self.assertEqual(run(["init", self.root, "-b", self.bl, "--force"], env)[0], 0)


class CheckTests(Base):
    def baseline(self, **kw):
        doc = fim.build_baseline(self.root, KEY, **kw)
        fim.write_baseline(doc, self.bl)
        return fim.read_baseline(self.bl)

    def test_clean_tree(self):
        rep = fim.check(self.root, self.baseline(), KEY, self.bl)
        self.assertEqual(rep["changes"], [])

    def test_added_removed_modified(self):
        doc = self.baseline()
        write(os.path.join(self.root, "a.txt"), "ALPHA\n")
        os.remove(os.path.join(self.root, "sub", "b.py"))
        write(os.path.join(self.root, "new.sh"), "echo hi\n")
        rep = fim.check(self.root, doc, KEY, self.bl)
        self.assertEqual(self.kinds(rep), [("modified", "a.txt"), ("added", "new.sh"), ("removed", "sub/b.py")])

    def test_same_size_content_change_is_detected(self):
        doc = self.baseline()
        write(os.path.join(self.root, "a.txt"), "alphA\n")
        self.assertEqual(self.kinds(fim.check(self.root, doc, KEY)), [("modified", "a.txt")])

    def test_permission_change_and_world_writable_is_error(self):
        doc = self.baseline()
        os.chmod(os.path.join(self.root, "a.txt"), 0o666)
        rep = fim.check(self.root, doc, KEY)
        (c,) = rep["changes"]
        self.assertEqual(c["kind"], "permission-changed")
        self.assertEqual(c["level"], "error")
        self.assertIn("world-writable", c["detail"])

    def test_mtime_only_is_a_note_not_a_finding(self):
        doc = self.baseline()
        p = os.path.join(self.root, "a.txt")
        os.utime(p, (1_000_000_000, 1_000_000_000))
        self.assertEqual(fim.check(self.root, doc, KEY)["changes"], [])
        rep = fim.check(self.root, doc, KEY, report_touched=True)
        self.assertEqual(self.kinds(rep), [("touched", "a.txt")])
        self.assertFalse(any(fim.is_finding(c) for c in rep["changes"]))

    def test_filters_come_from_signed_baseline(self):
        doc = self.baseline(exclude=["logs"])
        write(os.path.join(self.root, "logs", "app.log"), "rotated\n")
        self.assertEqual(fim.check(self.root, doc, KEY)["changes"], [])

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")
    def test_symlinks_are_not_followed_and_escapes_are_flagged(self):
        outside = os.path.join(self.tmp.name, "outside.txt")
        write(outside, "secret-ish\n")
        doc = self.baseline()
        os.symlink(outside, os.path.join(self.root, "link"))
        os.symlink(self.tmp.name, os.path.join(self.root, "dirlink"))
        rep = fim.check(self.root, doc, KEY)
        kinds = self.kinds(rep)
        self.assertIn(("added", "link"), kinds)
        self.assertIn(("symlink-escape", "link"), kinds)
        self.assertIn(("symlink-escape", "dirlink"), kinds)
        # nothing below the linked folder was walked
        self.assertFalse(any(p.startswith("dirlink/") for _, p in kinds))
        entry = next(c for c in rep["changes"] if c["kind"] == "added" and c["path"] == "link")["after"]
        self.assertNotIn("sha256", entry)

    def test_type_change(self):
        doc = self.baseline()
        p = os.path.join(self.root, "a.txt")
        os.remove(p)
        os.mkdir(p)
        write(os.path.join(p, "inner"), "i")
        kinds = self.kinds(fim.check(self.root, doc, KEY))
        self.assertIn(("removed", "a.txt"), kinds)
        self.assertIn(("added", "a.txt/inner"), kinds)

    def test_tampered_baseline_stops_the_check(self):
        self.baseline()
        with open(self.bl) as fh:
            doc = json.load(fh)
        doc["files"].pop("a.txt")
        with open(self.bl, "w") as fh:
            json.dump(doc, fh)
        code, out, _ = run(["check", self.root, "-b", self.bl], {"FIM_KEY": KEY.decode()})
        self.assertEqual(code, 1)
        self.assertIn("BASELINE TAMPERED", out)
        code, out, _ = run(["verify", self.bl, "--json"], {"FIM_KEY": KEY.decode()})
        self.assertEqual((code, json.loads(out)["valid"]), (1, False))


class OutputTests(Base):
    def setUp(self):
        super().setUp()
        fim.write_baseline(fim.build_baseline(self.root, KEY), self.bl)
        write(os.path.join(self.root, "a.txt"), "changed\n")
        self.env = {"FIM_KEY": KEY.decode()}

    def test_json_output(self):
        code, out, _ = run(["check", self.root, "-b", self.bl, "--json"], self.env)
        self.assertEqual(code, 1)
        rep = json.loads(out)
        self.assertTrue(rep["baseline_valid"])
        self.assertEqual(rep["summary"], {"modified": 1})

    def test_sarif_output(self):
        code, out, _ = run(["check", self.root, "-b", self.bl, "--sarif"], self.env)
        s = json.loads(out)
        self.assertEqual(s["version"], "2.1.0")
        res = s["runs"][0]["results"][0]
        self.assertEqual(res["ruleId"], "FIM001")
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "a.txt")
        self.assertEqual(s["runs"][0]["tool"]["driver"]["rules"][0]["id"], "FIM001")

    def test_watch_single_iteration(self):
        code, out, _ = run(["watch", self.root, "-b", self.bl, "--iterations", "1", "--interval", "0"], self.env)
        self.assertEqual(code, 1)
        self.assertIn("MODIFIED  a.txt", out)

    def test_watch_prints_only_on_change(self):
        doc = fim.read_baseline(self.bl)
        buf = io.StringIO()
        sleeps = []

        def fake_sleep(s):
            sleeps.append(s)
            if len(sleeps) == 2:  # restore the file before the third check
                write(os.path.join(self.root, "a.txt"), "alpha\n")

        code = fim.watch(self.root, doc, KEY, self.bl, 5, 3, "text", False, out=buf, sleep=fake_sleep,
                         clock=lambda: "T")
        lines = [ln for ln in buf.getvalue().splitlines() if ln.startswith("[")]
        self.assertEqual(lines, ["[T] 1 change(s) against the baseline", "[T] clean"])
        self.assertEqual((code, sleeps), (0, [5, 5]))

    def test_usage_errors(self):
        self.assertEqual(run(["check", "/no/such/dir", "-b", self.bl], self.env)[0], 2)
        self.assertEqual(run(["check", self.root, "-b", self.bl + ".missing"], self.env)[0], 2)
        self.assertEqual(run(["check", self.root, "-b", self.bl, "--json", "--sarif"], self.env)[0], 2)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            fim.main(["--version"])


class ExampleTests(unittest.TestCase):
    def test_shipped_example_shows_the_incident(self):
        code, out, _ = run(["check", os.path.join(EX, "site"), "-b", os.path.join(EX, "site.baseline.json"), "--json"],
                           {"FIM_KEY": "example-key-not-a-secret-0123"})
        self.assertEqual(code, 1)
        kinds = {(c["kind"], c["path"]) for c in json.loads(out)["changes"]}
        self.assertTrue({("modified", "assets/app.js"), ("added", "uploads/cache.php"),
                         ("removed", "robots.txt")} <= kinds)
        self.assertNotIn(("added", "draft.tmp"), kinds)  # excluded by the signed *.tmp filter


if __name__ == "__main__":
    unittest.main()
