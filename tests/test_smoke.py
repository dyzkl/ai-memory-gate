"""Portable stdlib unittest smoke tests for ai-memory-gate (R8.1).

CI-friendly: only imports modules and runs read-only CLI checks; tests that
need the local three stores auto-skip when those data files are absent.
Run:  python -m unittest discover -s tests -v
"""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

HOME = os.path.expanduser("~")
HAS_LOCAL_DATA = os.path.isfile(os.path.join(HOME, ".ai-memory-gate", "data", "memory.db"))


def _run(name, *args, timeout=180):
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, name)] + list(args),
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


class TestImports(unittest.TestCase):
    def test_import_core_modules(self):
        import mg
        import mg_store
        import mg_evolve
        import mg_pack
        import mg_http
        import mg_middleware
        self.assertTrue(hasattr(mg, "main"))
        self.assertTrue(hasattr(mg_http, "PROTO"))
        self.assertEqual(mg_http.PROTO, "2026-07-28")


class TestPackaging(unittest.TestCase):
    def test_package_check_ok(self):
        rc, out, err = _run("mg_pack.py", "check")
        self.assertEqual(rc, 0, err[:200])
        self.assertIn("PACKAGE_OK", out)

    def test_eval_manifest(self):
        root = os.environ.get("MG_EVAL_ROOT") or os.path.join(
            os.path.expanduser("~"), "Documents", "deepseek-harness", "default-workspace")
        if not os.path.isdir(os.path.join(root, "review_tmp")):
            self.skipTest("eval datasets not present on this machine (CI)")
        rc, out, err = _run("mg_eval_manifest.py")
        self.assertEqual(rc, 0, err[:200])
        self.assertIn("EVAL_MANIFEST_OK", out)


class TestDocs(unittest.TestCase):
    def test_hygiene_files_exist(self):
        for f in ("LICENSE", "README.md", "CONTRIBUTING.md", "SECURITY.md",
                  "GOVERNANCE.md", "AGENTS.md", "skills/memory-gate/SKILL.md",
                  ".github/workflows/ci.yml"):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, f)), f)

    def test_pyproject_metadata(self):
        s = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
        for key in ("license", "authors", "readme", "classifiers", "keywords"):
            self.assertIn(key, s)

    def test_cli_help(self):
        rc, out, err = _run("mg.py", "help")
        self.assertEqual(rc, 0, err[:200])
        self.assertIn("Unified CLI", out)


class TestKollabCompat(unittest.TestCase):
    def test_kollab_sp_env_override(self):
        import importlib.util
        p = os.path.join(ROOT, "plugins", "kollab-dreaming", "mg_crystal_bridge.py")
        spec = importlib.util.spec_from_file_location("mg_crystal_bridge_t", p)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        old = os.environ.get("KOLLAB_SP")
        os.environ["KOLLAB_SP"] = ROOT
        try:
            self.assertEqual(m._kollab_sp_candidates()[0], os.path.abspath(ROOT))
        finally:
            if old is None:
                os.environ.pop("KOLLAB_SP", None)
            else:
                os.environ["KOLLAB_SP"] = old


@unittest.skipUnless(HAS_LOCAL_DATA, "local three-store data not present")
class TestLocalStores(unittest.TestCase):
    def test_store_status_json(self):
        rc, out, err = _run("mg_store.py", "status", "--json")
        self.assertEqual(rc, 0, err[:200])
        d = json.loads(out)
        self.assertIn("2 truths", d.get("model", ""))
        self.assertIn("conversation", d["stores"])

    def test_docs_check(self):
        rc, out, err = _run("mg_docs_check.py")
        self.assertEqual(rc, 0, err[:200])
        self.assertIn("DOCS_OK", out)

    def test_chain_incident_monitor(self):
        rc, out, err = _run("mg_chain_incident.py", "check")
        self.assertEqual(rc, 0, err[:200])
        self.assertTrue("CHAIN_INCIDENT_DOCUMENTED" in out or "CHAIN_INTACT" in out)


if __name__ == "__main__":
    unittest.main()
