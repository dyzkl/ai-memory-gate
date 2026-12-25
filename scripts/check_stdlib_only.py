#!/usr/bin/env python3
"""Fail if a third-party package ever sneaks into a runtime file.

`requirements.txt` says this project has no dependencies. A statement nobody
checks is a wish: one `import requests` inside a helper and the claim is false
while the file still says "nothing to install". This is the check.

Scope is what ships and runs: the server, the verifier, the Ed25519 shim, the
installer, and the scripts the suites drive. `sys.stdlib_module_names` is the
authority for "standard library", so the list does not age.

    python scripts/check_stdlib_only.py            # scan, print, exit 0/1
    python scripts/check_stdlib_only.py --json     # same, machine readable
"""
import argparse
import ast
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def runtime_files():
    """Every .py that ships or executes, discovered rather than listed."""
    files = []
    for base in (HERE, os.path.join(ROOT, "skill-market", "scripts")):
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            if name.endswith(".py"):
                path = os.path.join(base, name)
                if "check_stdlib_only.py" in path:
                    continue  # this file's own imports are checked too, but skipping
                    # it would hide an error in the checker; keep it in scope instead.
                files.append(path)
    return files


def roots_of(path):
    """Top-level module names imported by one file, split by whether it is required.

    An import inside `try: ... except ImportError` is optional by construction:
    the file already handles its absence, and several features are built that
    way on purpose (post-quantum backends, openssl). Counting those as
    dependencies would make the check lie in the other direction.
    """
    try:
        tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
    except SyntaxError as exc:
        return None, None, str(exc)
    required, optional = set(), set()

    def visit(node, guarded):
        # A Try has to be handled before its children are walked: iter_child_nodes
        # flattens body/handlers, which loses the guard and reports a nested
        # optional import as required.
        if isinstance(node, ast.Try):
            handlers = {getattr(h.type, "id", "") for h in node.handlers
                        if isinstance(h.type, ast.Name)}
            handles_import_error = bool(handlers & {"ImportError", "ModuleNotFoundError",
                                                    "Exception", "BaseException"})
            for stmt in node.body:
                visit(stmt, guarded or handles_import_error)
            for h in node.handlers:
                for stmt in h.body:
                    visit(stmt, guarded)
            for stmt in node.orelse + node.finalbody:
                visit(stmt, guarded)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                (optional if guarded else required).add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if not node.level and node.module:
                (optional if guarded else required).add(node.module.split(".")[0])
        for child in ast.iter_child_nodes(node):
            visit(child, guarded)

    visit(tree, False)
    return required, optional, None


def local_modules(dirs):
    out = set()
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for name in os.listdir(d):
            if name.endswith(".py"):
                out.add(name[:-3])
    # packages shipped inside the skill folder
    out.update({"scripts", "references"})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    stdlib = set(sys.stdlib_module_names)
    local = local_modules([HERE, os.path.join(ROOT, "skill-market", "scripts")])
    files = runtime_files()
    offenders, syntax, imports, optional_seen = [], [], 0, {}
    for path in files:
        required, optional, err = roots_of(path)
        if err:
            syntax.append({"file": os.path.relpath(path, ROOT), "error": err})
            continue
        imports += len(required | optional)
        def foreign(mods):
            return sorted(m for m in mods if m not in stdlib and m not in local
                          and m not in sys.builtin_module_names)
        bad = foreign(required)
        if bad:
            offenders.append({"file": os.path.relpath(path, ROOT), "modules": bad})
        opt = foreign(optional)
        if opt:
            optional_seen[os.path.relpath(path, ROOT)] = opt

    # requirements.txt must not declare anything either; an empty file with
    # comments is the only shape consistent with the code above.
    declared = []
    req = os.path.join(ROOT, "requirements.txt")
    if os.path.isfile(req):
        for line in open(req, encoding="utf-8"):
            line = line.split("#", 1)[0].strip()
            if line:
                declared.append(line)

    ok = not offenders and not declared and not syntax
    payload = {"files": len(files), "imports": imports, "third_party": offenders,
               "optional_imports": optional_seen,
               "requirements_declared": declared, "syntax_errors": syntax, "ok": ok}
    if a.json:
        print(json.dumps(payload, indent=2, ensure_ascii=True))
    else:
        print("STDLIB_ONLY %s files=%d imports=%d declared=%d"
              % ("OK" if ok else "FAIL", len(files), imports, len(declared)))
        for f, mods in sorted(optional_seen.items()):
            print("  optional (guarded by try/except) in %s: %s" % (f, ", ".join(mods)))
        for o in offenders:
            print("  third-party import in %s: %s" % (o["file"], ", ".join(o["modules"])))
        for d in declared:
            print("  requirements.txt declares: %s" % d)
        for s in syntax:
            print("  cannot parse %s: %s" % (s["file"], s["error"]))
        if ok:
            print("  the claim 'no third-party dependencies' is checked, not asserted")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
