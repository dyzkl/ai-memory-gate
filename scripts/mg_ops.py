#!/usr/bin/env python3
"""Unified ops dispatcher (R3): one entry for the five ops modules.

    python scripts/mg_ops.py status  [...]     (was mg_status.py)
    python scripts/mg_ops.py doctor  [...]     (was mg_doctor.py)
    python scripts/mg_ops.py release [...]     (was mg_release.py)
    python scripts/mg_ops.py backup  [...]     (was mg_backup.py)
    python scripts/mg_ops.py checkpoint [...]  (was mg_snapshot.py)

`mg status | doctor | release | backup | checkpoint` all route here.
The implementations live in the `mgops/` package (status/doctor/release/
backup/snapshot modules). Other core scripts call this dispatcher too.
"""
import importlib
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

SUB = {"status": "status", "doctor": "doctor", "release": "release",
       "backup": "backup", "checkpoint": "snapshot"}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in SUB:
        print("usage: mg_ops.py {status|doctor|release|backup|checkpoint} [args...]")
        return 2
    mod = importlib.import_module("mgops." + SUB[argv[0]])
    old = sys.argv
    sys.argv = [os.path.join(HERE, "mg_ops.py")] + argv[1:]
    try:
        return int(mod.main() or 0)
    except SystemExit as e:
        return int(e.code or 0)
    except Exception:
        traceback.print_exc()
        return 1
    finally:
        sys.argv = old


if __name__ == "__main__":
    sys.exit(main())
