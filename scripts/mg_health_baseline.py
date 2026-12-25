#!/usr/bin/env python3
"""Health-signal whitelist for the local memory-gate (monitoring side only).

Rationale (v0.40.0, decision B3 option 1): some health issues are *known and
accepted* residue, not regressions. Deleting the rows would destroy audit
history, and adding an "already handled" flag inside the server would change
the tool surface. So the acknowledgement lives here, on the monitoring side:

    health.check  ->  issues[]  ->  compare with HEALTH_BASELINE.json (acked)
                                  ->  only *new* signatures are alertable

Nothing in this file writes to memory.db. It is a read-only probe.

    python mg_health_baseline.py                # check, exit 1 on new issues
    python mg_health_baseline.py --json         # machine-readable
    python mg_health_baseline.py --accept --reason "why accepted"
    python mg_health_baseline.py --list-acked

Signature = "<type>|<detail>". A new orphan approval (e.g. approval 6) makes a
new signature and therefore alerts; the accepted 4/5 pairs stay quiet.

Also alerts on embed degradation (status != ok or degraded == true), because a
silent fallback to keyword-only retrieval is the failure mode that hurts recall
without raising an issue code.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BASELINE = os.path.join(os.path.dirname(HERE), "HEALTH_BASELINE.json")

sys.path.insert(0, HERE)


def _call_health():
    import mg_cli
    return mg_cli.call("health.check", {})


def _sig(issue):
    return "%s|%s" % (issue.get("type", "?"), issue.get("detail", ""))


def _load():
    if not os.path.isfile(BASELINE):
        return {"version": None, "updated_at": None, "acked": []}
    with open(BASELINE, encoding="utf-8") as f:
        return json.load(f)


def _save(b):
    with open(BASELINE, "w", encoding="utf-8") as f:
        json.dump(b, f, ensure_ascii=False, indent=2)
        f.write("\n")


def main():
    ap = argparse.ArgumentParser(description="Health-signal whitelist (read-only probe)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--accept", action="store_true",
                    help="accept current issues into the baseline (needs --reason)")
    ap.add_argument("--reason", default="", help="why these issues are accepted")
    ap.add_argument("--list-acked", action="store_true", help="show accepted signatures")
    a = ap.parse_args()

    b = _load()
    acked = b.setdefault("acked", [])
    acked_sigs = set(x["sig"] for x in acked)

    if a.list_acked:
        for x in acked:
            print("%s  %s  <- %s" % (x.get("acked_at", "?"), x["sig"], x.get("reason", "")))
        print("acked_total=%d" % len(acked))
        return 0

    h = _call_health()
    if "issues" not in h and "error" in h:
        print("E_HEALTH " + str(h.get("error"))[:200])
        return 2

    issues = h.get("issues") or []
    cur = [(i, _sig(i)) for i in issues]
    new = [(i, s) for i, s in cur if s not in acked_sigs]
    quiet = [(i, s) for i, s in cur if s in acked_sigs]

    embed = h.get("embed") or {}
    embed_bad = embed.get("status") != "ok" or bool(embed.get("degraded"))

    if a.accept:
        if not new:
            print("NO_NEW_ISSUE nothing to accept")
            return 0
        if not a.reason:
            print("E_NO_REASON --accept requires --reason \"...\"")
            return 2
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        for i, s in new:
            acked.append({"sig": s, "type": i.get("type"), "detail": i.get("detail"),
                          "reason": a.reason, "acked_at": ts})
        b["version"] = h.get("version") or b.get("version")
        b["updated_at"] = ts
        _save(b)
        print("ACCEPTED %d signature(s); baseline now %d" % (len(new), len(acked)))
        return 0

    payload = {
        "total": h.get("count", len(issues)),
        "known_accepted": len(quiet),
        "new": [i for i, _ in new],
        "embed": embed,
        "embed_alert": embed_bad,
        "summary": h.get("summary"),
        "baseline_updated_at": b.get("updated_at"),
    }
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print("BASELINE known=%d new=%d total=%d" %
              (len(quiet), len(new), payload["total"]))
        for i in payload["new"]:
            print("  NEW_ISSUE %s: %s" % (i.get("type"), i.get("detail")))
        if embed_bad:
            print("  EMBED_ALERT status=%s degraded=%s" %
                  (embed.get("status"), embed.get("degraded")))
        if not new and not embed_bad:
            print("HEALTH_OK no new signal beyond the accepted baseline")

    return 1 if (new or embed_bad) else 0


if __name__ == "__main__":
    sys.exit(main())
