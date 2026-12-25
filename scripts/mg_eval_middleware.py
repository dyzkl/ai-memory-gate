#!/usr/bin/env python3
"""R6-B1 eval: AAIF governance middleware controls + downstream-agnostic proof.

    python scripts/mg_eval_middleware.py

Runs against the live middleware (8767 -> mg_http 8766) plus a temporary mock
MCP server to prove the middleware is downstream-agnostic (any MCP 2026-07-28
HTTP server can sit behind it). Writes evals/results/middleware_results.json.
"""
import hashlib
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import mg_http
import mg_middleware as MW

OUT = os.path.join(ROOT, "evals", "results", "middleware_results.json")


def _post(base, obj, headers, timeout=180):
    r = urllib.request.Request(base + "/mcp", data=json.dumps(obj).encode("utf-8"),
                               headers=headers, method="POST")
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8", "replace"))
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"error": str(e)[:160]}


def _audit_chain_ok():
    prev = "0" * 64
    total = 0
    try:
        with open(MW.AUDIT, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line)
                ch = rec.pop("chain_hash", None)
                body = {"prev_hash": prev, **rec}
                calc = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                                 ensure_ascii=False).encode("utf-8")).hexdigest()
                if calc != ch or rec.get("prev_hash") != prev:
                    return False, total
                prev = ch
                total += 1
    except Exception:
        return False, total
    return True, total


def main():
    tok = mg_http._issue_token()
    base = "http://127.0.0.1:%d" % MW.DEFAULT_PORT
    if not tok:
        print("E_MW_EVAL no trusted identity")
        return 1
    h = {"Content-Type": "application/json", "MCP-Protocol-Version": MW.PROTO,
         "Authorization": "Bearer " + tok, "Mcp-Method": "tools/call", "Mcp-Name": "memory.search"}
    rows = []
    def chk(name, ok, detail="", kind="aaif_control"):
        rows.append({"name": name, "pass": bool(ok), "detail": str(detail)[:220], "metric_kind": kind})

    # 1) per-request identity + trace context + downstream allow
    code, d = _post(base, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "memory.search",
                                      "arguments": {"query": "治理", "limit": 1,
                                                    "session": "mw-eval", "agent": "workbuddy"}}}, h)
    tp = ((d.get("result") or {}).get("_meta") or {}).get(
        "io.modelcontextprotocol/traceContext", {}).get("traceparent")
    chk("allow_and_trace_context", code == 200 and bool(tp) and MW._valid_traceparent(tp),
        "status=%s traceparent=%s" % (code, tp))
    # custom caller-supplied traceparent must be preserved (SEP-414 correlation)
    tp_in = MW._traceparent()
    _, d2 = _post(base, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                         "params": {"name": "memory.search", "_meta": {"traceparent": tp_in},
                                    "arguments": {"query": "治理", "limit": 1,
                                                  "session": "mw-eval", "agent": "workbuddy"}}}, h)
    tp_out = ((d2.get("result") or {}).get("_meta") or {}).get(
        "io.modelcontextprotocol/traceContext", {}).get("traceparent")
    chk("traceparent_propagation", tp_out == tp_in, "in=%s out=%s" % (tp_in, tp_out))
    # 2) fail-closed auth
    c3, _ = _post(base, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                         "params": {"name": "memory.search", "arguments": {}}},
                  dict(h, **{"Authorization": "Bearer " + tok[:-1] + "X"}))
    c4, _ = _post(base, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                         "params": {"name": "memory.search", "arguments": {}}},
                  {k: v for k, v in h.items() if k != "Authorization"})
    chk("auth_fail_closed", c3 == 401 and c4 == 401, "forged=%s missing=%s" % (c3, c4))
    # 3) SEP-2243 header/body mismatch is a security event
    c5, d5 = _post(base, {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                          "params": {"name": "memory.search", "arguments": {}}},
                   dict(h, **{"Mcp-Name": "memory.approve"}))
    c6, d6 = _post(base, {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                          "params": {"name": "memory.search", "arguments": {}}},
                   dict(h, **{"Mcp-Method": "tools/list"}))
    chk("header_body_guard", c5 == 400 and c6 == 400 and
        bool(d5.get("security_event")) and bool(d6.get("security_event")),
        "name_mismatch=%s method_mismatch=%s" % (c5, c6))
    # 4) coarse edge PDP default-deny on write tools
    c7, d7 = _post(base, {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                          "params": {"name": "memory.approve", "arguments": {"proposal_id": 1}}},
                   dict(h, **{"Mcp-Name": "memory.approve"}))
    chk("edge_pdp_default_deny", c7 == 403 and "E_POLICY_DENY" in str(d7.get("error") or ""),
        "status=%s" % c7)
    # 5) downstream-agnostic proof: spin up a mock MCP 2026-07-28 server on 8768
    class Mock(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n).decode("utf-8"))
            if req.get("method") == "tools/list":
                res = {"tools": [{"name": "mock.read"}], "ttlMs": 60000, "cacheScope": "server"}
            elif req.get("method") == "tools/call":
                res = {"content": [{"type": "text", "text": json.dumps({"mock": True,
                       "traceparent": (req.get("params") or {}).get("_meta", {}).get("traceparent")})}],
                       "isError": False}
            else:
                res = {"protocolVersion": MW.PROTO, "serverInfo": {"name": "mock-downstream"}}
            raw = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
    mock_srv = ThreadingHTTPServer(("127.0.0.1", 8768), Mock)
    threading.Thread(target=mock_srv.serve_forever, daemon=True).start()
    _orig_whitelist = MW.READONLY_TOOLS
    MW.READONLY_TOOLS = frozenset(set(_orig_whitelist) | {"mock.read"})
    mw2 = ThreadingHTTPServer(("127.0.0.1", 8769), MW.Handler)
    MW.Handler.downstream = "http://127.0.0.1:8768/mcp"
    threading.Thread(target=mw2.serve_forever, daemon=True).start()
    time.sleep(0.3)
    c8, d8 = _post("http://127.0.0.1:8769", {
        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {"name": "mock.read", "arguments": {"q": "x"}}},
        dict(h, **{"Mcp-Name": "mock.read"}))
    c9, _ = _post("http://127.0.0.1:8769", {
        "jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "mock.write", "arguments": {}}},
        dict(h, **{"Mcp-Name": "mock.write"}))
    txt = (d8.get("result") or {}).get("content", [{}])[0].get("text", "")
    try: mock_tp = json.loads(txt).get("traceparent")
    except Exception: mock_tp = None
    chk("downstream_agnostic", c8 == 200 and bool(mock_tp) and c9 == 403,
        "mock_allow=%s mock_tp=%s mock_deny=%s" % (c8, bool(mock_tp), c9),
        "downstream_agnostic")
    mw2.shutdown(); mock_srv.shutdown()
    MW.Handler.downstream = MW.DEFAULT_DOWNSTREAM
    MW.READONLY_TOOLS = _orig_whitelist

    # 6) audit chain integrity
    ok_chain, n_chain = _audit_chain_ok()
    chk("audit_hash_chain", ok_chain and n_chain >= 8, "rows=%d intact=%s" % (n_chain, ok_chain),
        "audit_integrity")

    passed = sum(1 for r in rows if r["pass"])
    verdict = "MIDDLEWARE_OK" if passed == len(rows) else "MIDDLEWARE_FAIL"
    out = {"metric_kind": "AAIF governance middleware controls (per-request auth, SEP-2243, SEP-414, edge PDP, audit chain)",
           "verdict": verdict, "passed": passed, "total": len(rows),
           "pass_rate": round(passed / float(len(rows)), 4), "rows": rows}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("MIDDLEWARE %s %d/%d" % (verdict, passed, len(rows)))
    for r in rows:
        if not r["pass"]:
            print("  FAIL", r["name"], r["detail"])
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
