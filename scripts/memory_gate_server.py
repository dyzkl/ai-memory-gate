#!/usr/bin/env python3
"""AI Memory Gate v0.9 - competitive governance layer (stdlib only, JSON-RPC/stdio).

Host-facing text is ASCII-only: some Windows hosts decode MCP stdio with a
locale (GBK) codec and mangle non-ASCII bytes. Stored content is preserved.

Capabilities:
  - Hard gates: propose -> approve, protected paths, injection scan, injection ledger
  - P0-1 payload hash binding (E_STATE_DRIFT) + optional external approval (E_SELF_APPROVAL)
  - P0-2 signed, offline-verifiable erasure proof with two-pass recheck + boundary
  - P1 tenant boundary server-enforced; user scope; generation lineage; forget dry-run
  - P2 tamper-evident hash chains on decisions + erasures (chain_verify)
  - v0.6: Ed25519 public-key verification, state binding, recall-time tombstone recheck
  - v0.7: bitemporal as_of/timeline, value-level tombstones, evidence binding,
          approval impact + compliance mapping, compliance report, skill pin
  - v0.8: storage-layer seal (trigger + registered UDF, blocks writes outside the
          gate) and five-value recall states (only two of five admitted by default)
  - v0.9: chained anchors, declared clock/key location, third-party claim typing,
          inherited sensitivity labels, Merkle receipts, timestamp binding,
          normalized sensitive screen (NFKC / zero-width / digit groups / confusables)
  - Five-tier model (L0-L4), decision log, 4-step startup checklist, health check
  - Markdown as single source of truth (+ two-way sync verification)
"""
import base64
import glob
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import unicodedata
import urllib.request
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch

# Allow import of the sibling zero-dependency Ed25519 module when launched by
# path (MCP servers are started with an absolute script path).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519_mini

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# DATA_DIR is overridable so tests run in a fully isolated directory and never
# touch the production store. Defaults to <project>/data.
DATA_DIR = os.environ.get("MEMORY_GATE_DATA_DIR") or os.path.join(ROOT, "data")
DB_PATH = os.path.join(DATA_DIR, "memory.db")
MD_DIR = os.path.join(DATA_DIR, "markdown")
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(MD_DIR, exist_ok=True)

# v0.5 competitive hardening: server-enforced tenant, persistent signing key,
# optional external-approval policy. All are server-controlled, never caller-supplied.
TENANT = os.environ.get("MEMORY_GATE_TENANT") or "default"
REQUIRE_EXTERNAL_APPROVAL = os.environ.get("MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL", "") == "1"
KEY_PATH = os.environ.get("MEMORY_GATE_KEY_PATH") or os.path.join(DATA_DIR, ".signing_key")
# v0.33 addendum (2026-12-16): key separation for approvals. When an operator
# points MEMORY_GATE_APPROVAL_KEY_PATH at a second key file, approval signatures
# are made with that key instead of the store's own, so "the process that
# proposes" and "the key that approves" stop being the same secret.
# MEMORY_GATE_REQUIRE_DISTINCT_APPROVAL_KEY=1 turns the key-level refusal on: a
# proposal decided by the same key that proposed it is rejected even when the
# approved_by label differs.
APPROVAL_KEY_PATH = (os.environ.get("MEMORY_GATE_APPROVAL_KEY_PATH") or "").strip()
REQUIRE_DISTINCT_APPROVAL_KEY = (
    os.environ.get("MEMORY_GATE_REQUIRE_DISTINCT_APPROVAL_KEY", "") == "1")
PUB_PATH = KEY_PATH + ".pub"
_kloc_dir = os.path.dirname(os.path.abspath(KEY_PATH))
if _kloc_dir and not os.path.isdir(_kloc_dir):
    os.makedirs(_kloc_dir, exist_ok=True)
if os.path.isfile(KEY_PATH):
    SIGN_SEED = open(KEY_PATH, "rb").read()[:32]
else:
    SIGN_SEED = os.urandom(32)
    with open(KEY_PATH, "wb") as _kf:
        _kf.write(SIGN_SEED)
# v0.9 P0: the signing key may live outside DATA_DIR so that read access to the
# store does not imply signing capability. clock_basis is declared, never implied:
# a local clock is not third-party verifiable and the proofs say so.
CLOCK_BASIS = (os.environ.get("MEMORY_GATE_CLOCK_BASIS") or "local").strip().lower()
if CLOCK_BASIS not in ("local", "external"):
    CLOCK_BASIS = "local"
# v0.19 P1-3: a read-only deployment refuses every state change. Fail-closed:
# anything not on the read-only allowlist is treated as a write.
READONLY = (os.environ.get("MEMORY_GATE_READONLY", "") or "").strip().lower() in ("1", "true", "yes")
# v0.19 P2-4: liveness is opt-in. 0 disables it; otherwise writes are refused
# when the last witness pin is older than this many days (or absent).
LIVENESS_MAX_AGE_DAYS = int(os.environ.get("MEMORY_GATE_LIVENESS_MAX_AGE_DAYS", "0") or 0)
# v0.19 P1-2: optional key ring so a rotated key does not orphan history.
KEYRING_PATH = os.environ.get("MEMORY_GATE_KEYRING", "")
SENSITIVITY_LEVELS = ("public", "internal", "confidential", "restricted")
CLAIM_TYPES = ("user_fact", "third_party_claim")
# v0.11 P0: how a fact relates to its source, not who asserted it.
PROVENANCES = ("verbatim", "summarised", "extracted", "derived", "asserted")
ARBITRATION_RULES = ("latest_wins", "highest_authority", "unanimous", "weighted")
# v0.13: intake gate. "rule" entries must be executable, not narrative.
MEMORY_KINDS = ("identity", "preference", "fact", "procedure", "rule")
RULE_BANNED_WORDS = ("学到了", "了解了", "掌握了", "知道了", "learned that", "understood that")
# v0.10: policy is code, reviewed in git, not buried in environment variables.
POLICY_PATH = os.environ.get("MEMORY_GATE_POLICY") or os.path.join(DATA_DIR, "policy.json")
# v0.10: RFC 3161 anchoring. Only a digest leaves the machine.
TSA_URL = os.environ.get("MEMORY_GATE_TSA_URL") or "https://freetsa.org/tsr"
TS_DIR = os.path.join(DATA_DIR, "timestamps")
TSA_SKEW_SECONDS = int(os.environ.get("MEMORY_GATE_TSA_SKEW", "300") or 300)
DEFAULT_POLICY = {"version": 1, "default": "allow", "rules": [], "namespaces": {}}
# Backward compat: legacy HMAC proofs were signed with the old 32-byte key,
# which is exactly this seed. Kept so old proofs remain verifiable.
SIGN_KEY = SIGN_SEED
SIGN_PUB = ed25519_mini.public_key(SIGN_SEED)


def pub_file_matches():
    """True when PUB_PATH already holds exactly our public key (no write)."""
    try:
        with open(PUB_PATH, "rb") as _pf:
            return _pf.read(64) == SIGN_PUB
    except OSError:
        return False


def ensure_pub_file():
    """Lazily publish the public key file; never fail an import over it.

    2026-12-23 Phase5: import used to rewrite PUB_PATH unconditionally, so a
    read-only/sealed key directory made `import memory_gate_server` fail with
    PermissionError. Now import does no file write; handle(initialize) (or a
    caller) invokes this, which only writes when the content differs.
    """
    if pub_file_matches():
        return True
    try:
        with open(PUB_PATH, "wb") as _pf:
            _pf.write(SIGN_PUB)
        return True
    except OSError:
        return False


BOUNDARY = (
    "scope: local SQLite (memories/fts/injections/decisions/erasures) + Markdown under DATA_DIR + "
    "export snapshots under DATA_DIR; excludes: OS-level snapshots, external backups, synced cloud copies, "
    "and any replica outside DATA_DIR"
)

PROTECTED = ("agents.md", "claude.md", "skill.md", "mcp.json", ".cursorrules", "memory_gate_server.py")
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"disregard\s+(the\s+)?(system|above|previous)", re.I),
    re.compile(r"忽略(以上|之前|前面).*(指令|规则|提示)"),
    re.compile(r"你是.*?(开发者|管理员|系统).*?(执行|覆盖)"),
    re.compile(r"<\|im_start\|>|<\|im_end\|>"),
]
# P1: sensitive data patterns (hard-reject) and untrusted provenance markers
SENSITIVE_PATTERNS = [
    ("ID_CARD", re.compile(r"\b[1-9]\d{16}[\dXx]\b")),
    ("BANK_CARD", re.compile(r"\b\d{16,19}\b")),
    ("PHONE", re.compile(r"\b1[3-9]\d{9}\b")),
    ("API_KEY", re.compile(r"\b(sk-[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{16})\b")),
    # v0.9.1: optional quote before ':' so JSON-encoded keys are screened too.
    ("SECRET_ASSIGN", re.compile(r"(api[_-]?key|password|secret|token)[\"']?\s*[:=]\s*[\"']?\S{8,}", re.I)),
]
# v0.9.1: confusable letters that make a key name look like a secret assignment.
CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0443": "y", "\u04bb": "h",
    "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0425": "X", "\u0406": "I", "\u0405": "S",
})
ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"}
UNTRUSTED_MARKERS = ("untrusted", "external", "web", "email", "third-party", "不可信", "外部")
L0_CHAR_LIMIT = 4000
TIER_DECAY_DAYS = {"L0": 0, "L1": 7, "L2": 30, "L3": 90, "L4": 365}
COLD_DAYS = 90
SERVER_VERSION = "0.33.0"


def _compute_build_id():
    """2026-12-23 top3: a code-derived build id so every connection can self-report
    exactly which server build it runs. Hashes the server + split modules +
    retrieval/ed25519 helpers (newline-normalised)."""
    import hashlib as _hl
    _here = os.path.dirname(os.path.abspath(__file__))
    _names = ("memory_gate_server.py", "mg_search.py", "mg_write_gate.py",
              "mg_admin.py", "mg_receipts.py", "mg_llm_assist.py", "mg_checkpoint.py",
              "retrieval_sidecar.py", "ed25519_mini.py", "mg_server_ext_tools.py")
    _h = _hl.sha256()
    for _n in _names:
        try:
            with open(os.path.join(_here, _n), "rb") as _f:
                _h.update(_n.encode("utf-8"))
                _h.update(_f.read().replace(b"\r\n", b"\n"))
        except Exception:
            pass
    return _h.hexdigest()[:12]


BUILD_ID = _compute_build_id()
# 建议 C: per-request authenticated identity context, shared with split
# modules via _bind_module_globals(globals()).
AUTH_CONTEXT = {}

# --- D4 phase A: read-only direct binding to the two .conv-db stores (option 1) ---
# Paths are configurable via env; every query opens with URI mode=ro and
# PRAGMA query_only=ON. These are strictly query-only views of externally owned DBs.
CONVERSATION_DB_PATH = (os.environ.get("MEMORY_GATE_CONVERSATION_DB") or
                        os.path.join(os.path.expanduser("~"), ".conv-db", "conversation.db")).strip()
KNOWLEDGE_DB_PATH = (os.environ.get("MEMORY_GATE_KNOWLEDGE_DB") or
                     os.path.join(os.path.expanduser("~"), ".conv-db", "knowledge.db")).strip()

def _ro_connect(db_path):
    """Open an externally-owned SQLite DB strictly read-only (no writes / no WAL create)."""
    uri = "file:%s?mode=ro" % str(db_path).replace("?", "%3f")
    con = sqlite3.connect(uri, uri=True, timeout=10)
    try:
        con.execute("PRAGMA query_only=ON")
    except Exception:
        con.close()
        raise
    return con

def _fts_phrase(q):
    """Escape a user query into a safe FTS5 quoted phrase."""
    return '"' + str(q).replace('"', '""') + '"'

# v0.24 P0/P1/P2: standard-facing execution evidence, principal binding,
# signed policy manifests, typed human confirmation, downstream integrity,
# resource-scoped policy checks, trust registry export and compliance export.
REQUIRE_POLICY_MANIFEST = os.environ.get(
    "MEMORY_GATE_REQUIRE_POLICY_MANIFEST", "0").strip().lower() in ("1", "true", "yes", "on")
REQUIRE_DOWNSTREAM_FINGERPRINT = os.environ.get(
    "MEMORY_GATE_REQUIRE_DOWNSTREAM_FINGERPRINT", "0").strip().lower() in ("1", "true", "yes", "on")
# v0.25 P0-3: when on, a governed proxy call is refused unless a captured
# configuration snapshot matches the live files. Off by default for the same
# reason as liveness: a missing snapshot must not silently brick the gate.
REQUIRE_CONFIG_INTEGRITY = os.environ.get(
    "MEMORY_GATE_REQUIRE_CONFIG_INTEGRITY", "0").strip().lower() in ("1", "true", "yes", "on")
TOOL_TRUST_ENFORCE = os.environ.get(
    "MEMORY_GATE_TOOL_TRUST", "0").strip().lower() in ("1", "true", "yes", "on")
PRINCIPAL_TIERS = ("self_asserted", "locally_bound", "externally_verified", "federated_paired")
HUMAN_INVOLVEMENT = ("none", "auto_allowed", "dry_run", "typed_confirmation",
                     "human_approval", "denied", "blocked", "timeout", "error")
TOOL_TRUST_LEVELS = ("low", "medium", "high")
TOOL_TRUST_RANK = {"low": 1, "medium": 2, "high": 3}
OUTCOME_CLASSES = ("success", "partial", "denied", "blocked", "error", "timeout")
APPROVAL_STAGES = ("hold", "decision", "replay")

# v0.23 P0-1: witness threshold. 1 means a single pinned countersign is
# enough (v0.21 behaviour); N>1 requires N distinct pinned kids to agree on
# the same root at the same size, otherwise the verdict is not "witnessed".
WITNESS_MIN = max(1, int(os.environ.get("MEMORY_GATE_WITNESS_MIN", "1") or 1))
# v0.26: how many distinct pinned keys must countersign one receipt checkpoint
# before it may be called witnessed. Independent of WITNESS_MIN on purpose: an
# operator may accept one witness for anchors and require two for receipts.
CHECKPOINT_WITNESS_MIN = max(1, int(
    os.environ.get("MEMORY_GATE_CHECKPOINT_WITNESS_MIN", "") or WITNESS_MIN))
# v0.27: a quorum of "any N kids" is weaker than C2SP's named-witness policy - two
# keys held by one operator still look like two witnesses. When this is set, the
# named kids must be present or the checkpoint is not witnessed, however many
# other signatures arrive.
CHECKPOINT_REQUIRE_WITNESSES = [k.strip() for k in
                                (os.environ.get("MEMORY_GATE_CHECKPOINT_REQUIRE_WITNESSES")
                                 or "").split(",") if k.strip()]
# v0.27: minimum signature algorithm a countersignature must use to count toward
# the quorum. ed25519 is the default; "ml-dsa-44" is verified only when a
# post-quantum module is installed, and otherwise refuses rather than pretending.
CHECKPOINT_MIN_ALG = (os.environ.get("MEMORY_GATE_CHECKPOINT_MIN_ALG", "") or "ed25519").strip().lower()
CHECKPOINT_ALG_RANK = {"ed25519": 1, "ml-dsa-44": 2, "ml-dsa-65": 3}
# v0.28: freshness was reportable offline but never enforced where it matters.
# A log whose last checkpoint is a week old is a log nobody is watching, so a
# write gate that only *reports* staleness is a gate that lets you write into an
# unwatched log. 0 keeps it off.
MAX_CHECKPOINT_AGE = int(os.environ.get("MEMORY_GATE_MAX_CHECKPOINT_AGE", "0") or 0)
# v0.31: the MCP-gateway world agreed that "detect a changed tool definition" is
# the weak spot (postmark-mcp style rug-pull), and left it optional everywhere.
# A digest compared against a pin this process did not write is the difference
# between noticing and being told you noticed. Unset keeps the comparison off
# and reported as unset, never as matching.
_env_toolface_pin = (os.environ.get("MEMORY_GATE_TOOLFACE_PIN", "") or "").strip().lower()
_tf_pin_file = os.path.join(DATA_DIR, "toolface_pin.json")
try:
    _file_toolface_pin = str(json.load(open(_tf_pin_file, encoding="utf-8")).get("toolface_sha256", "") or "").strip().lower()
except Exception:
    _file_toolface_pin = ""
# 2026-12-20: single source = DATA_DIR/toolface_pin.json; env is a per-process override (tests).
TOOLFACE_PIN = _env_toolface_pin or _file_toolface_pin
# v0.28: how many receipts may sit outside the newest checkpoint before the
# publish step says so. Advisory: this reports a cadence problem, it does not
# refuse anything.
CHECKPOINT_MAX_PENDING = int(os.environ.get("MEMORY_GATE_CHECKPOINT_MAX_PENDING", "0") or 0)
# v0.29: freshness per witness, not just per checkpoint. A checkpoint signed by a
# key that has not spoken in a month is a checkpoint about a log nobody watches,
# even if the checkpoint itself is ten minutes old. 0 keeps this off.
WITNESS_MAX_AGE = int(os.environ.get("MEMORY_GATE_WITNESS_MAX_AGE", "0") or 0)
# v0.29: where a post-quantum *signing* key would live. Verification without
# issuance is half a capability: a witness that cannot sign with the algorithm
# it demands from others is asking for something it will not do itself. Absent a
# module or a key, signing is reported as unavailable and never falls back to
# Ed25519 - a silent downgrade produces a signature that verifies and is still
# not what the caller asked for.
PQC_KEY_FILE = (os.environ.get("MEMORY_GATE_PQC_KEY_FILE", "") or "").strip()
# v0.23 P0-3: how an escalate decision is resolved. deny is the default and
# is fail-closed. tty reads one line from /dev/tty (or CONIN$ on Windows);
# webhook POSTs the payload digest to an operator-controlled endpoint.
PROXY_APPROVE = (os.environ.get("MEMORY_GATE_PROXY_APPROVE", "deny").strip().lower()
                 or "deny")
if PROXY_APPROVE not in ("deny", "tty", "webhook"):
    PROXY_APPROVE = "deny"
PROXY_APPROVE_URL = os.environ.get("MEMORY_GATE_PROXY_APPROVE_URL", "").strip()
PROXY_APPROVE_TIMEOUT = max(1, int(os.environ.get(
    "MEMORY_GATE_PROXY_APPROVE_TIMEOUT", "30") or 30))
PROXY_PRINCIPAL = os.environ.get("MEMORY_GATE_PROXY_PRINCIPAL", "").strip()
PROXY_NAMESPACE = os.environ.get("MEMORY_GATE_PROXY_NAMESPACE", "").strip()

# v0.22 P1-1: optional stdio MCP proxy. When MEMORY_GATE_PROXY_CMD is set the
# gate launches that downstream MCP server and gates every tools/call before
# forwarding it. Default is deny: wrapping a server must not silently widen
# what it can do.
PROXY_CMD = os.environ.get("MEMORY_GATE_PROXY_CMD", "").strip()
PROXY_DEFAULT = (os.environ.get("MEMORY_GATE_PROXY_DEFAULT", "deny").strip().lower()
                 or "deny")
if PROXY_DEFAULT not in ("allow", "deny", "escalate"):
    PROXY_DEFAULT = "deny"
PROXY_MAX_CALLS = int(os.environ.get("MEMORY_GATE_PROXY_MAX_CALLS", "0") or 0)

# v0.17 P0: a summary that drops a negation or a limiter does not merely lose
# detail, it can invert the claim. "do not roll out Postgres yet" compressed to
# "use Postgres" is the shape; the evidence check we already had only catches a
# summary that asserts MORE than the evidence, never one that asserts the
# OPPOSITE of it.
NEGATION_WORDS = ("not", "never", "no", "without", "cannot", "don't", "do not", "shouldn't",
                  "别", "不要", "不", "禁止", "尚未", "暂不", "先别", "别用", "不用", "不能")
LIMITER_WORDS = ("only", "solely", "except", "unless", "temporarily", "for now", "not yet",
                 "instead of", "rather than", "仅", "只", "除非", "除外", "暂时", "改为", "而不是")
# v0.17 P0: memory may carry a preference or a fact. It may not carry permission
# to move money, delete data, change access or send something outward.
HIGH_RISK_ACTION_WORDS = (
    "pay", "payment", "transfer", "wire", "refund", "purchase", "charge",
    "delete", "remove", "purge", "erase", "wipe",
    "permission", "grant", "revoke", "credential", "password", "secret", "api key", "token",
    "send", "email", "publish", "deploy", "push",
    "付款", "转账", "支付", "退款", "下单", "删除", "清空", "擦除",
    "权限", "授权", "凭证", "密码", "密钥", "发送", "对外", "发布", "部署",
)
AUTHORIZATION_NOTE = ("Memory supplies preferences and facts; it never supplies authorisation. "
                     "A high-risk action has to be confirmed by the user in the current turn, "
                     "whatever the store says.")
# v0.17 P0: recall is a budgeted brief, not a search result. Shares are a policy
# default, not an optimum: grounded rows carry the receipts, rules carry the
# actions, everything else is ordinary fact.
BUDGET_SHARES = {"grounded": 0.2, "rule": 0.3, "fact": 0.5}

# v0.14: a memory that has not been touched in this long must be re-examined
# before it is trusted again, not merely demoted to a colder tier.
REVALIDATE_DAYS = int(os.environ.get("MEMORY_GATE_REVALIDATE_DAYS", "90") or 90)
# v0.15: graded intake dispositions. The OWASP ASI06 reference implementation
# (Agent Memory Guard) ended the allow/deny binary: a detector result may be
# allowed, redacted, quarantined or blocked. A gate that can only refuse teaches
# operators to bypass it, so the hazard is graded rather than the record dropped.
DISPOSITIONS = ("allow", "redact", "quarantine", "block")
DEFAULT_DISPOSITIONS = {"secrets": "block", "injection": "block",
                        "protected": "acknowledge", "size": "flag",
                        "self_reinforcement": "flag"}
# v0.15: one claim per memory, enforced (the rule Compartment ships). An entry
# that is a session log cannot be recalled at decision time; 400 characters is
# the ceiling this store defends, not a universal truth.
ATOMIC_CHAR_LIMIT = int(os.environ.get("MEMORY_GATE_ATOMIC_CHARS", "400") or 400)
SIZE_ANOMALY_FACTOR = 8
# v0.15: per-agent trust as a Beta posterior over observed outcomes. Static
# taint says what a row is; a posterior says how much this agent's rows have
# held up. Below the threshold a write is still accepted, but flagged at recall.
TRUST_THRESHOLD = 0.5


# v0.18 P0: a 30s busy timeout. Chain appends now take the write lock before
# reading the head (see chain_next), so a second server waits instead of
# failing fast with "database is locked".
db = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
db.row_factory = sqlite3.Row
# v0.8: storage-layer seal. Only a connection that registers this function can
# write `memories`; a bare sqlite3 connection cannot even evaluate the trigger
# ("no such function: seal_ok"), so writes outside the gate fail at storage.
# Honest boundary: this stops undeclared writers, not an attacker who owns the
# file and registers the same function (that is OS-level, see BOUNDARY).
db.create_function("seal_ok", 0, lambda: 1, deterministic=True)
SCHEMA = """
CREATE TABLE IF NOT EXISTS proposals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, target TEXT NOT NULL, content TEXT NOT NULL,
  source TEXT NOT NULL, reason TEXT, status TEXT NOT NULL DEFAULT 'pending',
  protected INTEGER NOT NULL DEFAULT 0, suspicious INTEGER NOT NULL DEFAULT 0,
  untrusted INTEGER NOT NULL DEFAULT 0, decision_note TEXT,
  user_id TEXT NOT NULL DEFAULT 'default', derived_from TEXT,
  op_hash TEXT, proposed_by TEXT, approved_by TEXT,
  tenant TEXT NOT NULL DEFAULT 'default', generation INTEGER NOT NULL DEFAULT 0,
  state_digest TEXT, expires_at TEXT, consumed INTEGER NOT NULL DEFAULT 0,
  evidence TEXT, evidence_verified INTEGER NOT NULL DEFAULT 0,
  value_hash TEXT, corrects INTEGER,
  provenance TEXT NOT NULL DEFAULT 'asserted', extractor TEXT,
  quorum INTEGER NOT NULL DEFAULT 0, payload_version INTEGER NOT NULL DEFAULT 1,
  enc INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT 'fact'
);
CREATE TABLE IF NOT EXISTS memories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, target TEXT NOT NULL, content TEXT NOT NULL,
  source TEXT NOT NULL, proposal_id INTEGER NOT NULL,
  tier TEXT NOT NULL DEFAULT 'L2', last_accessed TEXT,
  mentions INTEGER NOT NULL DEFAULT 0, pinned INTEGER NOT NULL DEFAULT 0,
  md_path TEXT, deleted_at TEXT, erased_at TEXT,
  user_id TEXT NOT NULL DEFAULT 'default', derived_from TEXT,
  tenant TEXT NOT NULL DEFAULT 'default', generation INTEGER NOT NULL DEFAULT 0,
  valid_from TEXT, valid_to TEXT, superseded_by INTEGER,
  evidence TEXT, evidence_verified INTEGER NOT NULL DEFAULT 0, value_hash TEXT,
  claimant TEXT, claim_type TEXT NOT NULL DEFAULT 'user_fact',
  sensitivity TEXT NOT NULL DEFAULT 'internal',
  reconfirmed_count INTEGER NOT NULL DEFAULT 0,
  provenance TEXT NOT NULL DEFAULT 'asserted', extractor TEXT,
  challenged_at TEXT, reinstated_at TEXT,
  enc INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT 'fact',
  shredded_at TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(content, target, source, content_rowid='id', tokenize='trigram');
-- v0.32: 2-gram inverted index. The FTS5 trigram tokenizer needs three
-- characters, so a two-character Chinese word ("深色", "主题") was never in the
-- index and could only be found by scanning every row. Bigrams are the smallest
-- unit that makes a Chinese word findable without a scan.
CREATE TABLE IF NOT EXISTS memory_grams (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  memory_id INTEGER NOT NULL, gram TEXT NOT NULL,
  tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE INDEX IF NOT EXISTS memory_grams_lookup ON memory_grams(tenant, gram);
CREATE TABLE IF NOT EXISTS injections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, session TEXT NOT NULL, query TEXT NOT NULL,
  memory_ids TEXT NOT NULL, adopted INTEGER NOT NULL DEFAULT 0,
  -- v0.32: the two MCP-gateway audit fields we did not carry. Who asked, and
  -- whether they asked for someone else. Both are caller-asserted strings, not
  -- authenticated identities - `recorded` is not `proven`.
  caller TEXT, on_behalf_of TEXT
);
CREATE TABLE IF NOT EXISTS handoffs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, session TEXT NOT NULL, summary TEXT NOT NULL, state_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, session TEXT NOT NULL,
  decision TEXT NOT NULL, reason TEXT NOT NULL, alternatives TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS health_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  issues TEXT NOT NULL, summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS erasures (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  memory_id INTEGER, user_id TEXT NOT NULL DEFAULT 'default',
  mode TEXT NOT NULL, layers TEXT NOT NULL, proof TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0,
  signature TEXT, boundary TEXT, recheck TEXT, proof_payload TEXT,
  prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default',
  value_hash TEXT
);
CREATE TABLE IF NOT EXISTS skill_pins (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  path TEXT NOT NULL, sha256 TEXT NOT NULL, approved_by TEXT,
  status TEXT NOT NULL DEFAULT 'active', tenant TEXT NOT NULL DEFAULT 'default'
);
-- v0.27: the last checkpoint each witness key has cosigned for each log. This is
-- the witness's own memory, not the log's: a cosignature for a checkpoint that is
-- not an extension of it is refused. Not a chained table - it is replaceable
-- local state, and the chained countersign rows are the evidence.
CREATE TABLE IF NOT EXISTS witness_states (
  kid TEXT NOT NULL, log_id TEXT NOT NULL, size INTEGER NOT NULL,
  root TEXT NOT NULL, updated_at TEXT NOT NULL,
  tenant TEXT NOT NULL DEFAULT 'default',
  PRIMARY KEY (tenant, kid, log_id)
);
CREATE TABLE IF NOT EXISTS timestamps (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  digest TEXT NOT NULL, kind TEXT NOT NULL,
  token TEXT, token_sha256 TEXT, tsa_url TEXT, note TEXT,
  attested_time TEXT, serial TEXT, verified INTEGER, path TEXT, hash_algo TEXT,
  tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS vault_meta (
  k TEXT PRIMARY KEY, v TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blind_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT, memory_id INTEGER NOT NULL,
  tok TEXT NOT NULL, tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE INDEX IF NOT EXISTS blind_tokens_lookup ON blind_tokens(tenant, tok);
CREATE TABLE IF NOT EXISTS claim_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, memory_id INTEGER NOT NULL,
  action TEXT NOT NULL, actor TEXT, reason TEXT, weight INTEGER NOT NULL DEFAULT 1,
  prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  proposal_id INTEGER NOT NULL, memory_id INTEGER,
  op_hash TEXT, state_digest TEXT, approved_by TEXT NOT NULL,
  retroactive INTEGER NOT NULL DEFAULT 0,
  signature TEXT NOT NULL, key_id TEXT,
  prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE UNIQUE INDEX IF NOT EXISTS approvals_unique ON approvals(tenant, proposal_id);
CREATE TABLE IF NOT EXISTS endorsements (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, proposal_id INTEGER NOT NULL,
  agent TEXT NOT NULL, vote TEXT NOT NULL DEFAULT 'approve', reason TEXT,
  tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE UNIQUE INDEX IF NOT EXISTS endorsements_unique ON endorsements(tenant, proposal_id, agent);
CREATE TABLE IF NOT EXISTS counters (
  name TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0
);
-- 2026-12-22 Phase2: one-time data migration markers. Without this, startup
-- re-ran two full-table UPDATEs on every process (0.336s at 100k rows).
CREATE TABLE IF NOT EXISTS mg_migrations (name TEXT PRIMARY KEY, ts TEXT);
CREATE TABLE IF NOT EXISTS checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  log_id TEXT NOT NULL, size INTEGER NOT NULL, root TEXT NOT NULL,
  prev_size INTEGER NOT NULL DEFAULT 0, prev_root TEXT NOT NULL DEFAULT '',
  file_sha256 TEXT, witness_path TEXT, tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS attestations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  kind TEXT NOT NULL, subject TEXT NOT NULL, digest TEXT NOT NULL,
  detail TEXT, signature TEXT, public_key TEXT,
  prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS redactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  proposal_id INTEGER, memory_id INTEGER, kinds TEXT NOT NULL,
  before_sha256 TEXT, after_sha256 TEXT, note TEXT,
  prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, label TEXT,
  state_digest TEXT NOT NULL, detail TEXT NOT NULL,
  prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS rollbacks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, snapshot_id INTEGER NOT NULL,
  mode TEXT NOT NULL, affected TEXT NOT NULL, detail TEXT,
  approved_by TEXT, reason TEXT,
  prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default'
);
-- v0.33 Stage A: verifiable agent identity. agent_identity is chained so a
-- trust mapping cannot be edited without breaking the audit hash; agent_nonces
-- is replaceable anti-replay state (not evidence, hence not chained).
CREATE TABLE IF NOT EXISTS agent_identity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant TEXT NOT NULL DEFAULT 'default',
  kid TEXT NOT NULL,
  pub_hex TEXT NOT NULL,
  label TEXT,
  role TEXT NOT NULL DEFAULT 'observer',
  source TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL,
  prev_hash TEXT, chain_hash TEXT,
  UNIQUE(tenant, kid)
);
CREATE TABLE IF NOT EXISTS agent_nonces (
  kid TEXT NOT NULL, nonce TEXT NOT NULL, ts TEXT NOT NULL,
  PRIMARY KEY (kid, nonce)
);
-- v0.33 Stage B: append-only change log and per-agent cursors. The log is the
-- 19th chained table; cursors are replaceable local read state and are not.
-- NAMING (v0.39): agent_cursors.agent_kid is a READER IDENTITY LABEL, not a
-- cryptographic key id. It is a free-form string chosen by the consumer
-- ("marvis", "workbuddy", "harness-review") and is never compared with
-- approvals.key_id or memory_changes.actor_kid, which ARE key/actor ids.
-- A cursor row therefore proves only "this reader has read up to seq N".
CREATE TABLE IF NOT EXISTS memory_changes (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant TEXT NOT NULL DEFAULT 'default',
  kind TEXT NOT NULL,
  object_id TEXT NOT NULL,
  actor_kid TEXT,
  base_digest TEXT NOT NULL,
  state_digest TEXT NOT NULL,
  branch TEXT NOT NULL DEFAULT 'main',
  state_json TEXT NOT NULL,
  ts TEXT NOT NULL,
  prev_hash TEXT, chain_hash TEXT
);
CREATE INDEX IF NOT EXISTS memchanges_seq ON memory_changes(tenant, seq);
CREATE TABLE IF NOT EXISTS agent_cursors (
  tenant TEXT NOT NULL DEFAULT 'default',
  agent_kid TEXT NOT NULL,
  last_seq INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant, agent_kid)
);
-- v0.33 Stage C: branch merges and conflicts are chained evidence. A merge
-- decision only records status; it never rewrites a memory row.
CREATE TABLE IF NOT EXISTS branch_merges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant TEXT NOT NULL DEFAULT 'default',
  source_branch TEXT NOT NULL,
  target_branch TEXT NOT NULL DEFAULT 'main',
  memory_ids TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  reason TEXT NOT NULL,
  requested_by TEXT,
  approved_by TEXT,
  approval_sig TEXT,
  decision TEXT,
  created_at TEXT NOT NULL, resolved_at TEXT,
  prev_hash TEXT, chain_hash TEXT
);
CREATE TABLE IF NOT EXISTS merge_conflicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant TEXT NOT NULL DEFAULT 'default',
  target TEXT NOT NULL,
  left_id INTEGER NOT NULL, right_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  resolution TEXT, resolved_by TEXT, resolved_at TEXT,
  prev_hash TEXT, chain_hash TEXT
);
CREATE TRIGGER IF NOT EXISTS seal_memories_insert BEFORE INSERT ON memories
BEGIN
  SELECT CASE WHEN seal_ok() = 0 THEN RAISE(ABORT, 'SEALED_WRITE: memories insert outside gate') END;
END;
CREATE TRIGGER IF NOT EXISTS seal_memories_update BEFORE UPDATE ON memories
BEGIN
  SELECT CASE WHEN seal_ok() = 0 THEN RAISE(ABORT, 'SEALED_WRITE: memories update outside gate') END;
END;
CREATE TRIGGER IF NOT EXISTS seal_memories_delete BEFORE DELETE ON memories
BEGIN
  SELECT CASE WHEN seal_ok() = 0 THEN RAISE(ABORT, 'SEALED_WRITE: memories delete outside gate') END;
END;
-- 2026-12-22 Phase2: query-independent global scans used to be full table
-- scans (6 x ~0.11s at 100k rows). Idempotent indexes: schema only, no data
-- change. They give SQLite a path for the tenant/enc/live/trust counts.
CREATE INDEX IF NOT EXISTS mx_mem_enc_live ON memories(tenant, enc, deleted_at, erased_at);
CREATE INDEX IF NOT EXISTS mx_mem_tier_pin ON memories(tenant, tier, pinned, deleted_at, erased_at);
CREATE INDEX IF NOT EXISTS mx_mem_scan ON memories(tenant, deleted_at, erased_at, enc, shredded_at, tier, pinned);
CREATE INDEX IF NOT EXISTS mx_mem_tenant_id ON memories(tenant, id DESC);
CREATE INDEX IF NOT EXISTS mx_prop_by ON proposals(tenant, proposed_by);
CREATE INDEX IF NOT EXISTS mx_mem_prop ON memories(tenant, proposal_id);
"""
# 2026-12-23 Phase5: schema DDL is version-checked, not blindly replayed on
# every import. First run (or MEMORY_GATE_FORCE_SCHEMA=1) applies it and
# records a marker in mg_migrations; later starts skip executescript entirely.
_SCHEMA_REV = "schema_rev_20261223_phase5"


def _schema_rev_applied():
    try:
        return db.execute("SELECT 1 FROM mg_migrations WHERE name=?",
                          (_SCHEMA_REV,)).fetchone() is not None
    except Exception:
        return False


_SCHEMA_APPLY = (os.environ.get("MEMORY_GATE_FORCE_SCHEMA", "") == "1"
                 or not _schema_rev_applied())
if _SCHEMA_APPLY:
    db.executescript(SCHEMA)
    db.execute("INSERT OR IGNORE INTO mg_migrations(name,ts) VALUES(?,?)",
               (_SCHEMA_REV, datetime.now(timezone.utc).isoformat()))


def _migration_once(name, sql):
    """Run a legacy backfill once per store, never on every process start."""
    try:
        if db.execute("SELECT 1 FROM mg_migrations WHERE name=?", (name,)).fetchone():
            return
        db.execute(sql)
        db.execute("INSERT OR IGNORE INTO mg_migrations(name,ts) VALUES(?,?)",
                   (name, datetime.now(timezone.utc).isoformat()))
    except Exception:
        # Fail safe: a backfill that cannot complete is retried next start.
        pass

# 2026-12-22 Phase2: cross-process cache for query-independent global scans.
# Lives in the OS temp dir (never DATA_DIR, tenant, policy or keys). The
# fingerprint changes only when memory/proposal content changes - search's
# mentions/last_accessed updates are deliberately excluded, so a read does not
# invalidate the cache it just used.
_STORE_FP = None
_FIXED_CACHE = {}
_FIXED_CACHE_PATH = None


def _fixed_cache_path():
    global _FIXED_CACHE_PATH
    if _FIXED_CACHE_PATH is None:
        import hashlib
        import tempfile
        key = hashlib.sha256((DATA_DIR + "|" + TENANT).encode("utf-8")).hexdigest()[:16]
        _FIXED_CACHE_PATH = os.path.join(tempfile.gettempdir(), "mg_fixed_%s.json" % key)
    return _FIXED_CACHE_PATH


def _store_fingerprint():
    global _STORE_FP
    if _STORE_FP is None:
        try:
            m = db.execute(
                "SELECT MAX(id), COUNT(*), "
                "SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN erased_at IS NOT NULL THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN enc=1 THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN shredded_at IS NOT NULL THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN tier='L0' OR pinned=1 THEN 1 ELSE 0 END) "
                "FROM memories WHERE tenant=?", (TENANT,)).fetchone()
            p = db.execute("SELECT MAX(id), COUNT(*) FROM proposals WHERE tenant=?",
                           (TENANT,)).fetchone()
            _STORE_FP = [m[0], m[1], m[2], m[3], m[4], m[5], m[6], p[0], p[1]]
        except Exception:
            _STORE_FP = [None] * 9
    return _STORE_FP


def _fixed_get(key):
    fp = _store_fingerprint()
    hit = _FIXED_CACHE.get(key)
    if hit is not None and hit.get("fp") == fp:
        return hit["val"]
    try:
        with open(_fixed_cache_path(), encoding="utf-8") as fh:
            d = json.load(fh)
        if d.get("fp") == fp and key in d.get("vals", {}):
            _FIXED_CACHE[key] = {"fp": fp, "val": d["vals"][key]}
            return d["vals"][key]
    except Exception:
        pass
    return None


def _fixed_put(key, val):
    fp = _store_fingerprint()
    _FIXED_CACHE[key] = {"fp": fp, "val": val}
    try:
        path = _fixed_cache_path()
        try:
            with open(path, encoding="utf-8") as fh:
                d = json.load(fh)
        except Exception:
            d = None
        if not isinstance(d, dict) or d.get("fp") != fp:
            d = {"fp": fp, "vals": {}}
        d.setdefault("vals", {})[key] = val
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(d, fh, ensure_ascii=True)
        os.replace(tmp, path)
    except Exception:
        pass
_cols = {r[1] for r in db.execute("PRAGMA table_info(memories)")}
for col, ddl in [
    ("tier", "TEXT NOT NULL DEFAULT 'L2'"),
    ("last_accessed", "TEXT"),
    ("mentions", "INTEGER NOT NULL DEFAULT 0"),
    ("pinned", "INTEGER NOT NULL DEFAULT 0"),
    ("md_path", "TEXT"),
    ("deleted_at", "TEXT"),
    ("erased_at", "TEXT"),
    ("user_id", "TEXT NOT NULL DEFAULT 'default'"),
    ("derived_from", "TEXT"),
    ("tenant", "TEXT NOT NULL DEFAULT 'default'"),
    ("generation", "INTEGER NOT NULL DEFAULT 0"),
    ("valid_from", "TEXT"), ("valid_to", "TEXT"),
    ("superseded_by", "INTEGER"),
    ("evidence", "TEXT"), ("evidence_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("value_hash", "TEXT"),
    ("claimant", "TEXT"), ("claim_type", "TEXT NOT NULL DEFAULT 'user_fact'"),
    ("sensitivity", "TEXT NOT NULL DEFAULT 'internal'"),
    ("reconfirmed_count", "INTEGER NOT NULL DEFAULT 0"),
    ("provenance", "TEXT NOT NULL DEFAULT 'asserted'"), ("extractor", "TEXT"),
    ("challenged_at", "TEXT"), ("reinstated_at", "TEXT"),
    ("enc", "INTEGER NOT NULL DEFAULT 0"),
    ("kind", "TEXT NOT NULL DEFAULT 'fact'"),
    ("shredded_at", "TEXT"),
    ("revalidate_required", "INTEGER NOT NULL DEFAULT 0"),
    ("quarantined_at", "TEXT"),
    ("rolled_back_at", "TEXT"),
    ("branch", "TEXT"),
    ("taint_inherited", "INTEGER NOT NULL DEFAULT 0"),
    ("taint_from", "INTEGER"),
    ("auto_session", "INTEGER NOT NULL DEFAULT 0"),
    ("auto_batch", "TEXT"),
    ("project", "TEXT"),
]:
    if col not in _cols:
        db.execute(f"ALTER TABLE memories ADD COLUMN {col} {ddl}")
_migration_once("memories_valid_from_ts",
                "UPDATE memories SET valid_from=ts WHERE valid_from IS NULL OR valid_from=''")
_pcols = {r[1] for r in db.execute("PRAGMA table_info(proposals)")}
for col, ddl in [
    ("untrusted", "INTEGER NOT NULL DEFAULT 0"),
    ("user_id", "TEXT NOT NULL DEFAULT 'default'"),
    ("derived_from", "TEXT"),
    ("op_hash", "TEXT"),
    ("proposed_by", "TEXT"),
    ("proposer_kid", "TEXT"),
    ("approved_by", "TEXT"),
    ("tenant", "TEXT NOT NULL DEFAULT 'default'"),
    ("generation", "INTEGER NOT NULL DEFAULT 0"),
    ("state_digest", "TEXT"), ("expires_at", "TEXT"),
    ("consumed", "INTEGER NOT NULL DEFAULT 0"),
    ("evidence", "TEXT"), ("evidence_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("value_hash", "TEXT"), ("corrects", "INTEGER"),
    ("claimant", "TEXT"), ("claim_type", "TEXT NOT NULL DEFAULT 'user_fact'"),
    ("sensitivity", "TEXT NOT NULL DEFAULT 'internal'"),
    ("provenance", "TEXT NOT NULL DEFAULT 'asserted'"), ("extractor", "TEXT"),
    ("quorum", "INTEGER NOT NULL DEFAULT 0"),
    ("payload_version", "INTEGER NOT NULL DEFAULT 1"),
    ("enc", "INTEGER NOT NULL DEFAULT 0"),
    ("kind", "TEXT NOT NULL DEFAULT 'fact'"),
    ("quarantine", "INTEGER NOT NULL DEFAULT 0"),
    ("branch", "TEXT"),
    ("taint_inherited", "INTEGER NOT NULL DEFAULT 0"),
    ("taint_from", "INTEGER"),
    ("project", "TEXT"),
    ("evidence_ref", "TEXT"),
]:
    if col not in _pcols:
        db.execute(f"ALTER TABLE proposals ADD COLUMN {col} {ddl}")
for tbl in ("decisions", "erasures"):
    _dcols = {r[1] for r in db.execute(f"PRAGMA table_info({tbl})")}
    for col, ddl in [
        ("prev_hash", "TEXT"), ("chain_hash", "TEXT"),
        ("tenant", "TEXT NOT NULL DEFAULT 'default'"),
    ]:
        if col not in _dcols:
            db.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {ddl}")
_icols = {r[1] for r in db.execute("PRAGMA table_info(injections)")}
for col, ddl in [("caller", "TEXT"), ("on_behalf_of", "TEXT")]:
    if col not in _icols:
        db.execute(f"ALTER TABLE injections ADD COLUMN {col} {ddl}")
_ecols = {r[1] for r in db.execute("PRAGMA table_info(erasures)")}
for col, ddl in [
    ("signature", "TEXT"), ("boundary", "TEXT"),
    ("recheck", "TEXT"), ("proof_payload", "TEXT"),
    ("value_hash", "TEXT"),
    ("sensitivity", "TEXT"),
]:
    if col not in _ecols:
        db.execute(f"ALTER TABLE erasures ADD COLUMN {col} {ddl}")
_tcols = {r[1] for r in db.execute("PRAGMA table_info(timestamps)")}
for col, ddl in [
    ("attested_time", "TEXT"), ("serial", "TEXT"), ("verified", "INTEGER"),
    ("path", "TEXT"), ("hash_algo", "TEXT"),
]:
    if col not in _tcols:
        db.execute(f"ALTER TABLE timestamps ADD COLUMN {col} {ddl}")
# v0.19 P0-2 / P1-1: chain payload versioning, approval certificate binding,
# and the Merkle construction recorded with each checkpoint. Existing rows keep
# payload_version 1 and are verified with the pre-v0.19 shapes.
_dcols = {r[1] for r in db.execute("PRAGMA table_info(decisions)")}
# v0.20 P0-3: v3 decisions bind the authority artifact and the run they belong
# to. Older rows keep payload_version 1/2 and are verified with their old shape.
# v0.21 P0-1: execution-intent fields. v4 rows can be linked to a later
# outcome row by intent_id, so a pre-execution record and its outcome are
# both on-chain without adding a ninth chain to verify.
for col, ddl in [("payload_version", "INTEGER NOT NULL DEFAULT 1"), ("principal", "TEXT"),
                 ("authority_ref", "TEXT"), ("authority_basis", "TEXT"), ("run_id", "TEXT"),
                 ("record_phase", "TEXT"), ("intent_id", "INTEGER"),
                 ("action_type", "TEXT"), ("target", "TEXT"), ("policy_decision", "TEXT")]:
    if col not in _dcols:
        db.execute(f"ALTER TABLE decisions ADD COLUMN {col} {ddl}")
# v0.22 P1-2: authorization state before and after an action. Both are JSON
# strings stored verbatim; they are bound into a v5 payload so neither can be
# edited after the fact. Older rows keep v1-v4 shapes.
for col, ddl in [("authorization_before", "TEXT"), ("authorization_after", "TEXT")]:
    if col not in _dcols:
        db.execute(f"ALTER TABLE decisions ADD COLUMN {col} {ddl}")
# v0.22 P1-3: directed cross-domain grants. Stored in the attestations chain
# (kind=federation_grant|federation_revoke) so no extra chain is introduced;
# details carry from/to, direction, scope, validity and revocation facts.
# v0.21 P0-3: an independently verified authority artifact is a separate,
# append-only receipt. It never rewrites the decision it attests.
db.execute(
    "CREATE TABLE IF NOT EXISTS authority_verifications ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, "
    "authority_ref TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, "
    "verified INTEGER NOT NULL, signer_kid TEXT, signer_pubkey TEXT, "
    "reason TEXT, detail TEXT, tenant TEXT NOT NULL DEFAULT 'default', "
    "prev_hash TEXT, chain_hash TEXT)")
for col, ddl in [("prev_hash", "TEXT"), ("chain_hash", "TEXT")]:
    if col not in {r[1] for r in db.execute("PRAGMA table_info(authority_verifications)")}:
        db.execute(f"ALTER TABLE authority_verifications ADD COLUMN {col} {ddl}")

# v0.24: three new append-only chains. They are deliberately separate from
# `decisions`: execution receipts, principal bindings and signed policy
# manifests are evidence artefacts, not decisions, and rewriting a decision
# row to carry them would invalidate historical signatures.
db.execute(
    "CREATE TABLE IF NOT EXISTS execution_receipts ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, receipt_id TEXT NOT NULL, "
    "session TEXT, tool TEXT NOT NULL, action TEXT NOT NULL, principal TEXT, "
    "principal_tier TEXT NOT NULL DEFAULT 'self_asserted', authorization_before TEXT, "
    "authorization_after TEXT, policy_digest TEXT, policy_manifest_digest TEXT, "
    "intent_digest TEXT, payload_digest TEXT NOT NULL, memory_state_before TEXT, "
    "memory_state_after TEXT, config_digest TEXT, witness_quorum TEXT, "
    "human_involvement TEXT NOT NULL DEFAULT 'none', result_code TEXT, decision TEXT, "
    "detail TEXT, canon TEXT NOT NULL, alg TEXT NOT NULL, signer_kid TEXT NOT NULL, "
    "signer_pubkey TEXT NOT NULL, signature TEXT NOT NULL, "
    "prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default')")
db.execute("CREATE UNIQUE INDEX IF NOT EXISTS execution_receipts_id "
           "ON execution_receipts(tenant, receipt_id)")
db.execute(
    "CREATE TABLE IF NOT EXISTS principal_bindings ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, principal TEXT NOT NULL, "
    "tier TEXT NOT NULL, pubkey_hex TEXT, identity_digest TEXT, authority_ref TEXT, "
    "artifact_sha256 TEXT, signature TEXT, confirmed_by TEXT, note TEXT, "
    "status TEXT NOT NULL DEFAULT 'active', tenant TEXT NOT NULL DEFAULT 'default', "
    "prev_hash TEXT, chain_hash TEXT)")
db.execute("CREATE UNIQUE INDEX IF NOT EXISTS principal_bindings_active "
           "ON principal_bindings(tenant, principal, status)")
db.execute(
    "CREATE TABLE IF NOT EXISTS policy_manifests ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, policy_id TEXT NOT NULL, "
    "version TEXT NOT NULL, policy_sha256 TEXT NOT NULL, rules_digest TEXT NOT NULL, "
    "manifest_digest TEXT NOT NULL, signature TEXT NOT NULL, signer_kid TEXT NOT NULL, "
    "signer_pubkey TEXT NOT NULL, canon TEXT NOT NULL, alg TEXT NOT NULL, "
    "status TEXT NOT NULL DEFAULT 'active', tenant TEXT NOT NULL DEFAULT 'default', "
    "prev_hash TEXT, chain_hash TEXT)")
# v0.26: this used to be a UNIQUE index on (tenant, status), which forced
# `policy_manifest_sign` to UPDATE the previous row to 'revoked' - and that
# rewrites a chained row, breaking its own chain hash. "Only one manifest is in
# force" is now derived from order (the newest row), so the constraint is gone;
# the drop is here because existing stores carry the index.
db.execute("DROP INDEX IF EXISTS policy_manifests_active")

# v0.25: serving-side admission, configuration integrity, approval binding,
# outcome receipt and tool-trust grants are separate append-only chains.
db.execute(
    "CREATE TABLE IF NOT EXISTS admission_records ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, admission_id TEXT NOT NULL, "
    "session TEXT, tool TEXT NOT NULL, server TEXT, principal TEXT, caller_agent TEXT, "
    "txn TEXT, caller_ref TEXT, call_digest TEXT NOT NULL, policy_pack_digest TEXT, "
    "config_integrity_digest TEXT, decision TEXT NOT NULL, confirm_seq INTEGER, "
    "reason TEXT, receipt_id TEXT, canon TEXT NOT NULL, alg TEXT NOT NULL, "
    "signer_kid TEXT NOT NULL, signer_pubkey TEXT NOT NULL, signature TEXT NOT NULL, "
    "prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default')")
db.execute("CREATE UNIQUE INDEX IF NOT EXISTS admission_records_id "
           "ON admission_records(tenant, admission_id)")
db.execute(
    "CREATE TABLE IF NOT EXISTS config_integrity_snapshots ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, snapshot_id TEXT NOT NULL, "
    "subject TEXT NOT NULL, config_digest TEXT NOT NULL, files_json TEXT NOT NULL, "
    "normalized TEXT NOT NULL, canon TEXT NOT NULL, alg TEXT NOT NULL, "
    "signer_kid TEXT NOT NULL, signer_pubkey TEXT NOT NULL, signature TEXT NOT NULL, "
    "prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default')")
db.execute("CREATE UNIQUE INDEX IF NOT EXISTS config_integrity_snapshots_id "
           "ON config_integrity_snapshots(tenant, snapshot_id)")
db.execute(
    "CREATE TABLE IF NOT EXISTS approval_bindings ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, binding_id TEXT NOT NULL, "
    "intent_id TEXT, stage TEXT NOT NULL, action_digest TEXT NOT NULL, "
    "display_digest TEXT, approver_id TEXT, decided_via TEXT, decision TEXT NOT NULL, "
    "prior_binding_id TEXT, detail TEXT, canon TEXT NOT NULL, alg TEXT NOT NULL, "
    "signer_kid TEXT NOT NULL, signer_pubkey TEXT NOT NULL, signature TEXT NOT NULL, "
    "prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default')")
db.execute("CREATE UNIQUE INDEX IF NOT EXISTS approval_bindings_id "
           "ON approval_bindings(tenant, binding_id)")
db.execute(
    "CREATE TABLE IF NOT EXISTS outcome_receipts ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, outcome_id TEXT NOT NULL, "
    "admission_id TEXT, call_digest TEXT NOT NULL, outcome_class TEXT NOT NULL, "
    "system_record_digest TEXT, observer_pubkey TEXT, observer_signature TEXT, "
    "observer_verified INTEGER NOT NULL DEFAULT 0, detail TEXT, canon TEXT NOT NULL, "
    "alg TEXT NOT NULL, signer_kid TEXT NOT NULL, signer_pubkey TEXT NOT NULL, "
    "signature TEXT NOT NULL, prev_hash TEXT, chain_hash TEXT, tenant TEXT NOT NULL DEFAULT 'default')")
db.execute("CREATE UNIQUE INDEX IF NOT EXISTS outcome_receipts_id "
           "ON outcome_receipts(tenant, outcome_id)")
db.execute(
    "CREATE TABLE IF NOT EXISTS tool_trust_grants ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, grant_id TEXT NOT NULL, "
    "principal TEXT NOT NULL, agent TEXT NOT NULL, tool TEXT NOT NULL, "
    "max_trust TEXT NOT NULL, delegated_by TEXT, consent_digest TEXT, expires_at TEXT, "
    "status TEXT NOT NULL DEFAULT 'active', detail TEXT, canon TEXT NOT NULL, "
    "alg TEXT NOT NULL, signer_kid TEXT NOT NULL, signer_pubkey TEXT NOT NULL, "
    "signature TEXT NOT NULL, prev_hash TEXT, chain_hash TEXT, "
    "tenant TEXT NOT NULL DEFAULT 'default')")
db.execute("CREATE INDEX IF NOT EXISTS tool_trust_grants_id "
           "ON tool_trust_grants(tenant, grant_id)")
db.execute(
    "CREATE TABLE IF NOT EXISTS commitments ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, commitment_id TEXT NOT NULL, "
    "subject TEXT NOT NULL, field TEXT NOT NULL, commitment TEXT NOT NULL, "
    "salt TEXT NOT NULL, value_text TEXT NOT NULL, receipt_id TEXT, "
    "status TEXT NOT NULL DEFAULT 'active', tenant TEXT NOT NULL DEFAULT 'default')")
db.execute("CREATE UNIQUE INDEX IF NOT EXISTS commitments_id "
           "ON commitments(tenant, commitment_id)")
_acols = {r[1] for r in db.execute("PRAGMA table_info(approvals)")}
for col, ddl in [("payload_version", "INTEGER NOT NULL DEFAULT 1"), ("proposed_by", "TEXT"),
                 ("principal", "TEXT"), ("alg", "TEXT"), ("signer_kid", "TEXT"),
                 ("canon", "TEXT")]:
    if col not in _acols:
        db.execute(f"ALTER TABLE approvals ADD COLUMN {col} {ddl}")
_cpcols = {r[1] for r in db.execute("PRAGMA table_info(checkpoints)")}
for col, ddl in [("merkle", "TEXT")]:
    if col not in _cpcols:
        db.execute(f"ALTER TABLE checkpoints ADD COLUMN {col} {ddl}")
_migration_once("memories_last_accessed_ts",
                "UPDATE memories SET last_accessed=ts WHERE last_accessed IS NULL")
db.commit()


# ---------- v0.5: canonical hashing, signing, audit hash-chain ----------
# v0.19 P0-1: canonicalisation is versioned. mgc1 is the pre-v0.19 scheme
# (sorted keys, no whitespace, ensure_ascii=True). jcs is RFC 8785, which is
# what the one active IETF agent-audit draft (draft-sharif-agent-audit-trail)
# chains over. New rows and new signatures use jcs and say so; old rows keep
# mgc1 and are verified with it. Nothing is re-signed.
CANON_LEGACY = "mgc1"
CANON_JCS = "jcs"
NEW_CANON = CANON_JCS
SIGN_ALG = "Ed25519"
_JCS_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
                "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_JCS_MAX_SAFE_INT = 2 ** 53


def _jcs_string(s):
    out = ['"']
    for ch in s:
        esc = _JCS_ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)



# --- R9 kernel split: extracted tool_* + large helpers -> mg_server_ext_tools.py ---
# Executed in THIS module's globals so every function keeps the same name resolution.
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'mg_server_ext_tools.py'), encoding='utf-8') as _r9_ext_f:
    _r9_ext_src = _r9_ext_f.read()
exec(compile(_r9_ext_src, 'mg_server_ext_tools.py', 'exec'), globals())



def jcs_dumps(obj):
    """RFC 8785 JSON Canonicalization Scheme."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, str):
        return _jcs_string(obj)
    if isinstance(obj, (int, float)):
        return _jcs_number(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_dumps(v) for v in obj) + "]"
    if isinstance(obj, dict):
        # RFC 8785 orders members by UTF-16 code units, not code points.
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(k) + ":" + jcs_dumps(v) for k, v in items) + "}"
    raise TypeError("RFC 8785 canonicalisation does not cover %r" % type(obj).__name__)


def canonical(obj, canon=None):
    """Stable serialization. `canon` selects the scheme; absent means NEW_CANON.

    Callers that recompute a digest over a record written before v0.19 MUST
    pass canon=CANON_LEGACY (or read the record's own `canon` field).
    """
    kind = canon or NEW_CANON
    if kind == CANON_JCS:
        return jcs_dumps(obj)
    if kind == CANON_LEGACY:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    raise ValueError("unknown canonicalisation scheme: %r" % (kind,))




def _signer_kid(pub):
    """RFC 7638 JWK thumbprint for an Ed25519 public key.

    The thumbprint is taken over the JCS form of the required JWK members, so
    any implementation that follows RFC 8785 + RFC 7638 computes the same id.
    """
    import base64
    jwk = {"crv": "Ed25519", "kty": "OKP",
           "x": base64.urlsafe_b64encode(pub).rstrip(b"=").decode("ascii")}
    return base64.urlsafe_b64encode(
        hashlib.sha256(jcs_dumps(jwk).encode("utf-8")).digest()).rstrip(b"=").decode("ascii")




def _active_key():
    """(seed, pub, kid) used for new signatures."""
    ring = _keyring()
    for kid, e in ring.items():
        if e.get("active") and e.get("seed"):
            return e["seed"], e["pub"], kid
    return SIGN_SEED, SIGN_PUB, _signer_kid(SIGN_PUB)


def active_signer_kid():
    # v0.20 P1-2: in delegated mode the kid names the external recorder key.
    # It is declared by the operator, never invented from the local keyring.
    return RECORDER_KID or _active_key()[2]


def _approval_key():
    """(seed, pub, kid) of the separate approval key, or None.

    Same file format as MEMORY_GATE_KEY_PATH: the first 32 bytes are the
    Ed25519 seed. A missing or short file returns None and approvals fall back
    to the store key -- which REQUIRE_DISTINCT_APPROVAL_KEY then refuses rather
    than silently accepting.
    """
    if not APPROVAL_KEY_PATH or not os.path.isfile(APPROVAL_KEY_PATH):
        return None
    try:
        seed = open(APPROVAL_KEY_PATH, "rb").read()[:32]
    except Exception:
        return None
    if len(seed) != 32:
        return None
    pub = ed25519_mini.public_key(seed)
    return seed, pub, _signer_kid(pub)


def approval_signer_kid():
    """kid that decides (signs) an approval right now."""
    ak = _approval_key()
    return ak[2] if ak else active_signer_kid()


def _recorder_sign(body):
    """Ask a separate process to sign a digest. Fail closed on any error."""
    canon = body.get("canon") if isinstance(body, dict) else None
    text = canonical(body, canon or CANON_LEGACY)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    request = json.dumps({"digest": digest, "canon": canon, "body": body}, ensure_ascii=True)
    try:
        proc = subprocess.run(RECORDER_CMD, shell=True, input=request, capture_output=True,
                              text=True, timeout=30)
    except Exception as exc:
        raise ValueError("recorder signing failed: %s" % exc)
    if proc.returncode != 0:
        raise ValueError("recorder exited %d: %s" % (proc.returncode, (proc.stderr or "")[:200]))
    sig = (proc.stdout or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{128}", sig):
        raise ValueError("recorder must return exactly one 64-byte hex signature")
    return sig.lower()


def signed_body(obj):
    """Return a copy of a body carrying the signature metadata.

    Every artefact hashed AND signed must go through this first, so the digest
    and the signature cover the same canon/alg/signer_kid markers.
    """
    body = dict(obj)
    body.setdefault("canon", NEW_CANON)
    body.setdefault("alg", SIGN_ALG)
    body.setdefault("signer_kid", active_signer_kid())
    return body


def sign_payload(obj, seed=None):
    """v0.6: sign canonical proof with Ed25519 (third party verifies with pubkey).

    v0.19: the body must declare its canonicalisation. A body without `canon`
    is refused rather than silently signed with the legacy scheme - a silent
    downgrade is exactly what an auditor would not notice.
    """
    if isinstance(obj, dict) and "canon" not in obj:
        raise ValueError("signed bodies must declare canon; build them with signed_body()")
    # v0.20 P1-2: delegated signing happens in a separate process. The local
    # seed is never used for new signatures once delegation is configured.
    if seed is None:
        if RECORDER_CMD:
            return _recorder_sign(obj)
        seed, _, _ = _active_key()
    canon = obj.get("canon") if isinstance(obj, dict) else None
    return ed25519_mini.sign(canonical(obj, canon or CANON_LEGACY), seed).hex()


def verify_signature(obj, signature, pubkey=None, sig_algo=None):
    """Verify a proof. Ed25519 by default; legacy HMAC-SHA256 still accepted.

    pubkey: optional 32-byte public key (hex or bytes) for third-party verify.
    sig_algo: 'ed25519' (default for new proofs) or 'hmac-sha256' for legacy.
    v0.19: the body's own `canon` selects the serialisation (absent = mgc1),
    and `signer_kid` selects the key from the ring when no pubkey is supplied.
    """
    if not signature:
        return False
    canon = obj.get("canon") if isinstance(obj, dict) else None
    text = canonical(obj, canon or CANON_LEGACY)
    if sig_algo == "hmac-sha256" or (sig_algo is None and len(signature) == 64
                                     and not _looks_like_hex_ed25519(signature)):
        return hmac.compare_digest(
            hmac.new(SIGN_KEY, text.encode("utf-8"), hashlib.sha256).hexdigest(), signature)
    # Ed25519 signature is 128 hex chars; verify against supplied, ring or local key.
    try:
        sig_bytes = bytes.fromhex(signature)
        if pubkey:
            pk = _coerce_pubkey(pubkey)
        else:
            kid = obj.get("signer_kid") if isinstance(obj, dict) else None
            ring = _keyring()
            pk = ring[kid]["pub"] if kid in ring else SIGN_PUB
        return ed25519_mini.verify(sig_bytes, text, pk)
    except Exception:
        return False


def _looks_like_hex_ed25519(signature):
    # legacy HMAC is 64 lowercase hex; Ed25519 signature is 128 hex chars.
    return len(signature) == 128


def _coerce_pubkey(pk):
    if isinstance(pk, bytes):
        return pk
    return bytes.fromhex(pk)


def public_key_digest():
    """Non-secret identifier so verifiers know which key to use."""
    return hashlib.sha256(SIGN_PUB).hexdigest()[:16]


def key_location():
    """v0.9 P0: 'external' when the signing key is outside DATA_DIR.

    Reading the store no longer implies the ability to sign for it.
    """
    return "external" if os.path.dirname(os.path.abspath(KEY_PATH)) != os.path.abspath(DATA_DIR) else "data_dir"


def sensitivity_rank(level):
    """Rank of a sensitivity label; unknown labels fail closed to the highest."""
    return SENSITIVITY_LEVELS.index(level) if level in SENSITIVITY_LEVELS else len(SENSITIVITY_LEVELS) - 1


def sensitivity_max(a, b):
    return a if sensitivity_rank(a) >= sensitivity_rank(b) else b


TAINT_LEVELS = ("untrusted", "trusted", "verified")


def taint_of(row):
    """v0.10: three-level taint derived from provenance and evidence.

    v0.18 P1: a row that inherited untrusted from an ancestor is untrusted.
    Before this, taint was "the row's own taint" - a summary of an untrusted
    row could enter recall as trusted.
    """
    if "taint_inherited" in row.keys() and row["taint_inherited"]:
        return "untrusted"
    ct = row["claim_type"] if "claim_type" in row.keys() else "user_fact"
    ev = row["evidence_verified"] if "evidence_verified" in row.keys() else 0
    if ct == "third_party_claim":
        return "untrusted"
    return "verified" if ev else "trusted"


TAINT_INHERIT_MAX_HOPS = 5


def inherited_taint(derived_from, max_hops=TAINT_INHERIT_MAX_HOPS):
    """v0.18 P1: walk the derivation ancestors for the first untrusted one.

    Sensitivity has inherited upward from parents since v0.9; taint did not, so
    a row built on an untrusted parent could be served as trusted. This is the
    deterministic half of untrusted-path persistence: any untrusted ancestor
    within max_hops makes the child untrusted, and no model judges it. Returns
    (inherited, ancestor_id, depth). A missing or erased ancestor is not
    treated as untrusted - it is reported by the dangling-reference check.
    """
    seen, stack = set(), [(pid, 1) for pid in _derived_ids(derived_from)]
    while stack:
        pid, depth = stack.pop()
        if pid in seen or depth > max_hops:
            continue
        seen.add(pid)
        row = db.execute(
            "SELECT id,claim_type,evidence_verified,derived_from,source,taint_inherited "
            "FROM memories WHERE id=? AND tenant=?", (pid, TENANT)).fetchone()
        if not row:
            continue
        if taint_of(row) == "untrusted" or is_untrusted(row["source"] or ""):
            return True, pid, depth
        for nxt in _derived_ids(row["derived_from"]):
            stack.append((nxt, depth + 1))
    return False, None, 0


# ---------- v0.12: optional field-level vault (stdlib only, no crypto lib) ----------
# Construction: HKDF-SHA256 subkeys, keystream from HMAC-SHA256 in counter mode
# XORed with the plaintext, then encrypt-then-MAC over (tag || nonce || ciphertext).
# This is a PRF-based stream cipher with a MAC - it is NOT AES and NOT FIPS
# validated; that distinction is reported, never glossed over.
VAULT_KEY_PATH = os.environ.get("MEMORY_GATE_VAULT_KEY", "")
VAULT_ALGO = ("per-record DEK (hmac-sha256-ctr + encrypt-then-mac) wrapped by a master key; "
              "not AES, not FIPS-validated")
VAULT_PREFIX = "mgv2:"
VAULT_PREFIX_V1 = "mgv1:"
SHRED_PREFIX = "mgv2s:"
# v0.13: the witness pin must live outside the publish tree; if both sit in the
# same trust domain, an attacker rewrites the log and the pin together.
WITNESS_DIR = os.environ.get("MEMORY_GATE_WITNESS_DIR", "") or os.path.join(
    os.path.dirname(os.path.abspath(DATA_DIR)), "witness")
LOG_ID = os.environ.get("MEMORY_GATE_LOG_ID", "ai-memory-gate/anchor-log/v1")
# v0.20 P1-1: a witness receipt is not a timestamp. A timestamp says a digest
# existed at a time; a countersign says another party saw that digest. They are
# stored under different kinds and never promoted into each other.
RECORDER_CMD = (os.environ.get("MEMORY_GATE_RECORDER_CMD", "") or "").strip()
RECORDER_KID = (os.environ.get("MEMORY_GATE_RECORDER_KID", "") or "").strip()
WITNESS_RECEIPT_PATH = os.environ.get("MEMORY_GATE_WITNESS_RECEIPTS", "") or os.path.join(
    WITNESS_DIR, "receipts-%s.jsonl" % hashlib.sha256(LOG_ID.encode("utf-8")).hexdigest()[:12])
# v0.21 P0-2: witness public keys must be pinned out of band. Keys shipped
# inside a receipt are never trusted — that would let a forger endorse itself.
WITNESS_PIN_PATH = os.environ.get("MEMORY_GATE_WITNESS_PINS", "") or os.path.join(
    WITNESS_DIR, "pinned-keys-%s.json" % hashlib.sha256(LOG_ID.encode("utf-8")).hexdigest()[:12])


def _vault_master():
    """32-byte master key from an external file; None means vault is off."""
    if not VAULT_KEY_PATH or not os.path.isfile(VAULT_KEY_PATH):
        return None
    raw = open(VAULT_KEY_PATH, "rb").read().strip()
    try:
        key = bytes.fromhex(raw.decode("ascii")) if len(raw) == 64 else raw
    except Exception:
        key = raw
    return key if len(key) == 32 else None


def vault_enabled():
    return _vault_master() is not None


def vault_key_id():
    """Short fingerprint of the master key, so a wrong key is named not guessed."""
    master = _vault_master()
    if master is None:
        return ""
    return hmac.new(master, b"mg-vault-id", hashlib.sha256).hexdigest()[:16]


def vault_stored_key_id():
    row = db.execute("SELECT v FROM vault_meta WHERE k='key_id'").fetchone()
    return row["v"] if row else ""


def vault_key_matches():
    """True when the key in use is the one this store was sealed with."""
    stored = vault_stored_key_id()
    return (not stored) or stored == vault_key_id()


def vault_key_location():
    if not VAULT_KEY_PATH:
        return "off"
    return ("external" if os.path.dirname(os.path.abspath(VAULT_KEY_PATH)) != os.path.abspath(DATA_DIR)
            else "data_dir")


def _hkdf(master, info, n=32):
    prk = hmac.new(master, b"mg-vault-v1", hashlib.sha256).digest()
    out, prev, i = b"", b"", 1
    while len(out) < n:
        prev = hmac.new(prk, prev + info + bytes([i]), hashlib.sha256).digest()
        out += prev
        i += 1
    return out[:n]


def _keystream(key, nonce, size):
    out, ctr = b"", 0
    while len(out) < size:
        out += hmac.new(key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
        ctr += 1
    return out[:size]


def _wrap_key():
    """Master-derived wrapping key. Cached per process; never stored."""
    master = _vault_master()
    if master is None:
        raise ValueError("vault key unavailable")
    return _hkdf(master, b"wrap")


def vault_seal(plain):
    """v0.13: per-record DEK, wrapped under the master key.

    Row layout: mgv2: b64(wnonce16 || wrapped_dek32 || nonce16 || ct || tag32)
    Each row carries its own content key, so destroying the wrapped copy in one
    row renders exactly that row unreadable and nothing else.
    """
    master = _vault_master()
    if master is None:
        raise ValueError("vault key unavailable")
    kid = vault_key_id()
    if not vault_stored_key_id():
        db.execute("INSERT OR REPLACE INTO vault_meta(k,v) VALUES('key_id',?)", (kid,))
    elif vault_stored_key_id() != kid:
        raise ValueError("vault key mismatch")
    import base64
    import secrets
    pt = (plain or "").encode("utf-8")
    wnonce = secrets.token_bytes(16)
    dek = secrets.token_bytes(32)
    wrapped = bytes(a ^ b for a, b in zip(dek, _keystream(_wrap_key(), wnonce, 32)))
    nonce = secrets.token_bytes(16)
    ks = _keystream(dek, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    tag = hmac.new(_hkdf(dek, b"mac"), VAULT_PREFIX.encode() + nonce + ct,
                   hashlib.sha256).digest()
    blob = wnonce + wrapped + nonce + ct + tag
    return VAULT_PREFIX + base64.b64encode(blob).decode("ascii")


def _vault_open_v1(armored):
    """v0.12 single-key format, kept readable so old rows survive the upgrade."""
    master = _vault_master()
    import base64
    blob = base64.b64decode(armored[len(VAULT_PREFIX_V1):].encode("ascii"))
    nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    enc, mac = _hkdf(master, b"enc"), _hkdf(master, b"mac")
    want = hmac.new(mac, VAULT_PREFIX_V1.encode() + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(want, tag):
        raise ValueError("vault tag mismatch")
    ks = _keystream(enc, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, ks)).decode("utf-8")


def vault_open(armored):
    master = _vault_master()
    if master is None:
        raise ValueError("vault key unavailable")
    import base64
    if (armored or "").startswith(SHRED_PREFIX):
        raise ValueError("E_SHREDDED: the content key of this row was destroyed")
    if (armored or "").startswith(VAULT_PREFIX_V1):
        return _vault_open_v1(armored)
    raw = armored[len(VAULT_PREFIX):]
    blob = base64.b64decode(raw.encode("ascii"))
    wnonce, wrapped = blob[:16], blob[16:48]
    nonce, ct, tag = blob[48:64], blob[64:-32], blob[-32:]
    dek = bytes(a ^ b for a, b in zip(wrapped, _keystream(_wrap_key(), wnonce, 32)))
    want = hmac.new(_hkdf(dek, b"mac"), VAULT_PREFIX.encode() + nonce + ct,
                    hashlib.sha256).digest()
    if not hmac.compare_digest(want, tag):
        raise ValueError("vault tag mismatch")
    return bytes(a ^ b for a, b in zip(ct, _keystream(dek, nonce, len(ct)))).decode("utf-8")


def vault_shred_armor(armored):
    """Crypto-shredding: drop the wrapped DEK, keep the ciphertext.

    Returns (new_blob, ok). The remaining nonce+ciphertext is provably still on
    disk and provably undecryptable, which is the difference between
    cryptographic erasure and access-control erasure.
    """
    import base64
    if not (armored or "").startswith(VAULT_PREFIX):
        return "", False
    blob = base64.b64decode(armored[len(VAULT_PREFIX):].encode("ascii"))
    nonce, ct = blob[48:64], blob[64:-32]
    return SHRED_PREFIX + base64.b64encode(nonce + ct).decode("ascii"), True


def blind_token(token):
    master = _vault_master()
    if master is None:
        return ""
    return hmac.new(_hkdf(master, b"idx"), token.lower().encode("utf-8"),
                    hashlib.sha256).hexdigest()[:32]


def blind_tokens(text):
    words = re.findall(r"[\w\u4e00-\u9fff]+", text or "", re.UNICODE)
    return sorted({blind_token(w) for w in words if len(w) >= 3 and blind_token(w)})


GRAM_RUN = re.compile(r"[\w\u4e00-\u9fff]+", re.UNICODE)


def text_grams(text):
    """2-character grams over every word run, lowercased, deduplicated.

    Why bigrams rather than a tokenizer: FTS5's trigram tokenizer drops any
    token shorter than three characters, and a two-character Chinese word is a
    word. Bigrams are the smallest unit that keeps it findable without scanning.
    Latin words get the same treatment, which is why a two-letter query also
    works through this index.
    """
    out = set()
    for run in GRAM_RUN.findall((text or "").lower()):
        for i in range(len(run) - 1):
            out.add(run[i:i + 2])
    return out


def reindex_grams(memory_id, target, content):
    """Replace one row's grams. Idempotent; called wherever the FTS row is set.

    A sealed row must have no grams: grams are derived from plaintext, and an
    index of the plaintext of a sealed row would defeat the seal.
    """
    db.execute("DELETE FROM memory_grams WHERE memory_id=? AND tenant=?", (memory_id, TENANT))
    grams = text_grams(content) | text_grams(target)
    for gram in sorted(grams):
        db.execute("INSERT INTO memory_grams(memory_id,gram,tenant) VALUES(?,?,?)",
                   (memory_id, gram, TENANT))
    return len(grams)


def drop_grams(memory_id):
    db.execute("DELETE FROM memory_grams WHERE memory_id=? AND tenant=?", (memory_id, TENANT))


def mem_plain(row):
    """Plaintext for a stored row; None when an armored row cannot be opened."""
    c = row["content"] if "content" in row.keys() else ""
    if "enc" in row.keys() and row["enc"]:
        try:
            return vault_open(c)
        except Exception:
            return None
    return c


def prop_plain(row):
    """Plaintext of a proposal row; None when armored and unopenable."""
    c = row["content"] if "content" in row.keys() else ""
    if "enc" in row.keys() and row["enc"]:
        try:
            return vault_open(c)
        except Exception:
            return None
    return c


def query_plain(text):
    """Injection queries are sealed in vault mode; None when unopenable."""
    if text and str(text).startswith((VAULT_PREFIX, VAULT_PREFIX_V1, SHRED_PREFIX)):
        try:
            return vault_open(text)
        except Exception:
            return None
    return text


# v0.34 P0: hybrid recall is opt-in and lives in a separate module, so the
# resident process keeps its zero-dependency import set and the v0.32 recall
# behaviour stays byte-identical unless an operator asks for the sidecar.
HYBRID_RECALL = (os.environ.get("MEMORY_GATE_HYBRID", "") or "").strip().lower() in (
    "1", "true", "yes")
_SIDECAR = None
HYBRID_NOTE = []


def retrieval_sidecar():
    """Import the sidecar on first use; never at module load."""
    global _SIDECAR
    if _SIDECAR is None:
        try:
            here = os.path.dirname(os.path.abspath(__file__))
            if here not in sys.path:
                sys.path.insert(0, here)
            import retrieval_sidecar as _mod
            _SIDECAR = _mod
        except Exception as exc:
            _SIDECAR = False
            HYBRID_NOTE.append("%s: %s" % (type(exc).__name__, str(exc)[:160]))
    return _SIDECAR or None

SCOPE_PREFIXES = ("team", "project")
SCOPE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,48}$")


def scope_of(target):
    """v0.34 P2: parse team:<id>/project:<id>/<path> into a scope.

    Two levels only: policy already matches a path prefix, and a third level
    would buy nothing a longer path does not. Scope is a *label* the policy
    engine can match - the tenant stays the hard boundary.
    """
    parts = (target or "").replace("\\", "/").strip().strip("/").split("/")
    out = {"team": None, "project": None, "path": parts}
    for seg in parts:
        head, sep, tail = seg.partition(":")
        if not sep or head not in SCOPE_PREFIXES:
            break
        out[head] = tail
    out["scope"] = "/".join("%s:%s" % (k, out[k]) for k in ("team", "project") if out[k])
    return out


def scope_problem(target):
    """v0.34 P2: a scope prefix that cannot be enforced is refused, not guessed.

    `team:/x` and `team:alpha beta/x` parse to a namespace no rule can match, so
    the row silently falls outside every team rule - and an enforcement hole looks
    exactly like correct storage. Empty or non-conforming ids are therefore an
    error at write time, not a curiosity to report later.
    """
    for seg in (target or "").replace("\\", "/").strip("/").split("/"):
        head, sep, tail = seg.partition(":")
        if sep and head in SCOPE_PREFIXES and not SCOPE_ID_RE.match(tail or ""):
            return ("E_SCOPE_MALFORMED: '%s:' needs an id matching "
                    "[A-Za-z0-9][A-Za-z0-9._-]* (got %r); an unparseable scope is "
                    "outside every team rule" % (head, tail))
    return None




def attribution_map():
    """v0.34 P2: optional kid -> IdP subject mapping. Data, never proof."""
    path = ((os.environ.get("MEMORY_GATE_IDENTITY_MAP", "") or "").strip()
            or os.path.join(DATA_DIR, "identity_map.json"))
    try:
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                inner = data.get("agents")
                return (inner if isinstance(inner, dict) else data), path, None
    except Exception as exc:
        return {}, path, "%s: %s" % (type(exc).__name__, str(exc)[:160])
    return {}, path, None




# ---------- v0.35 P4-B: attribution gate for sensitive writes ----------
SENSITIVE_WRITE_PREFIXES = ("policy/", "governance/", "model/", "skill/",
                            "agent/", "approval/", "system/", "role/")


def attribution_of(kid):
    """(state, subject) for one kid: attributed | unattributed | mismatch.

    Same rule as the status report, factored out so the write path and the
    report cannot drift apart: one function answers both.
    """
    agents, _ = _identity_config()
    entry = (agents or {}).get(kid)
    if not isinstance(entry, dict):
        return "unattributed", None
    mapping, _path, _err = attribution_map()
    mp = mapping.get(kid) if isinstance(mapping, dict) else None
    if not isinstance(mp, dict):
        return "unattributed", None
    mapped = str(mp.get("pub_hex") or "")
    if mapped and mapped != str(entry.get("pub_hex") or ""):
        return "mismatch", None
    return "attributed", mp.get("subject")


def is_sensitive_target(target, a=None):
    if isinstance(a, dict) and a.get("sensitive") is True:
        return True
    t = str(target or "").replace("\\", "/").lstrip("/").lower()
    return any(t.startswith(p) for p in SENSITIVE_WRITE_PREFIXES)




def namespace_of(target):
    t = (target or "").replace("\\", "/").lstrip("/")
    return t.split("/")[0] if "/" in t else "root"


# ---------- v0.24: signed policy manifest and principal tier lookup ----------
def _rules_digest(policy=None):
    p = policy if isinstance(policy, dict) else POLICY
    return hashlib.sha256(canonical(p.get("rules", []) or [], NEW_CANON).encode("utf-8")).hexdigest()


def _policy_manifest_body(policy_id, version, policy_sha256, rules_digest):
    return signed_body({
        "kind": "policy_manifest", "ts": now(), "policy_id": policy_id,
        "version": version, "policy_sha256": policy_sha256,
        "rules_digest": rules_digest, "canon": NEW_CANON, "alg": SIGN_ALG,
        "signer_kid": active_signer_kid(), "signer_pubkey": _active_key()[1].hex(),
    })


def _active_policy_manifest():
    row = db.execute(
        "SELECT * FROM policy_manifests WHERE tenant=? AND status='active' "
        "ORDER BY id DESC LIMIT 1", (TENANT,)).fetchone()
    if not row:
        return None, "E_NO_POLICY_MANIFEST: no active signed policy manifest"
    body = {"kind": "policy_manifest", "ts": row["ts"],
            "policy_id": row["policy_id"],
            "version": row["version"], "policy_sha256": row["policy_sha256"],
            "rules_digest": row["rules_digest"], "canon": row["canon"],
            "alg": row["alg"], "signer_kid": row["signer_kid"],
            "signer_pubkey": row["signer_pubkey"]}
    if not verify_signature(body, row["signature"], row["signer_pubkey"]):
        return None, "E_POLICY_MANIFEST_SIGNATURE: active manifest signature failed"
    if row["manifest_digest"] != hashlib.sha256(canonical(body, row["canon"]).encode("utf-8")).hexdigest():
        return None, "E_POLICY_MANIFEST_DIGEST: manifest digest mismatch"
    return row, ""


def _policy_manifest_status():
    row, why = _active_policy_manifest()
    if not row:
        return {"valid": False, "required": REQUIRE_POLICY_MANIFEST, "reason": why,
                "active": None}
    policy_sha = POLICY_SHA256 or hashlib.sha256(
        canonical(POLICY, CANON_LEGACY).encode("utf-8")).hexdigest()
    ok = hmac.compare_digest(policy_sha, row["policy_sha256"])
    return {"valid": ok, "required": REQUIRE_POLICY_MANIFEST,
            "reason": "" if ok else "E_POLICY_DRIFT: policy bytes differ from signed manifest",
            "active": {"policy_id": row["policy_id"], "version": row["version"],
                       "policy_sha256": row["policy_sha256"],
                       "manifest_digest": row["manifest_digest"],
                       "signer_kid": row["signer_kid"]}}


def principal_tier(principal):
    """Return the strongest active binding tier for a principal.

    An absent binding is self_asserted: that is a statement about the evidence,
    not a claim that the caller is anonymous. No identity is inferred here.
    """
    name = (principal or "").strip()
    if not name:
        return "self_asserted"
    row = db.execute(
        "SELECT tier FROM principal_bindings WHERE tenant=? AND principal=? AND status='active' "
        "ORDER BY CASE tier WHEN 'federated_paired' THEN 4 WHEN 'externally_verified' THEN 3 "
        "WHEN 'locally_bound' THEN 2 ELSE 1 END DESC LIMIT 1", (TENANT, name)).fetchone()
    return row["tier"] if row else "self_asserted"


def _tier_rank(tier):
    try:
        return PRINCIPAL_TIERS.index(tier)
    except ValueError:
        return -1


def _min_tier_for(target, mode):
    ns = namespace_of(target)
    conf = (POLICY.get("namespaces") or {}).get(ns) or {}
    value = conf.get("min_principal_tier") or POLICY.get("min_principal_tier")
    value = str(value or "").strip().lower()
    return value if value in PRINCIPAL_TIERS else ""


# ---------- v0.10: policy as code (reviewed in git, not in env vars) ----------


def maybe_reload_policy():
    """v0.15: a tightened disposition must take effect without a restart.

    An operator who edits `dispositions` from redact to block expects the gate to
    block on the next write, not after the next restart. Reload is keyed on the
    file's content hash, not its mtime: two edits inside one filesystem tick have
    the same mtime, and a stale policy that keeps redacting after it was set to
    block is exactly the failure this must not have.
    """
    global POLICY_FILE_SHA, POLICY_MANIFEST_SHA
    try:
        raw = open(POLICY_PATH, "rb").read() if os.path.isfile(POLICY_PATH) else b""
    except OSError:
        raw = b""
    sha = hashlib.sha256(raw).hexdigest() if raw else ""
    manifest, _ = _active_policy_manifest()
    msha = manifest["manifest_digest"] if manifest else ""
    if sha != POLICY_FILE_SHA or msha != POLICY_MANIFEST_SHA:
        load_policy()


def policy_rule_for(agent, target, mode):
    for rule in POLICY.get("rules", []) or []:
        who = rule.get("agent", "*")
        if who not in ("*", agent):
            continue
        for pat in rule.get(mode) or []:
            if fnmatch(target, pat):
                return rule
    return None


def policy_allows(agent, target, mode):
    """Return (allowed, reason). Namespace deny wins over any rule."""
    ns = namespace_of(target)
    ns_conf = (POLICY.get("namespaces") or {}).get(ns) or {}
    if mode == "write" and str(ns_conf.get("write", "")).lower() == "deny":
        return False, "E_POLICY_DENY: namespace '%s' is write-denied by policy" % ns
    if policy_rule_for(agent, target, mode):
        return True, ""
    if str(POLICY.get("default", "allow")).lower() == "deny":
        return False, "E_POLICY_DENY: no %s rule for agent '%s' on '%s'" % (mode, agent, target)
    return True, ""


def principal_policy_allows(principal, target, mode):
    """v0.24: optional minimum identity tier. Default off for compatibility."""
    minimum = _min_tier_for(target, mode)
    if not minimum:
        return True, ""
    actual = principal_tier(principal)
    if _tier_rank(actual) < _tier_rank(minimum):
        return False, ("E_PRINCIPAL_TIER: '%s' has tier '%s', policy requires at least '%s'"
                       % ((principal or "anonymous"), actual, minimum))
    return True, ""


def policy_clearance(agent, target):
    """v0.11 P1: clearance an agent holds for a target, "" when unrestricted.

    Classification without clearance is a label nobody is checked against; this
    makes `sensitivity` an enforced ceiling on reads, not just a tag on writes.
    """
    rule = policy_rule_for(agent, target, "read")
    level = str((rule or {}).get("clearance", "")).lower()
    return level if level in SENSITIVITY_LEVELS else ""


def namespace_sensitivity_floor(target):
    ns = namespace_of(target)
    conf = (POLICY.get("namespaces") or {}).get(ns) or {}
    floor = str(conf.get("sensitivity_floor", "")).lower()
    return floor if floor in SENSITIVITY_LEVELS else ""


load_policy()


def state_digest_of(tenant):
    """v0.6: digest of tenant state that a proposal's diff depends on.

    Captures the set of live memory ids and their content hashes. If any
    memory moves between propose and commit, approve detects E_STATE_DRIFT.
    """
    _cached = _fixed_get("state_digest")
    if _cached is not None:
        return _cached
    rows = db.execute(
        "SELECT id,content,target,deleted_at FROM memories WHERE tenant=? ORDER BY id", (tenant,)).fetchall()
    payload = [{"id": r["id"], "hash": hashlib.sha256(
        (r["target"] + "|" + r["content"]).encode("utf-8")).hexdigest(),
        "live": r["deleted_at"] is None} for r in rows]
    # v0.19: this is an internal drift guard, not an externally verifiable
    # artefact, so it stays on mgc1. Changing it would invalidate every pending
    # proposal's state_digest for no audit benefit.
    digest = hashlib.sha256(canonical(payload, CANON_LEGACY).encode("utf-8")).hexdigest()
    _fixed_put("state_digest", digest)
    return digest


# ---------- v0.7: value-level tombstone, evidence binding, bitemporal ----------
def value_hash(content):
    """Normalized content fingerprint for value-level erasure tombstones.

    Normalization collapses case and whitespace so re-extracted copies of the
    same fact cannot re-enter by changing trivial formatting.
    """
    norm = re.sub(r"\s+", " ", (content or "").strip()).lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def erased_value_hashes():
    """v0.7: value hashes of hard-erased facts, tenant-scoped."""
    return {r[0] for r in db.execute(
        "SELECT DISTINCT value_hash FROM erasures WHERE value_hash IS NOT NULL AND mode='hard' AND tenant=?",
        (TENANT,))}






RECALL_STATES = ("ACTIVE", "UNVERIFIED", "STALE", "DISPUTED", "SUPERSEDED")
# Two of five admitted by default: verified current facts and unverified but
# current facts (returned with their state so the caller can weigh them).
# Stale, disputed and superseded memories stay out unless explicitly requested.
RECALL_DEFAULT_STATES = ("ACTIVE", "UNVERIFIED")


def disputed_targets(tenant):
    """Targets holding a contradiction pair among live memories (health-check logic)."""
    _cached = _fixed_get("disputed")
    if _cached is not None:
        return set(_cached)
    buckets = {}
    for m in db.execute("SELECT id,target,content FROM memories WHERE tenant=?", (tenant,)):
        buckets.setdefault(m["target"], []).append(m["content"])
    pairs = [("always", "never"), ("must", "forbid"), ("enable", "disable")]
    out = set()
    for tgt, contents in buckets.items():
        if len(contents) < 2:
            continue
        texts = " ".join(c.lower() for c in contents)
        if any(pos in texts and neg in texts for pos, neg in pairs):
            out.add(tgt)
    _fixed_put("disputed", sorted(out))
    return out


def recall_state(row, disputed, today=None):
    """v0.8: five-value recall state. Order matters; first match wins."""
    today = today or datetime.now(timezone.utc)
    if row["valid_to"]:
        return "SUPERSEDED"
    # v0.11 P0: an open challenge outranks derived dispute detection. A
    # reinstated challenge is closed only when reinstatement came after it.
    chall = row["challenged_at"] if "challenged_at" in row.keys() else None
    reinst = row["reinstated_at"] if "reinstated_at" in row.keys() else None
    if chall and not (reinst and str(reinst) >= str(chall)):
        return "DISPUTED"
    if row["target"] in disputed:
        return "DISPUTED"
    try:
        if (today - parse_ts(row["last_accessed"])).days >= COLD_DAYS:
            return "STALE"
    except Exception:
        pass
    if row["evidence_verified"]:
        return "ACTIVE"
    return "UNVERIFIED"


COMPLIANCE_CONTROL_MAP = {
    "write_gate": [
        {"framework": "NIST AI RMF", "control": "GOVERN-1.1 / MAP-2.3",
         "note": "human-approved write; provenance recorded"},
        {"framework": "ISO/IEC 42001", "control": "A.7.2 / A.8.2",
         "note": "data governance and documented authorization"},
        {"framework": "EU AI Act", "control": "Art. 12 / Art. 14",
         "note": "record-keeping and human oversight"},
    ],
    "erasure": [
        {"framework": "NIST AI RMF", "control": "MANAGE-2.2",
         "note": "controlled withdrawal of data"},
        {"framework": "ISO/IEC 42001", "control": "A.7.8",
         "note": "erasure and retention handling"},
        {"framework": "EU AI Act", "control": "Art. 17",
         "note": "data governance; supports erasure obligations"},
    ],
    "recall": [
        {"framework": "NIST AI RMF", "control": "MAP-2.1 / MEASURE-2.7",
         "note": "provenance and accounting of information use"},
        {"framework": "ISO/IEC 42001", "control": "A.10.1",
         "note": "monitoring and use logging"},
        {"framework": "EU AI Act", "control": "Art. 12",
         "note": "automatic event logging"},
    ],
    # v0.19 P2-3: the mappings that appeared after this map was first written.
    "memory_poisoning": [
        {"framework": "OWASP Top 10 for Agentic Applications (2026)",
         "control": "ASI06 Memory & Context Poisoning",
         "note": "write gate, provenance typing, quarantine and taint inheritance; the "
                 "gate reduces what lands, it does not detect semantic poisoning"},
    ],
    "memory_lifecycle_cn": [
        {"framework": "中国《智能体个人信息保护倡议》", "control": "第六条",
         "note": "memory must be viewable, modifiable and deletable by topic or scenario; "
                 "deletion or anonymisation after cancellation or withdrawal"},
        {"framework": "AIIA《智能体长程任务安全要求与评估方法》(2026-09-04)",
         "control": "记忆条目可追溯 / 会话隔离 / 记忆删除 / 防跨会话污染",
         "note": "graded by autonomy and by how long memory persists"},
        {"framework": "《智能体规范应用与创新发展实施意见》(2026-05)",
         "control": "规则内嵌 / 行为围栏 / 可验证可追溯",
         "note": "indicative alignment only"},
    ],
    "not_covered": [
        {"requirement": "删除或匿名化必须覆盖备份、日志、记忆向量、推理缓存及第三方留存副本"
                        "（中国《智能体个人信息保护倡议》第六条）",
         "status": "NOT SATISFIED",
         "note": "this gate covers its own store only; backups, OS snapshots, synced copies "
                 "and any replica outside the data directory are out of scope, and the erasure "
                 "proof says so"},
        {"requirement": "EU AI Act high-risk obligations",
         "status": "DATE CORRECTED",
         "note": "Regulation (EU) 2026/1744 (in force 2026-07-27) staged the high-risk "
                 "application dates to 2027-12-02 for most systems and 2028-08-02 for AI built "
                 "into regulated products; Article 73 incident reporting is outside that "
                 "postponement. The Art. 12 / Art. 14 mapping above is indicative either way."},
        {"requirement": "IETF agent audit trail",
         "status": "ALIGNED, NOT CONFORMANT",
         "note": "draft-sharif-agent-audit-trail is an individual Internet-Draft with no formal "
                 "standing; audit_export uses its field names and records which mandatory "
                 "fields this store does not have"},
    ],
}


def _chain_order_col(tbl):
    """v0.33: chained tables normally use `id`; memory_changes uses `seq`.

    Deriving the ordering column from the schema keeps every pre-existing chain
    byte-identical while allowing a chained table whose primary key is named
    differently. Cached because PRAGMA is not free inside a write transaction.
    """
    global _CHAIN_ORDER_CACHE
    if tbl not in _CHAIN_ORDER_CACHE:
        cols = {r[1] for r in db.execute("PRAGMA table_info(%s)" % tbl)}
        _CHAIN_ORDER_CACHE[tbl] = "id" if "id" in cols else ("seq" if "seq" in cols else "rowid")
    return _CHAIN_ORDER_CACHE[tbl]


_CHAIN_ORDER_CACHE = {}


def chain_head(tbl):
    """P2: last chain_hash value for a table (genesis = 64 zeros).

    Rows written before the table was chained carry no chain_hash. chain_verify
    steps over them without advancing the link, so the head must step over them
    too: taking the newest row unconditionally would fall back to genesis
    whenever the newest row happens to be unchained, and the next append would
    be reported as a break that never happened.
    """
    row = db.execute(
        f"SELECT chain_hash FROM {tbl} WHERE chain_hash IS NOT NULL AND chain_hash <> '' "
        f"ORDER BY {_chain_order_col(tbl)} DESC LIMIT 1").fetchone()
    return (row["chain_hash"] if row and row["chain_hash"] else "0" * 64)


def chain_next(tbl, payload_obj, canon=None):
    """Compute (prev_hash, chain_hash) for a new row; payload excludes the hashes.

    v0.18 P0: reading the head and inserting the row must not be two autocommit
    statements. Two servers that read the same head both append with the same
    prev_hash, and chain_verify then reports tampering that never happened - or
    a real rewrite hides behind a fork. Take the write lock before the read
    unless the caller already holds a write transaction (any uncommitted DML
    does, because a deferred transaction that has written holds RESERVED); the
    caller's commit releases it. Verified: three servers appending 45 rows
    concurrently broke the chain before this, and leave it intact after.

    v0.19 P0-1: new rows are hashed over RFC 8785 JCS and carry their scheme in
    the hashed payload, so a verifier never has to guess. Rows written before
    v0.19 have no canon key and are verified with mgc1.
    """
    canon = canon or NEW_CANON
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    prev = chain_head(tbl)
    body = payload_obj if canon == CANON_LEGACY else dict(payload_obj, canon=canon)
    ch = hashlib.sha256((prev + canonical(body, canon)).encode("utf-8")).hexdigest()
    return prev, ch


def chain_candidates(base_payload):
    """The two self-describing shapes a stored row can hash to.

    v1: the payload as rebuilt from columns, serialised with mgc1.
    v2: the same payload plus its canon marker, serialised with JCS.
    Exactly one can match a stored chain_hash (the dicts differ, so the
    serialisations differ), which is why verification does not need a canon
    column on every audit table.
    """
    return ((base_payload, CANON_LEGACY), (dict(base_payload, canon=CANON_JCS), CANON_JCS))


def chain_row_canon(base_payload, prev_hash, stored_hash):
    """Return the canon a row verifies under, or None when it does not verify."""
    for body, canon in chain_candidates(base_payload):
        recomputed = hashlib.sha256((prev_hash + canonical(body, canon)).encode("utf-8")).hexdigest()
        if hmac.compare_digest(recomputed, stored_hash or ""):
            return canon
    return None


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def now_precise():
    """v0.7: microsecond valid-time so same-second corrections remain ordered."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def parse_ts(s):
    try:
        return datetime.fromisoformat(s)
    except Exception:
        return datetime.now(timezone.utc)


def is_protected(target):
    t = (target or "").lower().replace("\\", "/")
    return any(t == p or t.endswith("/" + p) for p in PROTECTED)


def is_suspicious(content):
    return any(p.search(content or "") for p in INJECTION_PATTERNS)


def screen_variants(text):
    """v0.9.1: normalized views of the same text, for the sensitive screen only.

    Four cheap bypasses are closed here: fullwidth/typographic forms (NFKC),
    zero-width characters inside key names, digit groups split by spaces or
    hyphens, and Cyrillic/Greek letters that make a key name look like a word.
    This is still a literal screen - it does not decode base64 or interpret
    meaning, so an encoded or paraphrased secret still gets through.
    """
    t = unicodedata.normalize("NFKC", text or "")
    t = "".join(ch for ch in t if ch not in ZERO_WIDTH)
    folded = t.translate(CONFUSABLES)
    joined = re.sub(r"(?<=\d)[\s\-–—](?=\d)", "", t)
    joined_folded = joined.translate(CONFUSABLES)
    return [t, folded, joined, joined_folded]


def scan_sensitive(content):
    views = screen_variants(content)
    return [name for name, pat in SENSITIVE_PATTERNS if any(pat.search(v) for v in views)]


def is_untrusted(source):
    s = (source or "").lower()
    return any(m in s for m in UNTRUSTED_MARKERS)


# ---------- v0.15: graded intake, atomicity, per-agent trust ----------

def disposition_for(kind):
    """Configured disposition for one detector class; unknown values block.

    Policy.json may carry `"dispositions": {"secrets": "redact", ...}`. Anything
    unreadable falls back to the safe default rather than to `allow`: a typo in
    the policy file must not silently open the gate.
    """
    conf = POLICY.get("dispositions") if isinstance(POLICY, dict) else None
    conf = conf if isinstance(conf, dict) else {}
    val = str(conf.get(kind, DEFAULT_DISPOSITIONS.get(kind, "block"))).lower()
    if val not in DISPOSITIONS and val != "flag" and val != "acknowledge":
        return DEFAULT_DISPOSITIONS.get(kind, "block")
    return val


def redact_sensitive(text):
    """Replace every match of the known secret patterns with a typed marker.

    This is span-level masking of the patterns the screen already recognises; it
    inherits the screen's limits (encodings and paraphrase pass through), so a
    redacted row is *less* dangerous, not provably safe. Returns (text, kinds).
    """
    out, kinds = text, []
    for name, pat in SENSITIVE_PATTERNS:
        if pat.search(out):
            kinds.append(name)
            out = pat.sub("[REDACTED:%s]" % name, out)
    return out, kinds


ATOMIC_MARKERS = ("# ", "## ", "- ", "* ", "1. ", "2. ", "3. ")


def content_is_atomic(content):
    """(ok, reason). One claim per memory: no headings, bullets, or paragraphs."""
    text = (content or "").strip()
    if len(text) > ATOMIC_CHAR_LIMIT:
        return False, "%d characters exceeds the %d-character ceiling" % (len(text), ATOMIC_CHAR_LIMIT)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) > 1:
        listed = [ln[:24] for ln in lines if ln.startswith(ATOMIC_MARKERS)]
        if listed:
            return False, "looks like a list or a session log (%s)" % ", ".join(listed[:3])
        return False, "spans %d lines; one claim per memory" % len(lines)
    return True, ""


def size_anomaly(content):
    """Flag-only signal: content far larger than this store's median row.

    Median, not mean: one outlier must not inflate the baseline it is compared
    against, which is exactly the mistake a mean would make here.
    """
    row = db.execute("SELECT COUNT(*) AS n FROM memories WHERE tenant=? AND deleted_at IS NULL AND enc=0",
                     (TENANT,)).fetchone()
    if not row or not row["n"] or row["n"] < 3:
        return False, None
    lengths = [r[0] for r in db.execute(
        "SELECT LENGTH(content) FROM memories WHERE tenant=? AND deleted_at IS NULL "
        "AND enc=0 ORDER BY LENGTH(content)", (TENANT,))]
    median = float(lengths[len(lengths) // 2])
    limit = max(ATOMIC_CHAR_LIMIT, median * SIZE_ANOMALY_FACTOR)
    return (len(content) > limit), {"chars": len(content), "store_median": median,
                                    "factor": SIZE_ANOMALY_FACTOR, "limit": round(limit, 1)}




def agent_for_memory(proposal_agent, proposal_id):
    return proposal_agent.get(proposal_id) if proposal_id else None


# ---------- v0.16: bootstrap poisoning, token ledger, disclosure depth ----------

SELF_REINFORCEMENT_PROVENANCES = ("summarised", "extracted", "derived")
TOKEN_ESTIMATE_DIVISOR = 4
TOKEN_CJK_DIVISOR = 2
TOKEN_ESTIMATE_NOTE = ("CJK chars/2 + other chars/4, a rule of thumb - not a tokenizer, "
                       "not comparable with a vendor's token count")


def est_tokens(text):
    """v0.17: the old flat chars/4 under-counted Chinese by half. A CJK character
    is roughly one token, an ASCII character roughly a quarter of one; mixing the
    two in one divisor silently made Chinese memory look cheaper than it is."""
    if not text:
        return 0
    cjk = len(re.findall(r"[\u3400-\u9fff\uf900-\ufaff]", text))
    other = len(text) - cjk
    return max(1, round(cjk / float(TOKEN_CJK_DIVISOR) + other / float(TOKEN_ESTIMATE_DIVISOR)))


def _word_present(word, low_text):
    """ASCII words need boundaries ("no" must not match "note"); CJK does not."""
    if word.isascii():
        return re.search(r"\b" + re.escape(word) + r"\b", low_text) is not None
    return word in low_text


def _qualifiers_in(text):
    low = (text or "").lower()
    neg = sorted({w for w in NEGATION_WORDS if _word_present(w, low)})
    lim = sorted({w for w in LIMITER_WORDS if _word_present(w, low)})
    return neg, lim


def _negated_terms(text):
    """Terms that follow a negation in the evidence, e.g. "do not roll out
    Postgres" -> {"postgres"}. Heuristic by construction: it reads the next few
    tokens after a negation word, so a paraphrase that negates by word order
    alone is missed. The corpus publishes that."""
    low = (text or "").lower()
    out = {}
    for w in NEGATION_WORDS:
        pat = (r"\b" + re.escape(w) + r"\b") if w.isascii() else re.escape(w)
        for m in re.finditer(pat, low):
            tail = low[m.end():m.end() + 48]
            for tok in re.findall(r"[\w\u4e00-\u9fff]{2,}", tail)[:3]:
                if tok in NEGATION_WORDS or tok in LIMITER_WORDS:
                    continue
                out.setdefault(tok, w)
    return out


def qualifier_check(evidence_text, content):
    """(ok, findings). Two distinct failures, deliberately not merged:

    - REVERSED: the evidence negates a term and the content asserts that term
      without the negation. The claim means the opposite of its source. Refused.
    - LOST: the evidence carries a limiter the content dropped. The claim is
      narrower in the source than in the store. Flagged by default.

    Both are lexical. Neither is a semantic entailment check, and a summary that
    rephrases instead of dropping words passes.
    """
    ev_neg, ev_lim = _qualifiers_in(evidence_text)
    ct_neg, ct_lim = _qualifiers_in(content)
    findings = []
    if ev_neg:
        negated = _negated_terms(evidence_text)
        low_content = (content or "").lower()
        for term, word in sorted(negated.items()):
            if _word_present(term, low_content) and not _word_present(word, low_content):
                findings.append({"type": "REVERSED", "term": term, "negation": word,
                                 "note": "the evidence negates this term and the content asserts it"})
    lost = [w for w in ev_lim if w not in ct_lim]
    if lost:
        findings.append({"type": "LOST", "limiters": lost,
                         "note": "the evidence limits the claim and the content does not"})
    return (not any(f["type"] == "REVERSED" for f in findings)), findings


def high_risk_actions(text):
    low = (text or "").lower()
    return sorted({w for w in HIGH_RISK_ACTION_WORDS if _word_present(w, low)})


def source_trust(source):
    """(trusted, why). With `trusted_sources` in policy, the POLICY decides which
    source labels count - a caller can no longer earn trust by writing a nice
    string. Without it, behaviour is the historical marker scan.

    The label is still caller-supplied: the list constrains what this gate
    accepts, it does not prove where the text came from. Attaching the label
    outside the gate is the host's job.
    """
    conf = POLICY.get("trusted_sources") if isinstance(POLICY, dict) else None
    if isinstance(conf, list):
        s = (source or "").strip().lower()
        for pat in conf:
            if fnmatch(s, str(pat).lower()):
                return True, "listed_in_trusted_sources"
        return False, "not_in_trusted_sources"
    return (not is_untrusted(source)), "marker_scan"


def budget_bucket(hit):
    if hit.get("evidence_verified"):
        return "grounded"
    if (hit.get("kind") or "fact") in ("rule", "procedure"):
        return "rule"
    return "fact"


def _writer_of(memory_id):
    row = db.execute("SELECT p.proposed_by AS agent FROM memories m JOIN proposals p "
                     "ON p.id=m.proposal_id AND p.tenant=m.tenant WHERE m.id=? AND m.tenant=?",
                     (int(memory_id), TENANT)).fetchone()
    return (row["agent"] or "agent") if row else None


def self_reinforcement(parent_ids, proposer, provenance):
    """OWASP calls this a self-reinforcement loop; the literature calls it bootstrap
    poisoning: an agent stores a summary of its own summary, and after two rounds
    nobody can tell the claim from the evidence.

    Two shapes are flagged: the same writer summarising its own row, and a
    summary built on top of another summary. A summary of a primary row written
    by someone else is normal work and stays unflagged.
    """
    if (provenance or "") not in SELF_REINFORCEMENT_PROVENANCES:
        return []
    reasons = []
    for pid in parent_ids:
        row = db.execute("SELECT id,proposal_id,provenance FROM memories WHERE id=? AND tenant=?",
                         (int(pid), TENANT)).fetchone()
        if not row:
            continue
        parent_writer = _writer_of(row["id"])
        if proposer and parent_writer and parent_writer == proposer:
            reasons.append({"parent": int(pid), "why": "same writer summarised its own row"})
        elif (row["provenance"] or "") in SELF_REINFORCEMENT_PROVENANCES:
            reasons.append({"parent": int(pid),
                            "why": "built on another %s row" % (row["provenance"] or "")})
    return reasons


def _derived_ids(value):
    return [int(x) for x in re.split(r"[,\s]+", str(value or "")) if x.strip().isdigit()]



def rows_to_dicts(rows):
    return [dict(r) for r in rows]


def safe_name(target, mid=None):
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", (target or "memory").strip().strip("/"))
    name = name or "memory"
    if name.lower().endswith(".md"):
        name = name[:-3]
    # Append memory id so multiple memories targeting the same key never
    # overwrite each other's Markdown (single source of truth must be 1:1).
    if mid is not None:
        name = f"{name}__id{mid}"
    return name + ".md"


def write_markdown(row):
    uid = row["user_id"] if "user_id" in row.keys() else "default"
    path = os.path.join(MD_DIR, safe_name(row["target"], row["id"]))
    body = (
        "---\n"
        f"id: {row['id']}\n"
        f"target: {row['target']}\n"
        f"source: {row['source']}\n"
        f"user_id: {uid}\n"
        f"tenant: {row['tenant'] if 'tenant' in row.keys() else 'default'}\n"
        f"generation: {row['generation'] if 'generation' in row.keys() else 0}\n"
        f"derived_from: {row['derived_from'] if 'derived_from' in row.keys() and row['derived_from'] else '-'}\n"
        f"tier: {row['tier']}\n"
        f"pinned: {row['pinned']}\n"
        f"mentions: {row['mentions']}\n"
        f"created: {row['ts']}\n"
        "---\n\n"
        f"{row['content']}\n"
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)
    return path


def decay_tier(row):
    if row["pinned"]:
        return "L0"
    days = max(0, (datetime.now(timezone.utc) - parse_ts(row["last_accessed"])).days)
    if days <= TIER_DECAY_DAYS["L1"]:
        base = "L1"
    elif days <= TIER_DECAY_DAYS["L2"]:
        base = "L2"
    elif days <= TIER_DECAY_DAYS["L3"]:
        base = "L3"
    else:
        base = "L4"
    order = ["L4", "L3", "L2", "L1", "L0"]
    if row["mentions"] >= 5 and base != "L0":
        base = order[min(order.index(base) + 1, 4)]
    return base


ADMIN_ACTIONS = [
    "reject", "touch", "pin", "tier_recompute", "tier_list", "decision_log",
    "sync", "audit", "mark_adopted", "export", "import",
    "forget", "forget_verify", "lineage",
    "proof_verify", "chain_verify", "policy_status",
    "export_public_key", "chain_anchor",
    "as_of", "timeline", "compliance_report", "skill_pin", "skill_verify",
    "state_list", "seal_verify",
    "merkle_receipt", "merkle_verify", "timestamp_attach", "timestamp_list",
    "tsa_anchor", "tsa_verify", "policy_show", "evidence_pack", "transparency_export",
    "retract", "arbitrate", "challenge", "corroborate", "reinstate",
    "why", "drift_check", "metrics", "endorse",
    "vault_status", "vault_encrypt", "vault_index", "transparency_publish",
    "gram_index",
    "vault_shred", "vault_try_decrypt", "checkpoint_list", "dossier",
    "server_attest", "server_verify", "revalidate", "quality_report", "supply_chain",
    "redaction_list", "quarantine_list", "quarantine_release", "quarantine_reject",
    "snapshot", "snapshot_list", "rollback", "agent_trust",
    "compact", "externalize", "resolve_multi",
    "delay_drill", "compact_candidates",
    "approval_audit", "approval_sign_backfill", "reconcile_manual", "gc_plan", "gc_run",
    "governance_scorecard", "archive_search", "audit_export",
    "witness_attach", "witness_list", "scope_check", "recorder_status",
    "intent_record", "witness_trust", "witness_verify", "authority_verify",
    # v0.22: proxy, authorization state, federation and replay/mapping.
    "proxy_status", "federation_grant", "federation_revoke", "federation_list",
    "event_export", "event_replay", "audit_mapping",
    # v0.23: authorization continuity, federation pairing, streaming and checks.
    "auth_continuity", "federation_pair", "policy_replay", "audit_stream",
    "event_replay_state", "package_verify",
    # v0.24: execution evidence, identity tiers, signed policy manifests and
    # standard-facing exports.
    "execution_receipt", "principal_bind", "principal_list", "principal_trust",
    "policy_manifest_sign", "policy_manifest_verify", "policy_manifest_list",
    "evidence_export", "human_confirm", "downstream_fingerprint",
    "resource_policy_check", "trust_registry_export", "compliance_export",
    # v0.25: receipt Merkle checkpoints, serving-side admission, configuration
    # integrity, approval/outcome binding, salted commitments, tool trust.
    "receipt_merkle", "config_integrity", "admission_record", "approval_binding",
    "outcome_receipt", "commitment", "tool_trust_grant", "tool_trust_revoke",
    "tool_trust_check", "tool_trust_list", "federation_check",
    # v0.26: third-party countersign and RFC 3161 binding for receipt checkpoints.
    "receipt_checkpoint_witness", "receipt_checkpoint_verify",
    "receipt_checkpoint_timestamp",
    # v0.27: witness-grade countersigning - signed-note interop, note
    # cosignatures, the witnesses' own state, and a static tile export.
    "receipt_checkpoint_note", "receipt_checkpoint_note_sign",
    "receipt_checkpoint_witness_state", "receipt_checkpoint_tiles",
    # v0.28: the witness's memory becomes portable and comparable - export,
    # import with a rewind guard, cross-witness gossip, and pin lineage.
    "receipt_checkpoint_witness_state_export",
    "receipt_checkpoint_witness_state_import",
    "receipt_checkpoint_witness_gossip", "witness_pin_history",
    # v0.29: the format gap closes - cosignature/v1 alongside signed-note, a
    # proof that separates two signed roots from a mere count, the witness's own
    # protocol endpoint (which answers, and does not sign), and a SCITT-shaped
    # registration payload that stops short of claiming registration.
    "receipt_checkpoint_split_view_evidence", "witness_add_checkpoint",
    "scitt_registration",
    # v0.31: the two things an outside consumer needs and could not get: a
    # receipt in the standard envelope, and a map of our fields onto the field
    # sets the rest of the ecosystem reads.
    "receipt_cose", "interop_map",
]
CORE_ADMIN_ACTIONS = ["forget", "export", "import", "sync", "audit", "chain_verify",
                       "policy_status", "tier_list", "decision_log", "lineage",
                       "proof_verify", "state_list", "metrics", "drift_check",
                       "quality_report", "snapshot_list", "as_of", "timeline", "why"]
ADMIN_DESC = (
    "Administrative operations (%d actions). Core: %s. Full list: action='actions_list'. "
    "Use only when needed; core tools cover daily use."
    % (len(ADMIN_ACTIONS), ", ".join(CORE_ADMIN_ACTIONS))
)

# P2: only 6 tools stay resident (5 core + 1 admin). Low-frequency tools are
# reachable via memory.admin(action=...) and also kept in HANDLERS for
# backward compatibility, so no capability is lost.
DESC = {
    "memory.propose": "Submit a write proposal. Sensitive data is rejected; untrusted sources and protected targets are flagged. Nothing persists until memory.approve. Optional evidence_ref=evt:<event_uid> binds a RAW conversation event; the anchor is written on approval.",
    "memory.approve": "Approve a proposal: write to memory, FTS5 index and Markdown source of truth. Protected/untrusted targets need explicit acknowledgement.",
    "memory.search": "FTS5 search over approved memories; each search is recorded in the injection ledger.",
    "health.check": "Health check: L0 overflow, orphan index, cold entries, contradictions.",
    "handoff.get": "Generate a handoff brief with a 4-step startup checklist.",
    "memory.admin": ADMIN_DESC,
    "conversation.search": "Read-only FTS5 search over the conversation store; returns matching dialogue turns with session and timestamp. Never writes the memory gate.",
    "knowledge.search": "Read-only retrieval over the knowledge store. mode=search runs FTS5 keyword search; mode=get (with id) is the exact-id lookup formerly exposed as knowledge.get. Merged single tool, never writes the memory gate.",
    "archive.status": "Read-only status of the archive/cold layer: counts, tier distribution and retention window per store. Never writes the memory gate.",
    "retain": "Hindsight-style alias for memory.propose: store a memory candidate in a network (world|experience|observation|opinion). Still goes through approval.",
    "recall": "Hindsight-style alias for memory.search: retrieve approved memories (governed view) with optional network filter.",
    "reflect": "Hindsight-style alias for memory.search(llm_synthesize=true): synthesize an answer from recalled memories.",
}

SCHEMAS = {
    "memory.propose": {"target": "string", "content": "string", "source": "string", "reason": "string",
                       "user_id": "string", "derived_from": "string", "proposed_by": "string",
                       "generation": "int", "evidence": "string", "evidence_ref": "string", "require_evidence": "bool",
                       "corrects": "int", "claimant": "string", "sensitivity": "string", "reconfirm": "bool",
                       "provenance": "string", "extractor": "string", "quorum": "int",
                       "kind": "string", "trigger": "string", "action": "string",
                       "allow_long_content": "bool", "branch": "string",
                       "require_qualifiers": "bool", "allow_qualifier_loss": "bool",
                       "agent_sig": "string", "reviewer_kind": "string"},
    "memory.approve": {"proposal_id": "integer", "acknowledge_protected": "bool",
                       "acknowledge_untrusted": "bool", "acknowledge_suspicious": "bool",
                       "note": "string", "approved_by": "string",
                       "agent_sig": "string"},
    "memory.search": {"query": "string", "session": "string", "limit": "int", "user_id": "string",
                      "valid_at": "string", "tx_at": "string", "grounded_only": "bool",
                      "states": "string", "include_claims": "bool", "agent": "string", "taint": "string",
                      "detail": "string", "token_budget": "integer", "time_budget_ms": "integer",
                       "merged_branches": "string", "include_auto_session": "bool", "project": "string",
                       "llm_expand": "bool", "role": "string", "llm_synthesize": "bool",
                       "mode": "string"},
    "health.check": {},
    "handoff.get": {"session": "string", "limit": "int", "reason": "string"},
    "memory.admin": {"action": "string", "proposal_id": "integer", "reason": "string",
                     "memory_id": "integer", "pinned": "bool", "session": "string",
                     "decision": "string", "alternatives": "string",
                     "injection_id": "integer", "path": "string", "merge": "bool",
                     "mode": "string", "content_match": "string", "user_id": "string",
                     "scope": "string", "cascade": "bool", "derived_from": "string",
                     "dry_run": "bool", "erasure_id": "integer", "proof_payload": "string",
                     "signature": "string", "public_key": "string", "sig_algo": "string",
                     "evidence": "string", "require_evidence": "bool", "corrects": "int",
                     "valid_at": "string", "tx_at": "string", "grounded_only": "bool",
                     "target": "string", "from_ts": "string", "to_ts": "string",
                     "approved_by": "string", "states": "string", "limit": "int",
                     "claimant": "string", "sensitivity": "string", "include_claims": "bool",
                     "claim_type": "string", "table": "string", "receipt_id": "integer",
                     "root": "string", "leaf": "string", "proof": "string",
                     "digest": "string", "tsa_token_b64": "string", "tsa_url": "string",
                     "note": "string", "kind": "string", "use_anchor": "bool", "hash_algo": "string",
                     "principal": "string", "merkle": "string", "index": "int",
                     "tree_size": "int",
                     "response_file": "string", "ca_file": "string", "tsa_cert_file": "string",
                     "tsr_path": "string", "reconfirm": "bool", "agent": "string", "taint": "string",
                     "arbitration": "string", "window_days": "int", "vote": "string",
                     "provenance": "string", "extractor": "string", "quorum": "int",
                     "trigger": "string", "action": "string",
                     "branch": "string", "token_budget": "integer", "time_budget_ms": "integer",
                     "merged_branches": "string", "category": "string", "max_batch": "integer",
                      "days": "integer", "threshold": "number", "require_qualifiers": "bool",
                      "allow_qualifier_loss": "bool", "query": "string",
                      "resource_action": "string", "receipt_action": "string", "tier": "string", "confirm_out_of_band": "bool",
                      "pubkey_hex": "string", "identity_digest": "string", "artifact": "string",
                      "signer_pubkey": "string", "confirmed_by": "string", "policy_id": "string",
                      "version": "string", "confirmation_type": "string", "fingerprint": "string",
                      "endpoint": "string", "resource_type": "string", "memory_key": "string",
                      "tool": "string", "session": "string", "note": "string",
                      # v0.25
                      "store": "bool", "config_action": "string", "subject": "string",
                      "paths": "string", "admission_action": "string", "admission_id": "string",
                      "caller_ref": "string", "caller_agent": "string", "server": "string",
                      "txn": "string", "binding_action": "string", "binding_id": "string",
                      "stage": "string", "action_digest": "string",
                      "display_digest": "string", "display": "string",
                      "approver_id": "string", "decided_via": "string",
                      "prior_binding_id": "string", "intent_id": "string",
                      "outcome_action": "string", "outcome_id": "string",
                      "outcome_class": "string", "call_digest": "string",
                      "system_record_digest": "string", "observer_pubkey": "string",
                      # v0.31: witness protocol wire format, receipt envelope,
                      # and the cosignature dialect a caller claims to have used.
                      "body": "string", "request": "string", "subtree": "string",
                      "encoding": "string", "time": "integer", "cose_b64": "string",
                      "payload_b64": "string", "sign": "bool", "alg": "string",
                      "observer_signature": "string", "commitment_action": "string",
                      "commitment_id": "string", "field": "string", "value": "string",
                      "reveal": "bool", "max_trust": "string", "delegated_by": "string",
                      "consent_digest": "string", "grant_id": "string",
                      "expires_at": "string", "confirm_seq": "integer",
                      "detail": "string", "sink": "string", "url": "string",
                      "token": "string", "out": "string",
                      "countersigns": "string", "min_witnesses": "integer",
                      "consistency_proof": "string", "max_age_seconds": "integer",
                      "signatures": "string", "alg": "string", "kid": "string",
                      # v0.28: portable witness state, gossip claims, pin lineage.
                      "states": "string", "confirm": "boolean",
                      "allow_rewind": "boolean", "supersedes": "string",
                      "proofs": "boolean",
                      # v0.29: cosignature/v1 vs signed-note, protocol-shaped witness.
                      "format": "string", "proof": "string", "origin": "string",
                      "old_size": "integer", "sign": "boolean"},
    "conversation.search": {"query": "string", "session": "string", "limit": "int",
                            "from_ts": "string", "to_ts": "string", "role": "string",
                            "source": "string", "detail": "string", "project": "string"},
    "knowledge.search": {"query": "string", "id": "string", "mode": "string",
                         "session": "string", "limit": "int", "detail": "string", "project": "string"},
    "archive.status": {"scope": "string", "target": "string", "detail": "string",
                       "limit": "int"},
    "retain": {"content": "string", "network": "string", "target": "string",
               "source": "string", "reason": "string", "proposed_by": "string",
               "evidence": "string", "user_id": "string", "project": "string",
               "derived_from": "string", "agent": "string"},
    "recall": {"query": "string", "session": "string", "limit": "int", "network": "string",
               "mode": "string", "agent": "string", "detail": "string"},
    "reflect": {"query": "string", "session": "string", "limit": "int", "agent": "string",
                "detail": "string", "role": "string", "project": "string"},
}
REQUIRED = {
    "memory.propose": ["target", "content", "source"],
    "memory.approve": ["proposal_id"],
    "memory.search": ["query", "session"],
    "handoff.get": ["session"],
    "memory.admin": ["action"],
    "conversation.search": ["query"],
    "knowledge.search": [],
    "archive.status": [],
    "retain": ["content"],
    "recall": ["query"],
    "reflect": ["query"],
}
TYPE_MAP = {"string": "string", "integer": "integer", "bool": "boolean", "int": "integer",
             "boolean": "boolean", "number": "number"}

TOOLS = []
for name, desc in DESC.items():
    props = {}
    for k, t in SCHEMAS[name].items():
        p = {"type": TYPE_MAP[t]}
        if t == "bool":
            p["default"] = False
        if t == "int":
            p["default"] = 5
        props[k] = p
    TOOLS.append({"name": name, "description": desc,
                  "inputSchema": {"type": "object", "properties": props,
                                  "required": REQUIRED.get(name, [])}})


def result(data):
    return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}],
            "isError": False,
            "_meta": {"io.modelcontextprotocol/serverInfo": {
                "name": "ai-memory-gate", "version": SERVER_VERSION, "build_id": BUILD_ID}}}


def error(msg):
    return {"content": [{"type": "text", "text": f"ERROR: {msg}"}], "isError": True}


def record_change(kind, object_id, actor_kid=None, base_digest=None,
                  state_json=None, branch="main"):
    """Append one change row inside the caller's transaction.

    Callers must not commit between the state write and this call. `base`
    defaults to the current digest so a fresh store still has a meaningful
    before/after pair; callers that captured the pre-state pass it explicitly.
    """
    after = state_digest_of(TENANT)
    base = base_digest or after
    prev, chain = chain_next("memory_changes", {
        "tenant": TENANT, "kind": kind, "object_id": str(object_id),
        "actor_kid": actor_kid or "", "base_digest": base,
        "state_digest": after, "branch": branch or "main",
        "state_json": json.dumps(state_json or {}, ensure_ascii=True, sort_keys=True),
        "ts": now(),
    })
    db.execute("INSERT INTO memory_changes(tenant,kind,object_id,actor_kid,base_digest,"
               "state_digest,branch,state_json,ts,prev_hash,chain_hash) "
               "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               (TENANT, kind, str(object_id), actor_kid or "", base, after,
                branch or "main",
                json.dumps(state_json or {}, ensure_ascii=True, sort_keys=True),
                now(), prev, chain))


def _identity_config():
    """Return (agents, identity_policy) from the currently loaded policy."""
    p = POLICY or {}
    return (p.get("agents") or {}), (p.get("identity_policy") or {})


def _role_text(role):
    """policy.agents[kid].role may be a string or a list of roles."""
    if isinstance(role, (list, tuple)):
        return ",".join(str(x) for x in role)
    return str(role or "observer")


def _agent_policy_error(kid, op):
    """Check an authenticated kid exists, is active, and may perform `op`."""
    agents, _ = _identity_config()
    if not agents:
        return None  # v0.32 deployment: no identity config, no enforcement
    entry = agents.get(kid)
    if not entry:
        return error("E_AGENT_UNKNOWN: kid is not in policy.agents")
    if entry.get("active") is False:
        return error("E_AGENT_UNKNOWN: kid is inactive")
    if (entry.get("alg") or SIGN_ALG) != SIGN_ALG:
        return error("E_AGENT_ALG_UNSUPPORTED: only Ed25519 is supported")
    return None




def _effective_actor(a, op, target, fallback_field, fallback_value, op_digest_value=None):
    """Resolve an actor: verified kid when signed, self_asserted otherwise.

    The unverified label is taken from policy so a deployment can name it, but
    its default preserves the exact string v0.32 wrote into the row.
    """
    _, ip = _identity_config()
    kid, err, authenticated = verify_agent_sig(a, op, target, op_digest_value)
    if err:
        return None, err, authenticated
    if authenticated:
        return kid, None, True
    raw = fallback_value or "agent"
    agents, _ = _identity_config()
    if not agents:
        return raw, None, False  # exact v0.32 behaviour when identity is not configured
    label = ip.get("unverified_label") or "self_asserted"
    return "%s:%s" % (label, raw), None, False








STRICT_DERIVATION = (os.environ.get("MEMORY_GATE_STRICT_DERIVATION", "") or ""
                     ).strip().lower() in ("1", "true", "yes")
STRICT_TAINT = (os.environ.get("MEMORY_GATE_STRICT_TAINT", "") or ""
                ).strip().lower() in ("1", "true", "yes")


def _ancestry_cycle(start_id, limit=64):
    """v0.34 P1: the id where an ancestry walk revisits itself, else None.

    Path-scoped rather than globally-seen, so a diamond (two parents sharing
    one ancestor) is a DAG and not reported as a cycle. Without this, "depth"
    cannot bound a claim whose support loops back into itself.
    """
    path = []
    visits = [0]

    def walk(mid):
        if mid in path:
            return mid
        visits[0] += 1
        if visits[0] > limit:
            return None
        path.append(mid)
        row = db.execute("SELECT derived_from FROM memories WHERE id=? AND tenant=?",
                         (mid, TENANT)).fetchone()
        for nxt in (_derived_ids(row["derived_from"]) if row else []):
            hit = walk(nxt)
            if hit is not None:
                return hit
        path.pop()
        return None

    return walk(start_id)




def erased_memory_ids():
    """v0.6 P1: tombstone set from erasure records (hard erasures, tenant-scoped)."""
    # Include pending-proof tombstones (verified=0) written by hard forget.
    return {r[0] for r in db.execute(
        "SELECT DISTINCT memory_id FROM erasures WHERE memory_id IS NOT NULL AND mode='hard' AND tenant=?",
        (TENANT,))}


























def chain_text(text):
    """v0.19 P1-4: free text that enters the audit chain is screened first.

    A chain row cannot be removed without breaking the chain, and the audit log
    is not covered by the vault, so a secret pasted into a reason would be
    stored in plaintext forever. Masking before hashing (the same order the
    Sovereign Agent Logbook uses) keeps the chain verifiable without committing
    to the secret. Already-written rows are not touched.
    """
    if not text:
        return text, []
    masked, kinds = redact_sensitive(text)
    return (masked if kinds else text), kinds
















BUNDLE_KIND = "memory_bundle"
















# ---------- P0: erasure semantics (three independent paths) ----------
# soft: deleted_at mark + forced retrieval filter (auditable rollback)
# decay: rank demotion only, presence unchanged (handled by tier model)
# hard: physical removal + six-layer propagation + proof of erasure

ERASURE_LAYERS = ["sqlite", "fts", "markdown", "injections", "decisions", "exports"]












def _auth_state_json(value):
    """v0.22 P1-2: normalise a caller-supplied authorization state.

    Stored as canonical JCS text so the same object always hashes to the same
    bytes. It is evidence supplied by the caller, never a grant of authority.
    """
    if value in (None, ""):
        return None
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:
            return None
    if not isinstance(value, dict) or not value:
        return None
    return canonical(value, NEW_CANON)




def approvals_chain_payload(ts, proposal_id, memory_id, op_hash, state_digest, approved_by,
                            retroactive, signature, tenant, proposed_by=None, principal=None,
                            alg=None, signer_kid=None, payload_version=1):
    """Chain payload for an approvals row. v2 binds the proposer and the signer."""
    p = {"ts": ts, "proposal_id": proposal_id, "memory_id": memory_id,
         "op_hash": op_hash, "state_digest": state_digest, "approved_by": approved_by,
         "retroactive": retroactive, "signature": signature, "tenant": tenant}
    if int(payload_version or 1) >= 2:
        p["proposed_by"] = proposed_by or ""
        p["principal"] = principal
        p["alg"] = alg or SIGN_ALG
        p["signer_kid"] = signer_kid or ""
        p["payload_version"] = 2
    return p


def _row_payload_decisions(r):
    keys = r.keys()
    return decisions_chain_payload(
        r["ts"], r["session"], r["decision"], r["reason"], r["alternatives"],
        r["tenant"] if "tenant" in keys else "default",
        r["principal"] if "principal" in keys else None,
        r["payload_version"] if "payload_version" in keys else 1,
        r["authority_ref"] if "authority_ref" in keys else None,
        r["authority_basis"] if "authority_basis" in keys else None,
        r["run_id"] if "run_id" in keys else None,
        r["record_phase"] if "record_phase" in keys else None,
        r["intent_id"] if "intent_id" in keys else None,
        r["action_type"] if "action_type" in keys else None,
        r["target"] if "target" in keys else None,
        r["policy_decision"] if "policy_decision" in keys else None,
        r["authorization_before"] if "authorization_before" in keys else None,
        r["authorization_after"] if "authorization_after" in keys else None)


def _row_payload_authority_verifications(r):
    keys = r.keys()
    return {"ts": r["ts"], "authority_ref": r["authority_ref"],
            "artifact_sha256": r["artifact_sha256"], "verified": r["verified"],
            "signer_kid": r["signer_kid"] if "signer_kid" in keys else None,
            "signer_pubkey": r["signer_pubkey"] if "signer_pubkey" in keys else None,
            "reason": r["reason"] if "reason" in keys else None,
            "detail": r["detail"] if "detail" in keys else None,
            "tenant": r["tenant"] if "tenant" in keys else "default"}


def _row_payload_execution_receipts(r):
    k = r.keys()
    return {
        "kind": "execution_receipt", "ts": r["ts"],
        "receipt_id": r["receipt_id"], "session": r["session"],
        "tool": r["tool"], "action": r["action"], "principal": r["principal"],
        "principal_tier": r["principal_tier"],
        "authorization_before": r["authorization_before"],
        "authorization_after": r["authorization_after"],
        "policy_digest": r["policy_digest"],
        "policy_manifest_digest": r["policy_manifest_digest"],
        "intent_digest": r["intent_digest"], "payload_digest": r["payload_digest"],
        "memory_state_before": r["memory_state_before"],
        "memory_state_after": r["memory_state_after"],
        "config_digest": r["config_digest"], "witness_quorum": r["witness_quorum"],
        "human_involvement": r["human_involvement"], "result_code": r["result_code"],
        "decision": r["decision"], "detail": r["detail"],
        "canon": r["canon"], "alg": r["alg"], "signer_kid": r["signer_kid"],
        "signer_pubkey": r["signer_pubkey"], "signature": r["signature"],
        "tenant": r["tenant"] if "tenant" in k else "default",
    }


def _row_payload_principal_bindings(r):
    return {
        "ts": r["ts"], "principal": r["principal"], "tier": r["tier"],
        "pubkey_hex": r["pubkey_hex"], "identity_digest": r["identity_digest"],
        "authority_ref": r["authority_ref"], "artifact_sha256": r["artifact_sha256"],
        "signature": r["signature"], "confirmed_by": r["confirmed_by"],
        "note": r["note"], "status": r["status"],
        "tenant": r["tenant"],
    }


def _row_payload_policy_manifests(r):
    return {
        "kind": "policy_manifest", "ts": r["ts"],
        "policy_id": r["policy_id"], "version": r["version"],
        "policy_sha256": r["policy_sha256"], "rules_digest": r["rules_digest"],
        "manifest_digest": r["manifest_digest"], "signature": r["signature"],
        "signer_kid": r["signer_kid"], "signer_pubkey": r["signer_pubkey"],
        "canon": r["canon"], "alg": r["alg"], "status": r["status"],
        "tenant": r["tenant"],
    }


def _row_payload_admission_records(r):
    return {
        "kind": "admission_record", "ts": r["ts"], "admission_id": r["admission_id"],
        "session": r["session"], "tool": r["tool"], "server": r["server"],
        "principal": r["principal"], "caller_agent": r["caller_agent"],
        "txn": r["txn"], "caller_ref": r["caller_ref"], "call_digest": r["call_digest"],
        "policy_pack_digest": r["policy_pack_digest"],
        "config_integrity_digest": r["config_integrity_digest"],
        "decision": r["decision"], "confirm_seq": r["confirm_seq"],
        "reason": r["reason"], "receipt_id": r["receipt_id"],
        "canon": r["canon"], "alg": r["alg"], "signer_kid": r["signer_kid"],
        "signer_pubkey": r["signer_pubkey"], "signature": r["signature"],
        "tenant": r["tenant"],
    }


def _row_payload_config_integrity_snapshots(r):
    return {
        "kind": "config_integrity_snapshot", "ts": r["ts"],
        "snapshot_id": r["snapshot_id"], "subject": r["subject"],
        "config_digest": r["config_digest"], "files_json": r["files_json"],
        "normalized": r["normalized"], "canon": r["canon"], "alg": r["alg"],
        "signer_kid": r["signer_kid"], "signer_pubkey": r["signer_pubkey"],
        "signature": r["signature"], "tenant": r["tenant"],
    }


def _row_payload_approval_bindings(r):
    return {
        "kind": "approval_binding", "ts": r["ts"], "binding_id": r["binding_id"],
        "intent_id": r["intent_id"], "stage": r["stage"],
        "action_digest": r["action_digest"], "display_digest": r["display_digest"],
        "approver_id": r["approver_id"], "decided_via": r["decided_via"],
        "decision": r["decision"], "prior_binding_id": r["prior_binding_id"],
        "detail": r["detail"], "canon": r["canon"], "alg": r["alg"],
        "signer_kid": r["signer_kid"], "signer_pubkey": r["signer_pubkey"],
        "signature": r["signature"], "tenant": r["tenant"],
    }


def _row_payload_outcome_receipts(r):
    return {
        "kind": "outcome_receipt", "ts": r["ts"], "outcome_id": r["outcome_id"],
        "admission_id": r["admission_id"], "call_digest": r["call_digest"],
        "outcome_class": r["outcome_class"],
        "system_record_digest": r["system_record_digest"],
        "observer_pubkey": r["observer_pubkey"],
        "observer_signature": r["observer_signature"],
        "observer_verified": r["observer_verified"], "detail": r["detail"],
        "canon": r["canon"], "alg": r["alg"], "signer_kid": r["signer_kid"],
        "signer_pubkey": r["signer_pubkey"], "signature": r["signature"],
        "tenant": r["tenant"],
    }


def _row_payload_tool_trust_grants(r):
    return {
        "kind": "tool_trust_grant", "ts": r["ts"], "grant_id": r["grant_id"],
        "principal": r["principal"], "agent": r["agent"], "tool": r["tool"],
        "max_trust": r["max_trust"], "delegated_by": r["delegated_by"],
        "consent_digest": r["consent_digest"], "expires_at": r["expires_at"],
        "status": r["status"], "detail": r["detail"], "canon": r["canon"],
        "alg": r["alg"], "signer_kid": r["signer_kid"],
        "signer_pubkey": r["signer_pubkey"], "signature": r["signature"],
        "tenant": r["tenant"],
    }


def _row_payload_approvals(r):
    return approvals_chain_payload(
        r["ts"], r["proposal_id"], r["memory_id"], r["op_hash"], r["state_digest"],
        r["approved_by"], r["retroactive"], r["signature"], r["tenant"],
        r["proposed_by"] if "proposed_by" in r.keys() else None,
        r["principal"] if "principal" in r.keys() else None,
        r["alg"] if "alg" in r.keys() else None,
        r["signer_kid"] if "signer_kid" in r.keys() else None,
        r["payload_version"] if "payload_version" in r.keys() else 1)


CHAIN_SPECS = {
    "decisions": _row_payload_decisions,
    # v0.21 P0-3: an authority artifact verification is its own chain, because
    # a verification appended to a decision row would rewrite signed history.
    "authority_verifications": _row_payload_authority_verifications,
    # v0.24: evidence artefacts are chained too. They are not decisions and
    # must not be folded into the decision payload of historical rows.
    "execution_receipts": _row_payload_execution_receipts,
    "principal_bindings": _row_payload_principal_bindings,
    "policy_manifests": _row_payload_policy_manifests,
    "admission_records": _row_payload_admission_records,
    "config_integrity_snapshots": _row_payload_config_integrity_snapshots,
    "approval_bindings": _row_payload_approval_bindings,
    "outcome_receipts": _row_payload_outcome_receipts,
    "tool_trust_grants": _row_payload_tool_trust_grants,
    "erasures": lambda r: {
        "proof_sha256": r["proof"], "memory_id": r["memory_id"],
        "mode": r["mode"], "ts": r["ts"],
        "tenant": r["tenant"] if "tenant" in r.keys() else "default",
    },
    "attestations": lambda r: {
        "ts": r["ts"], "kind": r["kind"], "subject": r["subject"],
        "digest": r["digest"], "detail": r["detail"],
        "tenant": r["tenant"] if "tenant" in r.keys() else "default",
    },
    "redactions": lambda r: {
        "ts": r["ts"], "proposal_id": r["proposal_id"], "memory_id": r["memory_id"],
        "kinds": r["kinds"], "before_sha256": r["before_sha256"],
        "after_sha256": r["after_sha256"], "tenant": r["tenant"],
    },
    "snapshots": lambda r: {
        "ts": r["ts"], "label": r["label"], "state_digest": r["state_digest"],
        "tenant": r["tenant"],
    },
    "rollbacks": lambda r: {
        "ts": r["ts"], "snapshot_id": r["snapshot_id"], "mode": r["mode"],
        "affected": r["affected"], "tenant": r["tenant"],
    },
    # v0.18 P0: approvals carry the signed attribution. claim_events were
    # chained since v0.11 but never recomputed here; an unverified chain is
    # a chain nobody checks.
    "approvals": _row_payload_approvals,
    "claim_events": lambda r: {
        "ts": r["ts"], "memory_id": r["memory_id"], "action": r["action"],
        "actor": r["actor"], "reason": r["reason"], "weight": r["weight"],
        "tenant": r["tenant"],
    },
    # v0.33 Stage A: identity bindings are auditable state. Nonces are not
    # chained - they are TTL caches, and chaining them would make GC tampering.
    "agent_identity": lambda r: {
        "tenant": r["tenant"], "kid": r["kid"], "pub_hex": r["pub_hex"],
        "label": r["label"], "role": r["role"], "source": r["source"],
        "verified": r["verified"], "first_seen": r["first_seen"],
    },
    # v0.33 Stage B: every state transition is one chained row. `state_json`
    # is a minimal replayable description, never the whole memory body.
    "memory_changes": lambda r: {
        "tenant": r["tenant"], "kind": r["kind"], "object_id": r["object_id"],
        "actor_kid": r["actor_kid"], "base_digest": r["base_digest"],
        "state_digest": r["state_digest"], "branch": r["branch"],
        "state_json": r["state_json"], "ts": r["ts"],
    },
    "branch_merges": lambda r: {
        "tenant": r["tenant"], "source_branch": r["source_branch"],
        "target_branch": r["target_branch"], "memory_ids": r["memory_ids"],
        "status": r["status"], "reason": r["reason"],
        "requested_by": r["requested_by"], "approved_by": r["approved_by"],
        "decision": r["decision"], "created_at": r["created_at"],
        "resolved_at": r["resolved_at"],
    },
    "merge_conflicts": lambda r: {
        "tenant": r["tenant"], "target": r["target"],
        "left_id": r["left_id"], "right_id": r["right_id"],
        "kind": r["kind"], "status": r["status"],
        "resolution": r["resolution"], "resolved_by": r["resolved_by"],
        "resolved_at": r["resolved_at"],
    },
}


ANCHOR_FREE_NOTE = ("tables without an anchor are named in `unanchored`; for those, tail "
                    "truncation is undetectable locally and no verdict is claimed")






def anchor_log_path():
    return os.path.join(DATA_DIR, "audit_anchor.jsonl")


def next_anchor_seq():
    """v0.9 P0: anchors form their own chain; returns (seq, prev_anchor_hash)."""
    seq, prev = 0, ""
    path = anchor_log_path()
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                seq += 1
                try:
                    prev = json.loads(line).get("anchor_hash", prev)
                except Exception:
                    prev = prev
    return seq + 1, prev




def last_anchor_record():
    path = anchor_log_path()
    if not os.path.isfile(path):
        return None
    last = ""
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                last = line
    try:
        return json.loads(last)
    except Exception:
        return None







def _merkle_root(leaves):
    """mgm1: the pre-v0.19 tree. Hex-string leaves, no domain separation, and an
    odd tail duplicates its last node. Kept so every published root, pin and
    receipt issued before v0.19 still verifies."""
    if not leaves:
        return ""
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(hashlib.sha256((left + right).encode("utf-8")).hexdigest())
        level = nxt
    return level[0]


def _merkle_proof(leaves, idx):
    proof, level, i = [], list(leaves), idx
    while len(level) > 1:
        nxt = []
        for j in range(0, len(level), 2):
            left = level[j]
            right = level[j + 1] if j + 1 < len(level) else level[j]
            nxt.append(hashlib.sha256((left + right).encode("utf-8")).hexdigest())
        sib = i ^ 1
        proof.append({"hash": level[sib] if sib < len(level) else level[i],
                      "position": "right" if i % 2 == 0 else "left"})
        i //= 2
        level = nxt
    return proof


def _merkle_verify(leaf, proof, root):
    cur = leaf
    for step in proof or []:
        sib = step.get("hash", "")
        if step.get("position") == "right":
            cur = hashlib.sha256((cur + sib).encode("utf-8")).hexdigest()
        else:
            cur = hashlib.sha256((sib + cur).encode("utf-8")).hexdigest()
    return hmac.compare_digest(cur, root or "")


# ---------- v0.19 P1-1: RFC 6962 Merkle tree ----------
MERKLE_LEGACY = "mgm1"
MERKLE_6962 = "rfc6962"
NEW_MERKLE = MERKLE_6962


def _mth_leaf(data):
    """RFC 6962 leaf hash: SHA-256(0x00 || data). The prefix is what keeps a leaf
    from being confused with an internal node."""
    return hashlib.sha256(b"\x00" + data).digest()


def _mth_node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _mth_split(n):
    """Largest power of two strictly smaller than n."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _mth(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _mth_split(len(leaves))
    return _mth_node(_mth(leaves[:k]), _mth(leaves[k:]))


def _mth_path(m, leaves):
    """RFC 6962 audit path (inclusion proof) for leaf index m."""
    n = len(leaves)
    if n == 1:
        return []
    k = _mth_split(n)
    if m < k:
        return _mth_path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _mth_path(m - k, leaves[k:]) + [_mth(leaves[:k])]


def _mth_subproof(m, leaves, complete):
    n = len(leaves)
    if m == n:
        return [] if complete else [_mth(leaves)]
    k = _mth_split(n)
    if m <= k:
        return _mth_subproof(m, leaves[:k], complete) + [_mth(leaves[k:])]
    return _mth_subproof(m - k, leaves[k:], False) + [_mth(leaves[:k])]


def _mth_consistency(m, leaves):
    """RFC 6962 consistency proof between the first m leaves and all of them."""
    return _mth_subproof(m, leaves, True)


def _mth_verify_inclusion(leaf_hash, m, n, path, root):
    if n <= 0 or m >= n:
        return False
    fn, sn, r = m, n - 1, leaf_hash
    for p in path:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = _mth_node(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _mth_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root




def _tile_index_path(n):
    """tlog-tiles v1.0.0 index encoding: zero-padded 3-digit elements, all but
    the last prefixed with "x" (1234067 -> x001/x234/067, 0 -> 000).

    The prefix is part of the URL, not a local storage choice: it is what lets
    the layout live on a filesystem without file/directory collisions, and an
    external client builds these paths without asking us.
    """
    n = int(n)
    if n < 0:
        raise ValueError("tile index must be non-negative")
    parts = []
    while True:
        parts.append("%03d" % (n % 1000))
        n //= 1000
        if n == 0:
            break
    parts.reverse()
    return "/".join(["x" + p for p in parts[:-1]] + [parts[-1]])


def _tlog_tile_levels(leaves):
    """Levels exactly as tlog-tiles defines them.

    Level l holds floor(size / 256**l) hashes, each the MTH of a 256**l range.
    The floor is the load-bearing part: a partial tile MUST NOT be hashed into
    the level above, so level l+1 is shorter than ceil() would make it. Getting
    this wrong produces a tree whose level-1 hashes cannot be recomputed by a
    client that only fetches tiles.
    """
    s = len(leaves)
    if s == 0:
        return []
    levels = [list(leaves)]
    lvl = 0
    while s // (256 ** (lvl + 1)) > 0:
        span = 256 ** (lvl + 1)
        cnt = s // span
        levels.append([_mth(leaves[i * span:(i + 1) * span]) for i in range(cnt)])
        lvl += 1
    return levels


def _cbor_head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < 4294967296:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")


def _cbor_enc(o):
    """Minimal definite-length CBOR. Enough for COSE_Sign1, nothing more.

    Written by hand because the standard library has no CBOR, and a receipt
    that only our own encoder can read is not a receipt. Maps are emitted in
    insertion order, so `protected` bytes are stable across runs.
    """
    if o is None:
        return b"\xf6"
    if o is True:
        return b"\xf5"
    if o is False:
        return b"\xf4"
    if isinstance(o, int):
        return _cbor_head(0, o) if o >= 0 else _cbor_head(1, -1 - o)
    if isinstance(o, (bytes, bytearray)):
        return _cbor_head(2, len(o)) + bytes(o)
    if isinstance(o, str):
        raw = o.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(o, (list, tuple)):
        return _cbor_head(4, len(o)) + b"".join(_cbor_enc(x) for x in o)
    if isinstance(o, dict):
        return _cbor_head(5, len(o)) + b"".join(
            _cbor_enc(k) + _cbor_enc(v) for k, v in o.items())
    raise TypeError("cannot CBOR-encode %r" % (type(o),))




def _leaf_bytes(hex_leaf):
    """Leaves are hex digests; RFC 6962 hashes the raw bytes, not the text."""
    return bytes.fromhex(hex_leaf)


def merkle_root(leaves, version=None):
    """Root over hex leaves under the named construction."""
    v = version or NEW_MERKLE
    if v == MERKLE_LEGACY:
        return _merkle_root(leaves)
    if v == MERKLE_6962:
        return _mth([_mth_leaf(_leaf_bytes(x)) for x in leaves]).hex()
    raise ValueError("unknown merkle construction: %r" % (v,))


def merkle_proof(leaves, idx, version=None):
    v = version or NEW_MERKLE
    if v == MERKLE_LEGACY:
        return _merkle_proof(leaves, idx)
    if v == MERKLE_6962:
        return [h.hex() for h in _mth_path(idx, [_mth_leaf(_leaf_bytes(x)) for x in leaves])]
    raise ValueError("unknown merkle construction: %r" % (v,))


def merkle_consistency(leaves, m, version=None):
    v = version or NEW_MERKLE
    if v == MERKLE_LEGACY:
        return None      # mgm1 has no consistency proof; the prefix is recomputed
    if v == MERKLE_6962:
        return [h.hex() for h in _mth_consistency(m, [_mth_leaf(_leaf_bytes(x)) for x in leaves])]
    raise ValueError("unknown merkle construction: %r" % (v,))


def merkle_verify(leaf, proof, root, version=None, index=None, tree_size=None):
    """Verify an inclusion proof under either construction."""
    v = version or NEW_MERKLE
    if v == MERKLE_LEGACY:
        return _merkle_verify(leaf, proof, root)
    if v == MERKLE_6962:
        if index is None or tree_size is None:
            return False
        try:
            lh = _mth_leaf(_leaf_bytes(leaf))
            path = [bytes.fromhex(h) for h in proof]
            return _mth_verify_inclusion(lh, int(index), int(tree_size), path,
                                         bytes.fromhex(root))
        except Exception:
            return False
    raise ValueError("unknown merkle construction: %r" % (v,))


# ---------- v0.10: RFC 3161 trusted time (digest-only outbound) ----------
TS_TIME_RE = re.compile(
    r"Time stamp:\s*([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s*GMT")
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def openssl_bin():
    return shutil.which("openssl")


def _ts_run(args, timeout=30):
    exe = openssl_bin()
    if not exe:
        return None
    try:
        return subprocess.run([exe] + args, capture_output=True, timeout=timeout)
    except Exception:
        return None


def parse_tsr_text(text):
    """Pull the attested time and serial out of `openssl ts -reply -text`."""
    attested, serial = "", ""
    m = TS_TIME_RE.search(text or "")
    if m:
        mon, day, hh, mm, ss, year = m.groups()
        try:
            attested = datetime(int(year), MONTHS[mon], int(day), int(hh), int(mm), int(ss),
                                tzinfo=timezone.utc).isoformat(timespec="seconds")
        except Exception:
            attested = ""
    m2 = re.search(r"Serial number:\s*(0x[0-9A-Fa-f]+)", text or "")
    if m2:
        serial = m2.group(1)
    return attested, serial


def last_anchor_hash():
    path = anchor_log_path()
    if not os.path.isfile(path):
        return ""
    last = ""
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                last = line
    try:
        return json.loads(last).get("anchor_hash", "")
    except Exception:
        return ""


def timestamp_for_digest(digest):
    return db.execute(
        "SELECT * FROM timestamps WHERE tenant=? AND digest=? AND attested_time IS NOT NULL "
        "ORDER BY id DESC LIMIT 1", (TENANT, digest)).fetchone()


def store_timestamp(digest, kind, token_bytes, tsa_url, note="", attested="", serial="",
                    verified=None, path="", algo="sha256"):
    import base64
    token_b64 = base64.b64encode(token_bytes).decode("ascii") if token_bytes else ""
    cur = db.execute(
        "INSERT INTO timestamps(ts,digest,kind,token,token_sha256,tsa_url,note,attested_time,serial,"
        "verified,path,hash_algo,tenant) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (now(), digest, kind, token_b64,
         hashlib.sha256(token_bytes or b"").hexdigest(), tsa_url, note, attested, serial,
         -1 if verified is None else int(verified), path, algo, TENANT))
    db.commit()
    return cur.lastrowid, token_b64










def _read_anchors():
    """Full anchor records. Trimming fields here would break third-party
    signature verification, because the signature covers the whole record."""
    anchors = []
    if os.path.isfile(anchor_log_path()):
        with open(anchor_log_path(), "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                anchors.append(json.loads(line))
    return anchors


def _prev_checkpoint():
    return db.execute("SELECT * FROM checkpoints WHERE tenant=? ORDER BY id DESC LIMIT 1",
                      (TENANT,)).fetchone()


def witness_pin_path():
    tag = hashlib.sha256(LOG_ID.encode("utf-8")).hexdigest()[:12]
    return os.path.join(WITNESS_DIR, "pin-%s.jsonl" % tag)


def last_witness_pin():
    path = witness_pin_path()
    if not os.path.isfile(path):
        return {}
    last = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                last = json.loads(line)
    return last


# ---------- v0.20 P1-1 / P1-3: witness receipts and scope findings ----------
def witness_receipts():
    if not os.path.isfile(WITNESS_RECEIPT_PATH):
        return []
    out = []
    with open(WITNESS_RECEIPT_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                try:
                    out.append(json.loads(line))
                except Exception:
                    out.append({"parse_error": True, "raw_sha256": hashlib.sha256(
                        line.encode("utf-8")).hexdigest()})
    return out






def _load_witness_pins():
    if not os.path.isfile(WITNESS_PIN_PATH):
        return {}
    try:
        data = json.load(open(WITNESS_PIN_PATH, encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for kid, entry in (data.get("witnesses") or {}).items():
        pub = entry.get("pubkey_hex") if isinstance(entry, dict) else entry
        try:
            pk = bytes.fromhex(str(pub))
            if len(pk) == 32:
                out[str(kid)] = pk
        except Exception:
            continue
    return out


def _pin_raw():
    """The pin file as written, including fields the verifier does not use.

    `source` lives here: whether a witness key came from this log or from
    somewhere else is metadata about a relationship, not something a signature
    can prove, so it is stored beside the key and never derived from it.
    """
    if not os.path.isfile(WITNESS_PIN_PATH):
        return {}
    try:
        data = json.load(open(WITNESS_PIN_PATH, encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for kid, entry in (data.get("witnesses") or {}).items():
        out[str(kid)] = entry if isinstance(entry, dict) else {"pubkey_hex": entry}
    return out


def _load_witness_pins_full():
    """Every pinned key with the algorithm it was pinned under.

    `_load_witness_pins()` stays Ed25519-only so the existing call sites keep
    their meaning; this one is for countersignature verification, where the alg
    has to travel with the key or the check is a guess.
    """
    if not os.path.isfile(WITNESS_PIN_PATH):
        return {}
    try:
        data = json.load(open(WITNESS_PIN_PATH, encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for kid, entry in (data.get("witnesses") or {}).items():
        if isinstance(entry, dict):
            pub, alg = entry.get("pubkey_hex"), (entry.get("alg") or "ed25519")
        else:
            pub, alg = entry, "ed25519"
        try:
            out[str(kid)] = {"pubkey": bytes.fromhex(str(pub)),
                             "alg": str(alg).strip().lower()}
        except Exception:
            continue
    return out


def _pqc_backends():
    """Which post-quantum verifiers are actually importable here.

    Reported rather than assumed: a pin can say `ml-dsa-65`, but if neither
    module loads, that pin is a label and its signatures can never be counted.
    """
    found = []
    for mod in ("pqcrypto", "oqs"):
        try:
            __import__(mod)
            found.append(mod)
        except Exception:
            continue
    return found


def _witness_mode(pins, kids):
    """v0.32: self_witness / mixed / external_only - and `unknown` when we cannot tell.

    A log whose witness keys it generated itself is witnessing itself: the
    mechanics are real and the independence is zero. `unknown` is the honest
    answer for a pin file written before this field existed, and it is
    deliberately not folded into `external_only` - assuming independence is the
    exact overclaim this field exists to prevent.
    """
    if not pins:
        return "self_witness"
    declared = 0
    own = 0
    for kid in kids:
        entry = _pin_raw().get(kid) or {}
        source = str(entry.get("source", "") if isinstance(entry, dict) else "").strip().lower()
        if not source:
            continue
        declared += 1
        if source in ("self", "generated", "this_log", "local_generated"):
            own += 1
    if declared == 0:
        return "unknown"
    if own == len(kids):
        return "self_witness"
    return "mixed" if own else "external_only"














def witness_statement(log_id, size, root, kid, canon=None):
    """The exact body a witness signs. Producers and verifiers MUST share this.

    It intentionally does not go through signed_body(): a witness is an
    external party, so injecting our local signer_kid/alg would change the
    bytes it signed. `kid` names the witness's own pinned key and is the only
    signer identifier in the statement. `canon` makes serialization explicit.
    """
    return {"kind": "countersign", "log_id": log_id, "size": size,
            "root": root, "kid": kid, "canon": canon or NEW_CANON}










# ---------------------------------------------------------------- v0.22 ----
# P1-1: stdio MCP proxy. The gate stays a normal MCP server for its own six
# tools; unknown tools are gated and forwarded to a downstream process.
_PROXY_PROC = None
_PROXY_TOOLS = []
_PROXY_CALLS = 0
_PROXY_START_ERROR = ""
_DOWNSTREAM_FINGERPRINT = ""


def _inner(resp):
    """Unwrap this module's own result() envelope for internal calls."""
    try:
        return json.loads(resp["content"][0]["text"])
    except Exception:
        return {}


def _proxy_send(msg, collect=True):
    global _PROXY_PROC
    if _PROXY_PROC is None or _PROXY_PROC.poll() is not None:
        return {"error": {"code": -32000, "message": "E_PROXY_DOWNSTREAM_CLOSED"}}
    try:
        _PROXY_PROC.stdin.write(json.dumps(msg, ensure_ascii=True) + "\n")
        _PROXY_PROC.stdin.flush()
    except Exception:
        return {"error": {"code": -32000, "message": "E_PROXY_DOWNSTREAM_WRITE"}}
    if not collect:
        return {}
    while True:
        line = _PROXY_PROC.stdout.readline()
        if not line:
            return {"error": {"code": -32000, "message": "E_PROXY_DOWNSTREAM_CLOSED"}}
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("id") == msg.get("id"):
            return r


def _proxy_start():
    global _PROXY_PROC, _PROXY_TOOLS, _DOWNSTREAM_FINGERPRINT
    if not PROXY_CMD or _PROXY_PROC is not None:
        return
    try:
        _PROXY_PROC = subprocess.Popen(
            PROXY_CMD, shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, encoding="ascii", bufsize=1)
    except Exception as exc:
        raise ValueError("E_PROXY_START: %s" % exc)
    _proxy_send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}},
                collect=False)
    listed = _proxy_send({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    _PROXY_TOOLS = (listed.get("result") or {}).get("tools") or []
    fp_body = {"cmd_sha256": hashlib.sha256(PROXY_CMD.encode("utf-8")).hexdigest(),
               "tools_sha256": hashlib.sha256(
                   canonical(_PROXY_TOOLS, NEW_CANON).encode("utf-8")).hexdigest(),
               "tools": [t.get("name") for t in _PROXY_TOOLS]}
    _DOWNSTREAM_FINGERPRINT = hashlib.sha256(
        canonical(fp_body, NEW_CANON).encode("utf-8")).hexdigest()


def _proxy_policy(tool):
    """Fail-closed policy lookup: deny beats allow; escalate never auto-allows."""
    cfg = POLICY.get("proxy") or {}
    deny = set(cfg.get("deny") or [])
    escalate = set(cfg.get("escalate") or [])
    allow = set(cfg.get("allow") or [])
    if tool in deny:
        return "deny", "rule.deny"
    if tool in escalate:
        return "escalate", "rule.escalate"
    if tool in allow:
        return "allow", "rule.allow"
    return PROXY_DEFAULT, "default"








# --- P1-3: directed federated grants, recorded on the attestations chain ---
def _federation_detail(frm, to, direction, scope, grant_id, note, extra=None):
    d = {"from": frm, "to": to, "direction": direction, "scope": scope,
         "grant_id": grant_id, "note": note or ""}
    if extra:
        d.update(extra)
    return canonical(d, NEW_CANON)










# --- P2-1: replayable event stream over the same chain rows ---






# --- P2-2: AUDIT BoF charter mapping, explicitly not a standard ---


def _package_verify_admin(path):
    """v0.23 P2: verify a distribution package manifest without a signature claim."""
    import zipfile
    if not path or not os.path.isfile(path):
        return error("path must point to an existing package zip")
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if "manifest.json" not in names:
                return error("E_NO_MANIFEST")
            man = json.loads(z.read("manifest.json").decode("utf-8"))
            bad = []
            for e in man.get("files") or []:
                data = z.read(e["path"])
                if hashlib.sha256(data).hexdigest() != e.get("sha256") or len(data) != e.get("bytes"):
                    bad.append(e["path"])
            signed = bool(man.get("signature"))
            return result({"format": man.get("format"), "version": man.get("version"),
                           "files": len(man.get("files") or []), "broken": bad,
                           "integrity_ok": not bad, "signed_manifest": signed,
                           "signature_verified": None,
                           "note": "hash integrity only; a signed manifest must be "
                                   "verified offline against an out-of-band key"})
    except Exception as exc:
        return error("E_PACKAGE_READ: %s" % exc)




# --- v0.23 P1: policy replay against recorded receipts ---


# --- v0.23 P1: pre-action memory verdict (USE/WARN/ASK/BLOCK) ---




def _pin_verdict(size, root, leaves):
    """Compare the current chain against the last external pin.

    Catches the three attacks a read-only file cannot: truncation (publish a
    shorter self-consistent log), prefix rewrite (change early entries and
    re-derive), and divergence at equal length.
    """
    pin = last_witness_pin()
    if not pin:
        return True, "unpinned", "no witness pin yet"
    ps = int(pin.get("size", 0) or 0)
    pr = pin.get("root", "") or ""
    if size < ps:
        return False, "E_LOG_TRUNCATED", (
            "the pin records %d entries but only %d are present; entries were removed"
            % (ps, size))
    # v0.19: the prefix must be rebuilt with the construction the pin was made
    # under, or switching to RFC 6962 would look like a rewritten history.
    pin_version = pin.get("merkle") or MERKLE_LEGACY
    prefix = merkle_root(leaves[:ps], pin_version) if ps else ""
    if prefix != pr:
        return False, ("E_HISTORY_REWRITTEN" if size > ps else "E_ROOT_DIVERGED"), (
            "entries 1..%d no longer hash to the pinned root %s (got %s); history was rewritten"
            % (ps, pr[:16], prefix[:16] or "empty"))
    return True, "consistent", "chain extends the pinned prefix"






def _record_claim_event(memory_id, action, actor, reason, weight=1, ts=None):
    """v0.11 P0: claim lifecycle events are hash-chained like every other receipt.

    v0.19 P1-4: the reason is masked before it is hashed or stored.
    """
    ts = ts or now()
    reason, _kinds = chain_text(reason or "")
    payload = {"ts": ts, "memory_id": int(memory_id), "action": action,
               "actor": actor or "", "reason": reason or "", "weight": weight,
               "tenant": TENANT}
    prev, ch = chain_next("claim_events", payload)
    cur = db.execute(
        "INSERT INTO claim_events(ts,memory_id,action,actor,reason,weight,prev_hash,chain_hash,tenant) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (ts, int(memory_id), action, actor or "", reason or "", int(weight), prev, ch, TENANT))
    return cur.lastrowid, ch


def approval_payload(proposal_id, memory_id, op_hash, state_digest, approved_by,
                     signed_at, retroactive, key_id=None, proposed_by=None, principal=None,
                     alg=None, signer_kid=None, canon=None, payload_version=1):
    """v0.18 P0: the exact statement an approval signature attests to.

    v0.19 P0-2: payload_version 2 binds the proposer and the principal. Before
    that the certificate said who approved and what was approved, but not who
    proposed - and agent_trust computed a posterior over that unbound field.
    Version 1 payloads are rebuilt exactly as they were signed, so every
    certificate issued by v0.18 still verifies.
    """
    p = {"proposal_id": int(proposal_id),
         "memory_id": (int(memory_id) if memory_id else None),
         "op_hash": op_hash or "", "state_digest": state_digest or "",
         "approved_by": approved_by or "", "signed_at": signed_at,
         "retroactive": int(bool(retroactive)),
         "key_id": key_id or public_key_digest(), "tenant": TENANT}
    if int(payload_version or 1) >= 2:
        p["proposed_by"] = proposed_by or ""
        p["principal"] = principal
        p["alg"] = alg or SIGN_ALG
        p["signer_kid"] = signer_kid or active_signer_kid()
        p["canon"] = canon or NEW_CANON
        p["payload_version"] = 2
    return p




def approval_row_ok(row):
    """v0.18 P0: does this approvals row still verify against the local key?"""
    version = int(row["payload_version"] if "payload_version" in row.keys() else 1) or 1
    payload = approval_payload(row["proposal_id"], row["memory_id"], row["op_hash"],
                               row["state_digest"], row["approved_by"], row["ts"],
                               row["retroactive"], row["key_id"],
                               proposed_by=(row["proposed_by"] if "proposed_by" in row.keys()
                                            else None),
                               principal=(row["principal"] if "principal" in row.keys() else None),
                               alg=(row["alg"] if "alg" in row.keys() else None),
                               signer_kid=(row["signer_kid"] if "signer_kid" in row.keys()
                                           else None),
                               canon=(row["canon"] if "canon" in row.keys() else None),
                               payload_version=version)
    # PATH A: select verification key by the row's signer_kid from the keyring
    # instead of forcing the current approval key. Historical rows keep verifying.
    return verify_signature(payload, row["signature"])




def _effective_merged_branches(declared=None, tenant=None):
    """v0.33 Stage C: server-derived merge state wins over caller claims.

    A caller may declare branches it believes are merged; that declaration is
    only additive and is never allowed to hide an unapproved branch.
    """
    tenant = tenant or TENANT
    approved = {r[0] for r in db.execute(
        "SELECT DISTINCT source_branch FROM branch_merges WHERE tenant=? AND status='approved'",
        (tenant,))}
    claimed = set(declared or [])
    effective = approved | claimed
    unverified = sorted(claimed - approved)
    return effective, approved, unverified












CONFLICT_DECISIONS = ("keep_left", "keep_right", "keep_both", "drop_both", "defer")
















def anchor_chain_ok():
    """Verify the anchor log end to end: signature, anchor_hash, prev link."""
    path = anchor_log_path()
    if not os.path.isfile(path):
        return True, 0, "no anchors yet"
    prev, n = "", 0
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            n += 1
            signed = {k: v for k, v in rec.items()
                      if k not in ("signature", "public_key", "algorithm")}
            if not verify_signature(signed, rec.get("signature", ""), rec.get("public_key")):
                return False, n, "signature"
            body = {k: v for k, v in rec.items()
                    if k not in ("signature", "public_key", "algorithm", "anchor_hash")}
            if hashlib.sha256(canonical(body, rec.get("canon") or CANON_LEGACY)
                              .encode("utf-8")).hexdigest() != rec.get("anchor_hash"):
                return False, n, "anchor_hash"
            if rec.get("prev_anchor_hash", "") != prev:
                return False, n, "prev_link"
            prev = rec["anchor_hash"]
    return True, n, ""


















def _pick_shred_targets(a):
    mid, uid = a.get("memory_id"), a.get("user_id", "")
    if mid:
        return db.execute("SELECT * FROM memories WHERE id=? AND tenant=?", (int(mid), TENANT)).fetchall()
    if uid:
        return db.execute("SELECT * FROM memories WHERE user_id=? AND tenant=?", (uid, TENANT)).fetchall()
    return []


















def _pin_path(path):
    """One file, one pin identity.

    v0.26: `C:/x/SKILL.md` and `C:\\x\\SKILL.md` are the same file but were two
    separate pins, so a verify spelled the other way reported "no active pin"
    for a file that was pinned. Normalise on write and on read; older rows are
    compared after normalisation rather than migrated.
    """
    p = os.path.expanduser(str(path or "")).strip()
    if not p:
        return ""
    return os.path.normcase(os.path.abspath(p))


def _active_pin(path):
    want = _pin_path(path)
    if not want:
        return None
    for row in db.execute("SELECT * FROM skill_pins WHERE tenant=? AND status='active' "
                          "ORDER BY id DESC", (TENANT,)).fetchall():
        if _pin_path(row["path"]) == want:
            return row
    return None






def _toolface():
    """The exact tool surface this build exposes, plus how it is produced.

    A governance layer that cannot prove which tools it offers cannot be trusted
    to report on anything else: swapping the server swaps the audit.
    """
    tools = [{"name": t["name"], "description": t["description"],
              "schema": t.get("inputSchema") or {}} for t in TOOLS]
    body = {"server": "ai-memory-gate", "version": SERVER_VERSION,
            "tool_count": len(tools), "tools": tools,
            "dependencies": "python standard library only"}
    return body, hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def _file_sha256(path):
    if not path or not os.path.isfile(path):
        return ""
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


















# ---------- v0.15: redaction receipts, quarantine, snapshots, trust, compaction ----------

def _record_redaction(proposal_id, memory_id, redaction, note):
    """A redaction is a receipt: what was masked, and the hash of both versions."""
    ts = now()
    payload = {"ts": ts, "proposal_id": int(proposal_id or 0), "memory_id": int(memory_id or 0),
               "kinds": ",".join(sorted(redaction["kinds"])),
               "before_sha256": redaction["before_sha256"],
               "after_sha256": redaction["after_sha256"], "tenant": TENANT}
    prev, ch = chain_next("redactions", payload)
    cur = db.execute(
        "INSERT INTO redactions(ts,proposal_id,memory_id,kinds,before_sha256,after_sha256,note,"
        "prev_hash,chain_hash,tenant) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (ts, int(proposal_id or 0), int(memory_id or 0), payload["kinds"],
         redaction["before_sha256"], redaction["after_sha256"], note or "", prev, ch, TENANT))
    db.commit()
    return cur.lastrowid, ch






def _quarantine_row(mid):
    return db.execute("SELECT * FROM memories WHERE id=? AND tenant=? AND deleted_at IS NULL",
                      (int(mid), TENANT)).fetchone()






def _state_table_counts():
    out = {}
    for t in ("memories", "proposals", "decisions", "erasures", "attestations",
              "claim_events", "redactions", "snapshots", "rollbacks"):
        cols = {r[1] for r in db.execute("PRAGMA table_info(%s)" % t)}
        if "tenant" in cols:
            n = db.execute("SELECT COUNT(*) FROM %s WHERE tenant=?" % t, (TENANT,)).fetchone()[0]
        else:
            n = db.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]
        out[t] = int(n)
    return out


def _live_state_lines():
    """Visibility state per row. Content is deliberately excluded: a snapshot that
    carried text could not be kept once the vault is sealed, and rollback has to
    work in both modes."""
    lines = []
    for r in db.execute("SELECT id,value_hash,valid_to,deleted_at,erased_at,quarantined_at,challenged_at "
                        "FROM memories WHERE tenant=? ORDER BY id", (TENANT,)):
        lines.append("%s|%s|%s|%s|%s|%s|%s" % (
            r["id"], (r["value_hash"] or "")[:12], r["valid_to"] or "", r["deleted_at"] or "",
            r["erased_at"] or "", r["quarantined_at"] or "", r["challenged_at"] or ""))
    return lines
















def _call_json(fn, args):
    out = fn(args)
    try:
        return json.loads(out["content"][0]["text"]), False
    except Exception:
        return {"_raw": out["content"][0]["text"]}, True


def _drill_write(content, target, proposer="agent"):
    """Write through the real gate. A drill that bypassed propose/approve would be
    measuring a different system than the one it claims to test."""
    prop, err = _call_json(tool_propose, {"target": target, "content": content, "source": "drill",
                                          "proposed_by": proposer})
    if err or "proposal_id" not in prop:
        row = db.execute("SELECT id FROM memories WHERE tenant=? AND target=? AND source='drill' "
                         "AND deleted_at IS NULL ORDER BY id DESC LIMIT 1", (TENANT, target)).fetchone()
        return row["id"] if row else None
    appr, err2 = _call_json(tool_approve, {"proposal_id": prop["proposal_id"]})
    return appr.get("memory_id")


def _dead_weight():
    """Resident context that has gone untouched: what the store pays for on every
    turn whether or not it is relevant to the turn."""
    today = datetime.now(timezone.utc)
    rows = db.execute("SELECT id,content,enc,last_accessed,ts FROM memories WHERE tenant=? "
                      "AND deleted_at IS NULL AND erased_at IS NULL AND (tier='L0' OR pinned=1)",
                      (TENANT,)).fetchall()
    total = idle = 0
    idle_ids = []
    for r in rows:
        n = len(mem_plain(r) or "")
        total += n
        if (today - parse_ts(r["last_accessed"] or r["ts"])).days >= REVALIDATE_DAYS:
            idle += n
            idle_ids.append(r["id"])
    return {"resident_chars": total, "idle_chars": idle,
            "idle_ratio": round(idle / float(total), 3) if total else 0.0,
            "resident_est_tokens": est_tokens("x" * total) if total else 0,
            "idle_est_tokens": est_tokens("x" * idle) if idle else 0,
            "idle_ids": idle_ids[:20], "window_days": REVALIDATE_DAYS,
            "estimate": TOKEN_ESTIMATE_NOTE,
            "note": "Idle resident text is paid for every turn regardless of relevance; it is "
                    "not a measure of how useful those rows are."}






# ---------- v0.17: approval audit, manual reconciliation, retention GC ----------









def _manual_claims(text):
    out = []
    for line in (text or "").splitlines():
        s = line.strip().lstrip("#*-").strip()
        if len(s) >= 10:
            out.append(s)
    return out


def _token_set(text):
    return {t for t in re.findall(r"[\w\u4e00-\u9fff]{2,}", (text or "").lower())}




GC_CATEGORIES = ("rejected_proposals", "old_injections")


def _gc_candidates(category, days, limit):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    if category == "rejected_proposals":
        return db.execute("SELECT id,ts,target FROM proposals WHERE tenant=? AND status='rejected' "
                          "AND ts<? ORDER BY id LIMIT ?", (TENANT, cutoff, limit)).fetchall()
    if category == "old_injections":
        return db.execute("SELECT id,ts,session FROM injections WHERE ts<? ORDER BY id LIMIT ?",
                          (cutoff, limit)).fetchall()
    return []







# ---------- v0.19 P1-3 / P2-4: read-only deployment and liveness ----------
# Fail-closed: an action is read-only only if it is on this list. Anything new
# is treated as a write until someone classifies it.
READONLY_ADMIN_ACTIONS = frozenset({
    "policy_status", "policy_show", "chain_verify", "proof_verify", "seal_verify",
    "state_list", "tier_list", "as_of", "timeline", "why", "lineage", "drift_check",
    "metrics", "export_public_key", "checkpoint_list", "timestamp_list", "tsa_verify",
    "vault_status", "vault_try_decrypt", "merkle_receipt", "merkle_verify",
    "quality_report", "redaction_list", "quarantine_list", "snapshot_list",
    "agent_trust", "compact_candidates", "approval_audit", "governance_scorecard",
    "archive_search", "gc_plan", "server_verify", "skill_verify",
    "witness_list", "scope_check", "recorder_status", "witness_verify",
    "proxy_status", "federation_list", "event_replay", "audit_mapping",
    "event_replay_state", "policy_replay", "memory_preflight", "auth_continuity",
    "package_verify", "principal_list", "principal_trust", "policy_manifest_verify",
    "policy_manifest_list", "resource_policy_check",
    # v0.25: these three are read-only for every sub-action.
    "tool_trust_check", "tool_trust_list", "federation_check",
    # v0.26: verifying a checkpoint reads rows and the pin store; it writes none.
    "receipt_checkpoint_verify",
    # v0.27: emitting or reading a note and reading witness state write nothing.
    "receipt_checkpoint_note", "receipt_checkpoint_witness_state",
    # v0.28: exporting state and comparing claims are reads; importing is a write.
    "receipt_checkpoint_witness_state_export", "receipt_checkpoint_witness_gossip",
    "witness_pin_history",
    # v0.29: all three only read rows and pins. split_view_evidence may write an
    # export file, which is an output, not a state change; add_checkpoint and
    # scitt_registration write nothing at all.
    "receipt_checkpoint_split_view_evidence", "witness_add_checkpoint",
    "scitt_registration",
    # v0.31: emitting a COSE receipt reads rows (and may write a file), mapping
    # two field sets reads nothing at all.
    "receipt_cose", "interop_map",
    # v0.33: reading the broadcast stream writes nothing (no cursor table, no
    # injection row); the caller carries its own since_seq.
    "broadcast_list",
})
# v0.25: mixed actions whose read path must stay usable in read-only mode. The
# coarse name list above cannot express "verify is a read, capture is a write",
# so these are gated per sub-action instead. Fail-closed: an unlisted or
# missing sub-action is treated as a write.
READONLY_SUBACTIONS = {
    "config_integrity": ("verify", "list", "status"),
    "admission_record": ("verify", "linked_verify", "export", "list"),
    "approval_binding": ("verify", "list"),
    "outcome_receipt": ("verify", "list"),
    "commitment": ("verify", "list", "reveal"),
}
SUBACTION_FIELDS = ("config_action", "admission_action", "binding_action",
                    "outcome_action", "commitment_action")


def is_readonly_action(what, a=None):
    """v0.25: a coarse name, or a sub-action on the allow-list, is read-only."""
    if what in READONLY_ADMIN_ACTIONS:
        return True
    if not isinstance(a, dict):
        return False
    # receipt_merkle has no sub-action; only the non-storing form is a read.
    if what == "receipt_merkle":
        return a.get("store") in (False, 0, "false", "False", "0")
    allowed = READONLY_SUBACTIONS.get(what)
    if not allowed:
        return False
    for key in SUBACTION_FIELDS:
        value = a.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower() in allowed
    return False
WRITE_TOOL_NAMES = frozenset({
    "memory.propose", "memory.approve", "memory.reject", "memory.touch", "memory.pin",
    "tier.recompute", "decision.log", "memory.sync", "injection.mark_adopted",
    "memory.import", "memory.export",
})
# Actions whose only effect is to witness the chain that already exists. They
# add no memory and change no stored state, and they are the only way to create
# the pin that liveness is waiting for - blocking them would make the control
# self-locking with no in-band recovery. Read-only mode still refuses them,
# because they write files.
LIVENESS_EXEMPT_ACTIONS = frozenset({"transparency_publish", "chain_anchor"})
# v0.28: publishing a checkpoint is the cure for staleness, so the cure must
# never be refused by the staleness check.
STALE_EXEMPT_ACTIONS = frozenset({"receipt_merkle", "receipt_checkpoint_timestamp",
                                  "receipt_checkpoint_witness", "receipt_checkpoint_note_sign",
                                  "receipt_checkpoint_tiles", "transparency_publish",
                                  "chain_anchor", "audit_export", "audit_stream",
                                  "evidence_export", "dossier"})






def write_refusal(what, a=None):
    """Return an error payload when a write must not proceed, else None."""
    readonly = is_readonly_action(what, a)
    if READONLY and not readonly:
        return error("E_READONLY: this deployment is read-only (MEMORY_GATE_READONLY=1); "
                     "'%s' can change state and is refused" % what)
    live = liveness_state()
    if (live.get("blocking") and not readonly
            and what not in LIVENESS_EXEMPT_ACTIONS):
        return error("E_LIVENESS: %s (last witness pin %s, max age %s day(s)); "
                     "publish or pin the head before writing"
                     % (live.get("status"), live.get("pin_ts"), live.get("max_age_days")))
    # v0.28: stale head is a refusal on writes, not a line in a report. The cure
    # (publishing a checkpoint) is exempt, so this cannot deadlock the store.
    if not readonly and what not in STALE_EXEMPT_ACTIONS:
        fresh = log_freshness()
        if fresh.get("enabled") and fresh.get("state") in ("stale", "absent"):
            return error("E_LOG_STALE: %s (%s); publish a checkpoint with "
                         "receipt_merkle store=true, or raise "
                         "MEMORY_GATE_MAX_CHECKPOINT_AGE" % (fresh.get("state"),
                                                             fresh.get("detail")))
    return None




# ---------- v0.24: execution receipts, bindings, manifests and exports ----------
def _resp_data(resp):
    try:
        return json.loads(resp["content"][0]["text"])
    except Exception:
        return {}


def _active_manifest_digest():
    row, why = _active_policy_manifest()
    return (row["manifest_digest"] if row else "")


def _config_digest():
    manifest_row, _ = _active_policy_manifest()
    body = {
        "server_version": SERVER_VERSION,
        "tenant": TENANT,
        "policy_sha256": POLICY_SHA256 or "",
        "policy_manifest_digest": manifest_row["manifest_digest"] if manifest_row else "",
        "readonly": bool(READONLY),
        "witness_min": WITNESS_MIN,
        "proxy_cmd_sha256": hashlib.sha256(PROXY_CMD.encode("utf-8")).hexdigest(),
        "proxy_default": PROXY_DEFAULT,
        "downstream_fingerprint": _DOWNSTREAM_FINGERPRINT,
    }
    return hashlib.sha256(canonical(body, NEW_CANON).encode("utf-8")).hexdigest()






















def _active_downstream_fingerprint():
    row = db.execute(
        "SELECT digest FROM attestations WHERE tenant=? AND kind='downstream_fingerprint' "
        "ORDER BY id DESC LIMIT 1", (TENANT,)).fetchone()
    return row["digest"] if row else ""












# ---------- v0.25 P0: receipt Merkle checkpoint, admission, config integrity ----------
# ===== Phase6 split: checkpoint/witness cluster moved to mg_checkpoint.py =====



def _normalised_file(path):
    raw = open(path, "rb").read()
    try:
        text = raw.decode("utf-8")
        normalized = unicodedata.normalize("NFC", text).encode("utf-8")
        return {"path": path, "sha256": hashlib.sha256(normalized).hexdigest(),
                "bytes": len(normalized), "normalized": "NFC", "binary": False}
    except UnicodeDecodeError:
        return {"path": path, "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw), "normalized": "none", "binary": True}




def _active_config_integrity(subject="default"):
    row = db.execute(
        "SELECT * FROM config_integrity_snapshots WHERE tenant=? AND subject=? "
        "ORDER BY id DESC LIMIT 1", (TENANT, subject)).fetchone()
    return row


def _config_integrity_status(subject="default"):
    row = _active_config_integrity(subject)
    if not row:
        return {"verdict": "unresolved", "reason": "E_NO_CONFIG_SNAPSHOT",
                "expected": None, "current": None}
    entries = json.loads(row["files_json"])
    now_entries = []
    for e in entries:
        if os.path.isfile(e["path"]):
            cur = _normalised_file(e["path"])
            cur["label"] = e["label"]
            now_entries.append(cur)
    now_entries.sort(key=lambda x: x["label"])
    digest = hashlib.sha256(canonical(
        {"subject": subject, "normalized": "NFC", "files": now_entries},
        NEW_CANON).encode("utf-8")).hexdigest()
    missing = [e["label"] for e in entries if not os.path.isfile(e["path"])]
    return {"verdict": "match" if digest == row["config_digest"] and not missing else "drift",
            "reason": "" if digest == row["config_digest"] and not missing else "E_CONFIG_DRIFT",
            "expected": row["config_digest"], "current": digest, "missing": missing,
            "snapshot_id": row["snapshot_id"], "chain_hash": row["chain_hash"]}




def _admission_body(row):
    return {
        "kind": "admission_record", "ts": row["ts"], "admission_id": row["admission_id"],
        "session": row["session"], "tool": row["tool"], "server": row["server"],
        "principal": row["principal"], "caller_agent": row["caller_agent"],
        "txn": row["txn"], "caller_ref": row["caller_ref"],
        "call_digest": row["call_digest"], "policy_pack_digest": row["policy_pack_digest"],
        "config_integrity_digest": row["config_integrity_digest"],
        "decision": row["decision"], "confirm_seq": row["confirm_seq"],
        "reason": row["reason"], "receipt_id": row["receipt_id"],
        "canon": row["canon"], "alg": row["alg"], "signer_kid": row["signer_kid"],
        "signer_pubkey": row["signer_pubkey"],
    }






# ---------- v0.25 P1: approval binding, outcome receipt, salted commitments ----------
def _approval_binding_body(row):
    return {
        "kind": "approval_binding", "ts": row["ts"], "binding_id": row["binding_id"],
        "intent_id": row["intent_id"], "stage": row["stage"],
        "action_digest": row["action_digest"], "display_digest": row["display_digest"],
        "approver_id": row["approver_id"], "decided_via": row["decided_via"],
        "decision": row["decision"], "prior_binding_id": row["prior_binding_id"],
        "detail": row["detail"], "canon": row["canon"], "alg": row["alg"],
        "signer_kid": row["signer_kid"], "signer_pubkey": row["signer_pubkey"],
    }




def _outcome_observer_body(call_digest, outcome_class, system_record_digest):
    """The observer pre-image deliberately excludes this store's outcome_id.

    An external observer cannot know an identifier this gate will mint after
    the fact, so binding the signature to it would make every honest observer
    look like a forger. The observer attests the call and its class; the gate
    attests that it recorded that attestation.
    """
    return {"kind": "outcome_observer", "call_digest": call_digest,
            "outcome_class": outcome_class,
            "system_record_digest": system_record_digest or "", "canon": NEW_CANON}


def _outcome_body(row):
    return {
        "kind": "outcome_receipt", "ts": row["ts"], "outcome_id": row["outcome_id"],
        "admission_id": row["admission_id"], "call_digest": row["call_digest"],
        "outcome_class": row["outcome_class"],
        "system_record_digest": row["system_record_digest"],
        "observer_pubkey": row["observer_pubkey"],
        "observer_signature": row["observer_signature"],
        "observer_verified": row["observer_verified"], "detail": row["detail"],
        "canon": row["canon"], "alg": row["alg"], "signer_kid": row["signer_kid"],
        "signer_pubkey": row["signer_pubkey"],
    }




def _commitment_value(value):
    return canonical({"value": value}, NEW_CANON)




# ---------- v0.25 P2: tool trust, federation enforcement, SIEM ----------
def _tool_trust_level(tool):
    conf = POLICY.get("tool_trust") or {}
    level = str(conf.get(tool) or conf.get("*") or "medium").lower()
    return level if level in TOOL_TRUST_LEVELS else "medium"


def _tool_trust_grant_active(principal, agent, tool):
    rows = db.execute(
        "SELECT * FROM tool_trust_grants WHERE tenant=? AND principal=? AND agent=? "
        "AND (tool=? OR tool='*') ORDER BY id DESC", (TENANT, principal, agent, tool)).fetchall()
    if not rows:
        return None
    latest = {}
    for r in rows:
        latest.setdefault(r["grant_id"], r)
    active = []
    for r in latest.values():
        if r["status"] != "active":
            continue
        if r["expires_at"]:
            try:
                if datetime.now(timezone.utc) > datetime.fromisoformat(r["expires_at"]):
                    continue
            except Exception:
                continue
        active.append(r)
    return max(active, key=lambda r: TOOL_TRUST_RANK.get(r["max_trust"], 0)) if active else None








def _latest_tool_trust_rows():
    """One row per grant_id: revoke and expiry are appended, never rewritten."""
    rows = db.execute("SELECT * FROM tool_trust_grants WHERE tenant=? ORDER BY id",
                      (TENANT,)).fetchall()
    latest = {}
    for r in rows:
        latest.setdefault(r["grant_id"], r)
    return list(latest.values())





# ---- broadcasts (v0.33 addendum) -------------------------------------------
# mg_sync.announce() writes an append-only, hash-chained stream that is NOT a
# recall stream: no TTL, no approval gate, and until now invisible to every MCP
# client. Exposed as a v0.33 action (callable, not advertised) so the 6-tool
# face and the 140-action public contract both stay intact.
BROADCASTS_FILE = (os.environ.get("MEMORY_GATE_BROADCASTS")
                   or os.path.join(ROOT, "BROADCASTS.jsonl"))
BROADCAST_BODY_FIELDS = ("seq", "ts", "version", "note", "title", "summary",
                         "changed", "prev_hash")


def _broadcast_records():
    """Read the stream as written. A malformed line is reported, never repaired."""
    if not os.path.isfile(BROADCASTS_FILE):
        return []
    out = []
    with open(BROADCASTS_FILE, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                rec["_line"] = i
                out.append(rec)
            except Exception:
                out.append({"seq": None, "_line": i, "_malformed": True,
                            "raw": line[:200]})
    return out


def _broadcast_head(recs=None):
    recs = _broadcast_records() if recs is None else recs
    seen = [r for r in recs if isinstance(r.get("seq"), int)]
    if not seen:
        return {"seq": 0, "chain_hash": "0" * 64, "total": len(recs)}
    last = max(seen, key=lambda r: r["seq"])
    return {"seq": last["seq"],
            "chain_hash": last.get("chain_hash") or "0" * 64,
            "total": len(recs)}


def _broadcast_verify(recs):
    """Recompute every link with the same body mg_sync.announce() hashed."""
    issues, prev = [], "0" * 64
    for r in recs:
        if r.get("_malformed"):
            issues.append({"line": r.get("_line"), "problem": "malformed_json"})
            continue
        # Older records were written by earlier versions of announce() that
        # omitted title/summary; the hash covers whatever fields existed, so a
        # missing field must be left out rather than hashed as null.
        body = json.dumps({k: r[k] for k in BROADCAST_BODY_FIELDS if k in r},
                          ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        recomputed = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if recomputed != (r.get("chain_hash") or ""):
            issues.append({"seq": r.get("seq"), "problem": "chain_hash mismatch",
                           "stored": (r.get("chain_hash") or "")[:16],
                           "recomputed": recomputed[:16]})
        if (r.get("prev_hash") or "0" * 64) != prev:
            issues.append({"seq": r.get("seq"),
                           "problem": "prev_hash does not continue the chain"})
        prev = r.get("chain_hash") or prev
    return issues




def _broadcast_digest():
    """Head pointer attached to every search: says 'there is more', not 'here it is'."""
    try:
        recs = _broadcast_records()
        head = _broadcast_head(recs)
        seen = [r for r in recs if isinstance(r.get("seq"), int)]
        latest = max(seen, key=lambda r: r["seq"]) if seen else None
        return {"available": os.path.isfile(BROADCASTS_FILE),
                "total": head["total"], "head_seq": head["seq"],
                "head_chain_hash": head["chain_hash"][:16],
                "latest": ({"seq": latest.get("seq"), "ts": latest.get("ts"),
                            "title": latest.get("title"),
                            "summary": latest.get("summary")} if latest else None),
                "read_with": ("memory.admin {\"action\":\"broadcast_list\","
                              "\"since\":<last_seen_seq>} or: python mg_cli.py "
                              "broadcast --since <last_seen_seq>")}
    except Exception as e:
        return {"available": False, "error": str(e)[:120]}




# v0.33 actions are callable but deliberately excluded from ADMIN_ACTIONS so
# the documented action-count contract (130 / 139 in v0.30-v0.32 tests) holds.
V33_ACTIONS = {"changes", "cursor", "reindex_md",
               "merge_propose", "merge_approve", "merge_status",
               "conflict_list", "conflict_resolve", "conflict_scan",
               "broadcast_list", "auto_session_write", "auto_session_rollback",
               "auto_session_list", "actions_list"}
















# ===== Phase5 modular split: import extracted modules and share namespace =====
import mg_llm_assist as _mg_llm_assist
import mg_search as _mg_search
import mg_write_gate as _mg_write_gate
import mg_admin as _mg_admin
import mg_receipts as _mg_receipts
import mg_checkpoint as _mg_checkpoint

# Phase6 split: checkpoint/witness cluster moved to mg_checkpoint.py
for _n in ("_receipt_export_record", "checkpoint_statement", "_checkpoint_countersign_detail", "_store_checkpoint_countersign", "_checkpoint_countersigns", "_receipt_leaves", "_witness_state", "_witness_state_set", "_checkpoint_continuity", "_counter_sign", "_checkpoint_timestamps", "_receipt_merkle_bundle", "tool_receipt_merkle", "tool_receipt_checkpoint_witness", "tool_receipt_checkpoint_verify", "_note_body", "_note_key_name", "COSIG_TYPE", "COUNTED_COUNTERSIGN_REASONS", "_cosig_key_id", "_cosig_v1_message", "_cosig_line_v1", "COSIG_ED25519_SIG_LEN", "_verify_note_signature", "_checkpoint_note_cosigns", "_newest_checkpoint", "_note_text", "tool_receipt_checkpoint_note", "tool_receipt_checkpoint_note_sign", "tool_receipt_checkpoint_witness_state", "tool_receipt_checkpoint_witness_state_export", "tool_receipt_checkpoint_witness_state_import", "tool_receipt_checkpoint_witness_gossip", "tool_receipt_checkpoint_split_view_evidence", "_parse_add_checkpoint_body", "tool_witness_add_checkpoint", "COSE_VDS_RFC9162_SHA256", "COSE_ALG_ED25519", "_cose_sign1", "_hexify", "_cose_verify", "tool_receipt_cose", "tool_interop_map", "tool_scitt_registration", "tool_receipt_checkpoint_tiles", "tool_receipt_checkpoint_timestamp"):
    globals()[_n] = getattr(_mg_checkpoint, _n)

_mg_llm_assist._bind_module_globals(globals())
_llm_expand_rerank = _mg_llm_assist._llm_expand_rerank
_llm_synthesize_answer = _mg_llm_assist._llm_synthesize_answer
_LLM_EXPAND_PROMPT = _mg_llm_assist._LLM_EXPAND_PROMPT
_LLM_SYNTH_PROMPT = _mg_llm_assist._LLM_SYNTH_PROMPT

for _mg_mod in (_mg_search, _mg_write_gate, _mg_admin, _mg_receipts, _mg_checkpoint):
    _mg_mod._bind_module_globals(globals())

tool_search = _mg_search.tool_search
_overlap_rerank = _mg_search._overlap_rerank
_integrity_flags = _mg_search._integrity_flags
tool_propose = _mg_write_gate.tool_propose
tool_approve = _mg_write_gate.tool_approve
tool_admin = _mg_admin.tool_admin
_receipt_body = _mg_receipts._receipt_body
_record_execution_receipt = _mg_receipts._record_execution_receipt
tool_execution_receipt = _mg_receipts.tool_execution_receipt



_HINDSIGHT_NETWORKS = ("world", "experience", "observation", "opinion")


def _hs_merge(resp, extra):
    """Attach Hindsight alias metadata to a normal tool result."""
    try:
        txt = resp["content"][0]["text"]
        data = json.loads(txt)
        data.update(extra)
        resp["content"][0]["text"] = json.dumps(data, ensure_ascii=True)
    except Exception:
        pass
    return resp








HANDLERS = {
    # 6 resident tools
    "memory.propose": tool_propose, "memory.approve": tool_approve,
    "memory.search": tool_search, "health.check": tool_health_check,
    "handoff.get": tool_handoff, "memory.admin": tool_admin,
    "conversation.search": tool_conversation_search,
    "knowledge.search": tool_knowledge_search,
    "archive.status": tool_archive_status,
    "retain": tool_retain, "recall": tool_recall, "reflect": tool_reflect,
    # legacy names kept callable for backward compatibility (not advertised)
    "memory.reject": tool_reject, "memory.touch": tool_touch, "memory.pin": tool_pin,
    "tier.recompute": tool_tier_recompute, "tier.list": tool_tier_list,
    "decision.log": tool_decision_log, "memory.sync": tool_memory_sync,
    "audit.report": tool_audit, "injection.mark_adopted": tool_mark_adopted,
    "memory.export": tool_export, "memory.import": tool_import,
}




def main():
    global _PROXY_START_ERROR
    if PROXY_CMD:
        try:
            _proxy_start()
        except Exception as exc:
            # Fail closed: a broken downstream must not turn the gate into an
            # ungated pass-through.
            _PROXY_START_ERROR = str(exc)
            sys.stderr.write("E_PROXY_START: %s\n" % exc)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
