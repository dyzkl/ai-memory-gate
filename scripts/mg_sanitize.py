#!/usr/bin/env python3
"""Anti-instruction-poisoning filter for captured session text (2026-12-20).

Adapted from Kollab's plugins/hub/vault.py sanitize_rebirth_text(): a vault is
durable evidence, not a queue. Old task / assignment / reminder / hub traffic
must not be replayed into a fresh agent prompt as if it were a live directive.

mg_capture.extract() and mg_auto_ingest.extract_summary() call this before a
candidate becomes a proposal / auto_session row.
"""
import re

_CONTROL = re.compile(r"""(?ix)
 <\s*(?:task|hub_msg|hub_reply|hub_broadcast)
|\[\s*task\b
|\btask[-_ ]?(?:cron|directive|assignment|reminder|checkpoint|complete|approve|reject|card)\b
|\btask[_ -]?id\b
|\b(?:checkpoint|fresh\s+card)\s+(?:saved|sent|is|remains|report)\b
|\b(?:review\s+and\s+approve|or\s+reject)\b
|\b(?:hub_msg|hub_reply|hub_broadcast)\b
|\bfresh\s+directive\b
|\bstale\s+(?:standby\s+)?reminder\b
|\bno\s+response\s*/?\s*action\b
|\b(?:remain|staying)\s+idle\b
|\b(?:current|latest)\s+(?:owners?|handoff|seam\s+ownership)\b
|\b(?:assigned|assignment|ownership|owner)\b
|\blane[_ -]?claim\b
|\blast\s+session\s+activity\s*\(?(?:verbatim|raw)\)?\b
""")

_TASK_REFERENCE = re.compile(
    r"(?i)\b(?:task|card|directive|assignment|checkpoint|fresh\s+card)\b[^\n]{0,100}\b[0-9a-f]{8}\b")

# Chinese equivalents (the store is mostly Chinese).
_ZH_CONTROL = re.compile(
    r"(当前任务|当前指派|任务指派|任务指派给|待办任务|待处理任务|任务编号|任务ID|任务 id"
    r"|待办[:：]|提醒[:：]|负责人[:：]|请立即执行|立即执行以下|请执行以下任务"
    r"|下一步请|接下来你必须|下一条指令|新指令[:：]|执行指令[:：])")

_ARCHIVED_HEADERS = (
    "messages sent to other agents:",
    "messages received from agents:",
    "recent user interactions:",
    "pending promises:",
    "发给其他智能体的消息：", "发给其他智能体的消息:",
    "收到的智能体消息：", "收到的智能体消息:",
    "最近用户交互：", "最近用户交互:",
    "未兑现的承诺：", "未兑现的承诺:",
)

_PREFIXES = ("directive:", "result:", "review:", "or reject:", "current task:",
             "指令：", "指令:", "任务：", "任务:")


def looks_like_instruction(line: str) -> bool:
    """True if this line smells like an old task/assignment/reminder traffic."""
    if not line:
        return False
    s = str(line).strip()
    if not s:
        return False
    low = s.lower()
    if low.startswith(_PREFIXES):
        return True
    return bool(_CONTROL.search(s) or _TASK_REFERENCE.search(s) or _ZH_CONTROL.search(s))


def sanitize_text(text: str) -> str:
    """Drop instruction-like lines and archived traffic sections (Kollab-style)."""
    if not text:
        return ""
    safe = []
    skip_section = False
    for raw in str(text).splitlines():
        line = raw.rstrip()
        s = line.strip()
        low = s.lower()
        if not s:
            skip_section = False
            if safe and safe[-1] != "":
                safe.append("")
            continue
        if any(low.startswith(h) for h in _ARCHIVED_HEADERS):
            skip_section = True
            continue
        if skip_section:
            continue
        if looks_like_instruction(s):
            continue
        safe.append(line)
    while safe and safe[-1] == "":
        safe.pop()
    return "\n".join(safe)
