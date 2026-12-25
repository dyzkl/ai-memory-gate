#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Marvis 桥接部署前置/后置自检 (preflight).

覆盖 2026-12-15 部署中暴露的三类静默失败：
  1. 技能文件已落盘但 Marvis 运行时索引未重建 -> 技能"存在但不可用"。
  2. Marvis mcp_config.json / mcp_servers.json 的解释器路径随版本升级失效 -> MCP 静默消失。
  3. stdio server 的 cwd 未指向源码父目录 -> ModuleNotFoundError。

用法:
    python marvis_preflight.py                # 只检查
    python marvis_preflight.py --sync          # 检查并将 SKILL.md 同步到两处技能目录

退出码: 0 = 全部通过(或仅告警), 1 = 存在阻断项。
"""
import argparse
import glob
import json
import os
import re
import shutil
import sys

HOME = os.path.expanduser("~")
SKILL_SRC = os.path.join(HOME, ".workbuddy", "skills", "memory-gate", "SKILL.md")
SKILL_MIRRORS = [
    os.path.join(HOME, ".marvis", "skills", "custom", "memory-gate", "SKILL.md"),
    os.path.join(
        os.environ.get("APPDATA", ""),
        "Tencent", "Marvis", "User", "*", "skills", "custom", "memory-gate", "SKILL.md",
    ),
]
MCP_JSONS = [
    os.path.join(os.environ.get("APPDATA", ""), "Tencent", "Marvis", "mcp_config.json"),
    os.path.join(os.environ.get("APPDATA", ""), "Tencent", "Marvis", "mcp_servers.json"),
]
POLICY = os.path.join(HOME, ".ai-memory-gate", "data", "policy.json")

FAIL = []
WARN = []


def say(kind, msg):
    icon = {"ok": "[ok]  ", "warn": "[warn]", "fail": "[FAIL]"}.get(kind, "[info]")
    print("%s %s" % (icon, msg))
    if kind == "fail":
        FAIL.append(msg)
    elif kind == "warn":
        WARN.append(msg)


def check_frontmatter(path):
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not m:
        say("fail", "%s: 缺少合法 YAML frontmatter" % path)
        return
    head = m.group(1)
    for key in ("name:", "description:"):
        if key not in head:
            say("fail", "%s: frontmatter 缺少 %s" % (path, key))
            return
    say("ok", "frontmatter 合法: %s" % path)


def sync_mirrors():
    if not os.path.exists(SKILL_SRC):
        say("fail", "源 SKILL.md 不存在: %s" % SKILL_SRC)
        return
    check_frontmatter(SKILL_SRC)
    targets = []
    for pat in SKILL_MIRRORS:
        hits = glob.glob(pat) if "*" in pat else ([pat] if os.path.exists(pat) else [pat])
        targets.extend(hits)
    for dst in targets:
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.exists(dst) and open(dst, "r", encoding="utf-8").read() == open(
                SKILL_SRC, "r", encoding="utf-8"
            ).read():
                say("ok", "已同步，无需更新: %s" % dst)
                continue
            if os.path.exists(dst):
                shutil.copy2(dst, dst + ".bak-preflight")
            shutil.copy2(SKILL_SRC, dst)
            say("ok", "已同步: %s" % dst)
        except Exception as exc:  # noqa: BLE001
            say("fail", "同步失败 %s: %s" % (dst, exc))


def check_policy():
    if not os.path.exists(POLICY):
        say("warn", "policy.json 不存在: %s" % POLICY)
        return
    try:
        data = json.load(open(POLICY, "r", encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        say("fail", "policy.json 非法 JSON: %s" % exc)
        return
    agents = [r.get("agent") for r in data.get("rules", [])]
    if "marvis" in agents:
        rule = [r for r in data["rules"] if r.get("agent") == "marvis"][0]
        say("ok", "policy 已授权 marvis, write=%s" % ",".join(rule.get("write", [])))
    else:
        say("fail", "policy 未授权 marvis，桥接将 E_POLICY_DENY；现有 agents=%s" % agents)


def read_json(path):
    """Marvis 自己写的 MCP 配置带 UTF-8 BOM，必须用 utf-8-sig 读取。"""
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def check_mcp():
    for path in MCP_JSONS:
        if not os.path.exists(path):
            say("warn", "MCP 配置不存在: %s" % path)
            continue
        try:
            data = read_json(path)
        except Exception as exc:  # noqa: BLE001
            say("fail", "%s 非法 JSON: %s" % (os.path.basename(path), exc))
            continue
        servers = data.get("mcpServers", {})
        if not servers:
            say("warn", "%s 无 mcpServers" % os.path.basename(path))
            continue
        for name, cfg in servers.items():
            cmd = cfg.get("command", "")
            cwd = cfg.get("cwd", "")
            if cmd and not os.path.exists(cmd):
                say("fail", "%s/%s: command 不存在(解释器已随版本升级失效?): %s"
                    % (os.path.basename(path), name, cmd))
            else:
                say("ok", "%s/%s: command 存在" % (os.path.basename(path), name))
            if cwd and not os.path.isdir(cwd):
                say("fail", "%s/%s: cwd 不存在: %s" % (os.path.basename(path), name, cwd))
            args = cfg.get("args", [])
            if "-m" in args and cwd:
                mod = args[args.index("-m") + 1]
                top = mod.split(".")[0]
                if os.path.isdir(cwd) and not os.path.isdir(os.path.join(cwd, top)):
                    say("fail", "%s/%s: cwd 下找不到包 '%s'，应指向源码父目录"
                        % (os.path.basename(path), name, top))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sync", action="store_true", help="同时把 SKILL.md 同步到 Marvis 技能目录")
    ns = ap.parse_args()

    print("=== 1. 技能文件 ===")
    if ns.sync:
        sync_mirrors()
    elif os.path.exists(SKILL_SRC):
        check_frontmatter(SKILL_SRC)
    else:
        say("fail", "源 SKILL.md 不存在: %s" % SKILL_SRC)

    print("\n=== 2. 记忆库策略 ===")
    check_policy()

    print("\n=== 3. Marvis MCP 配置 ===")
    check_mcp()

    print("\n=== 4. 必须人工执行的最后一步 ===")
    print("   在 Marvis 内触发技能市场重扫 (refresh_skill_market)，")
    print("   成功标志: registered=true 且 custom 计数 +1。不做这一步，技能不会被检索到。")

    print("\n=== 汇总 ===")
    print("阻断项: %d  告警: %d" % (len(FAIL), len(WARN)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
