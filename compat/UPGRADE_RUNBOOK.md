# Upgrade runbook · 外部产品升级守门（P2）

> 原则：**永远不自动升级**。升级 = finding → 读 changelog → canary 验证 → 人工批准 → 改 pin → 回归。

## 0. 例行守门（每次 release 自动）

- `mg release` 末尾 `mg evolve scan` 会调用 `l4_compat`：
  - **P1 `VERSION_DRIFT: <name> installed x != pin y`** → 有未受控的版本变化
  - **P2 `TOOLFACE_CHANGED_SINCE_SNAPSHOT`** → 我们自己的工具契约变了但快照没更新
- `mg evolve compat` → 表格：installed / pin / status（match · drift · not_installed · unpinned）
- `mg evolve compat --watch` → 同时打印每个产品的 watch（release feed URL）
- `mg evolve compat --probe` → 真 import 外部产品 API 跑一次（Kollab CrystalStore）
- 状态写到 `research/selfcheck/compat_latest.json`；快照 `compat/toolface.json` 由 `--snapshot` 写

## 1. 升级前：确认「该不该升」

1. 读 changelog / release notes（`compat.json` 的 `watch` URL），列出与你依赖面相关的变更。
2. 没有必须的能力 → **不升**（0.33→0.34 只是模型目录 + 小修，所以当时没升）。
3. 记录 0.34.0 教训：`uv pip install kollab==0.34.0` 会把 9 个 `kollabor-*` 子包拉到 0.35.0（版本错配）。
   → **升级 kollab 要升整套**：`uv pip install <venv> kollab==<version>` 并验证所有 `kollab*` 包版本一致。
4. **禁止** `pip install -U kollab`：PyPI 同名 `kollab` 最高只到 0.16.8（旧项目）。

## 2. Canary 步骤（生产 venv 不动）

```powershell
# 1) 备份记录 + checkpoint
mg checkpoint create --name pre-kollab-<ver>

# 2) 复制生产 venv → canary
Copy-Item "$HOME\.kollab-venv314" "$HOME\.kollab-venv-canary" -Recurse -Force

# 3) 用 uv 安装目标版本（用 0.12.3 的 uv 才会解析到新包；旧 uv 0.11 也试过可解析）
C:\Users\dengy\.local\bin\uv.exe pip install --python "$HOME\.kollab-venv-canary\Scripts\python.exe" kollab==<version>

# 4) 跑契约测试
& "$HOME\.kollab-venv-canary\Scripts\python.exe" -c "import sys; sys.argv=['kollab','--version']; from kollabor_cli_main import cli_main; cli_main()"
& "$HOME\.kollab-venv-canary\Scripts\python.exe" -c "import sys; sys.argv=['kollab','--hub','status']; from kollabor_cli_main import cli_main; cli_main()"
$env:KOLLAB_SP="$HOME\.kollab-venv-canary\Lib\site-packages"; mg evolve compat --probe; Remove-Item Env:KOLLAB_SP
mg_crystal_bridge.py scan --vault <vault>
mg_acceptance.py   # 13/13
mg evolve scan
```

- 校验版本一致：`kollab` + `kollabor-agent/ai/config/engine/events/plugins/rpc/tui/webui` 全部同版本。
- `KOLLAB_PROBE`: 期望 `crystalstore=True get_all=True`；若读 sample vault 抛错也记录（当前 0.33/0.35 都有 cp936 读 UTF-8 的 GBK 解码问题 → 我们走 `fallback_parse`）。

## 3. 通过才切换

```powershell
Copy-Item "$HOME\.kollab-venv314" "$HOME\.kollab-backup-venv-<oldver>" -Recurse -Force
C:\Users\dengy\.local\bin\uv.exe pip install --python "$HOME\.kollab-venv314\Scripts\python.exe" kollab==<version>
Remove-Item "$HOME\.kollab-venv-canary" -Recurse -Force
```

然后改 `compat/compat.json` 的 `pin` → `<version>`，`mg evolve compat` 确认 match，
`mg maintain --note ...` → `mg_eval_fullchain.py` → `refresh eval manifest` → `mg maintain` →
`mg release --note ...` → `mg evolve scan --commit-baseline`。

**升级记录**追加到 `compat/upgrades.jsonl`（见下）。

## 4. 失败回滚

- 把 `~/.kollab-backup-venv-<oldver>` 拷回 `~/.kollab-venv314`（或改名换回）
- `compat/compat.json` 的 pin 改回旧版本，`mg evolve compat` 确认 match
- `mg evolve signal --offline --name <topic> --text "<发现>"` 记录本次失败

## 5. 记录格式（compat/upgrades.jsonl）

```json
{"ts":"2026-12-25","product":"kollab","from":"0.33.0","to":"0.35.0","canary_ok":true,
 "checks":["cli --version","hub status","compat --probe","crystal bridge scan","acceptance 13/13"],
 "backup":"~/.kollab-backup-venv-0.33.0","note":"0.34.0 单独装会拉 0.35 子包；整套 0.35.0"}
```
