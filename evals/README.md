# evals/ — 评测数据 & 固定结果（Backlog #11, 2026-12-23）

- `EVAL_MANIFEST.json`：对评测数据集（`review_tmp/`，大文件不复制，如 longmemeval 264MB）与 bundled 结果做 sha256/bytes 锚定。
- `results/`：`mg_eval_gate.py` 使用的 4 个结果文件（bundled）：
  - locomo_integrated_results.json（hit10 .7337）
  - longmem_eval_results.json（hit10 .9574）
  - collabmem_full_results.json（ok mean .8226）
  - c6_synth2_results.json（base_cov .9224）

校验：`python scripts/mg_eval_manifest.py`
`mg_eval_gate.py` 默认读 bundled results；`MG_EVAL_DIR` 可指向外部完整 review_tmp。
数据集源文件仍在 review_tmp（未复制进 skill）；manifest 的 sha256 可在换机后核对是否一致。

## 口径标注（Phase2 W6）

- **一页成绩单**：[SCORECARD.md](SCORECARD.md)（每个分数标 metric_kind、规模、可比性）
- `EVAL_MANIFEST.json` 每条 bundled result 均带 `metric_kind`，`mg_eval_gate.py` 输出也带口径标签
- 新增脚本：`mg_eval_longmem_s_full.py`（LongMemEval-S 500 题 recall_any@5/10/20 + tokens/query）、`mg_eval_collabmem_report.py`（官方 core sha256 核查 + 分动作口径报告）、`mg_eval_tokens.py`（生产库 tokens/query + 延迟采样）
- 发现并修复的评测口径 bug：Phase6 后客户端 `env={}`，评测脚本必须改用 `CLIENT_ENV.json` canonical env，否则 hybrid 关闭、LongMemEval-S recall 假性跌到 .052
