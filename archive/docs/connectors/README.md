# connectors — 对话源（三库的原料入口）

一个 connector 把某个客户端的历史会话导入 `conversation.db`（session / event 表）。
导入后由 `mg_build.py l1 → l2 → l3` 派生 knowledge.db。

## 已有 4 个来源（`source_registry`，root_path 实测）

| source | 根路径 | 存储 |
|---|---|---|
| harness | `C:\Users\dengy\.dsh\sessions` | DSH 会话文件 |
| workbuddy | `C:\Users\dengy\.workbuddy\projects` | workbuddy 项目会话 |
| marvis | `...\Tencent\Marvis\User\<id>\database\data.db` | SQLite |
| lobsterai | `...\LobsterAI\dsh-profile\sessions` | zstd-jsonl（`ingest_lobster.py` 已实测） |

（这 4 个 importer 当时是临时脚本，写在 `review_tmp/`：`ingest_lobster.py` 等；还没全部收编进 skill——见待办。）

## connector 规范（要新来源时照这个写）

```python
# connectors/<name>.py
NAME     = "mysource"          # source（会写进 source_registry.source / session.source）
DB_ID    = "mysource-main"     # source_registry 的 db_id（主键）
PRODUCT  = "MySource"
ROOT     = r"C:\path\to\sessions"
STORAGE  = "jsonl"             # 或 sqlite / zstd-jsonl ...
```

导出的每一行（event）填 `conversation.db.event` 的列：
`event_uid`（唯一，建议 sha1(source|db_id|src_session_id|seq|seq_sub)[:20]）、
`source`、`db_id`、`session_uid`、`src_session_id`、`seq`、`seq_sub`、
`event_type`、`event_layer`、`role`、`turn`、`step`、`call_id`、`tool_name`、`parent_uid`、
`ref_uids`、`content`、`content_len`、`event_time`、`payload`、`source_ref`、`src_line`、`ingested_at`。

session 一行：`session_uid`（建议 sha1(source|src_session_id)[:16]）、`source`、`db_id`、`src_session_id`、
`product`、`title`、`cwd`、`created_at`、`started_at`、`ended_at`、`event_count`、`source_ref`、`ingested_at`、`project`。

要求：
- **幂等**：UNIQUE(source, db_id, src_session_id) 与 event_uid UNIQUE 以 `INSERT OR IGNORE` 落库；
- 记 `ingest_state`（db_id / src_session_id / last_seq / rows_written / status ...）；
- 别改 `content`（原样保留），只做导入；
- 导入器不要联网。

导完：
```
python scripts/mg_build.py l1 --limit 500
python scripts/mg_build.py l2 --limit 200
python scripts/mg_build.py l3
```
