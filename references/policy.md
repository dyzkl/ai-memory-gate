# 策略文件（policy.json）

没有策略文件时，闸门的行为是**宽松默认**：允许，但 `resource_policy_check` 会老实回答 `verdict: "indeterminate"`（`configured: false`）——**"没查过"不等于"批准了"**。

## 放在哪

数据目录下的 `policy.json`（默认 `~/.ai-memory-gate/data/policy.json`），或用 `MEMORY_GATE_POLICY` 指定。文件内容变化会在下一次调用时自动重新加载，不需要重启。

## 最小可用

```json
{
  "version": 2,
  "default": "deny",
  "rules": [
    {"agent": "workbuddy", "read": ["user/**", "project/**"], "write": ["user/**"]}
  ],
  "namespaces": {
    "protected": {"write": "deny", "min_principal_tier": "externally_verified"}
  }
}
```

`default: "deny"` 是安全的一侧：没有命中的请求一律拒绝，而不是一律放行。

## 字段

| 字段 | 作用 |
|---|---|
| `default` | 没有规则命中时的答案：`allow` 或 `deny` |
| `rules[]` | `agent` × 目标 glob × `read`/`write` 列表 |
| `namespaces` | 按目标前缀生效：`write: deny`、`min_principal_tier`、`min_sensitivity` |
| `resources[]` | 按 `resource_type` / `tool` / `action` 声明的 `effect: deny` |
| `dispositions` | 敏感数据处置：`allow / redact / quarantine / block` |
| `required_approvals` | 需要外部会签的写入 |

## 三条纪律

1. **策略进版本库、走评审。** 能改 `policy.json` 的人就能放松闸门；`policy_sha256` 会暴露当时生效的是哪一版。
2. **改紧不用重启，改松要问人。** 自动重载按内容哈希判断。
3. **写坏了要失败关闭。** 解析不了的策略文件会让闸门拒绝，而不是回落到 `allow`。

## 检查

```text
memory.admin(action="policy_status")          # 当前是否已配置、默认值、sha256
memory.admin(action="policy_show")            # 原文
memory.admin(action="resource_policy_check", agent="...", resource_action="write", resource_type="memory")
memory.admin(action="policy_manifest_verify") # 策略清单签名
```
