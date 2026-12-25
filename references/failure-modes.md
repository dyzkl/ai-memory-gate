# 出错清单与处置

这里的每一条都是**设计成这样的拒绝**，不是故障。看到错误码先查这张表，不要重试同一个请求。

## 安装与连接

| 现象 | 原因 | 处置 |
|---|---|---|
| 会话里看不到六个工具 | MCP 服务器没注册，或注册了但没信任 | 跑 `scripts/install_mcp.py`，再到连接器管理页右上角"自定义连接器"点信任，**新建会话** |
| 服务器进程起来就退 | 前面还有别的 Python / 路径写错 / 数据目录不可写 | 直接跑一次 `python scripts/memory_gate_server.py`，它不读 stdin 就退是正常的；用 `python -c "import sys;print(sys.version)"` 确认版本 |
| Windows 控制台乱码 | 宿主用 GBK 解码 stdio | 服务端输出已做 ASCII 转义，正常情况不会乱码；若仍乱码，是宿主侧问题，不是数据问题 |
| 路径含空格或中文时失败 | 老版本问题，v0.31 起已测过 | 升级到 v0.31+；仍有问题请带着路径结构报缺陷 |

## 写入

| 错误码 | 含义 | 处置 |
|---|---|---|
| `E_NOT_ATOMIC` | 正文太长或多行 | 拆成多条，一条一个事实 |
| 受保护目标被拒 | 目标是 `AGENTS.md` / `SKILL.md` / `mcp.json` 这类 | 向用户复述影响，拿到明确同意后带 `acknowledge_protected=true` |
| 不可信来源被拒 | `source` 指向外部内容 | 带 `acknowledge_untrusted=true`，或先按 `claimant` 存成第三方声明 |
| 提案批不了 | 过期、被改过、已用过 | 重新 `memory.propose`，不要复用旧 `proposal_id` |
| `duplicate` | 同目标同事实已存在 | 想要"再确认一次"就带 `reconfirm=true`，不要建新行 |

## 召回

| 现象 | 含义 | 处置 |
|---|---|---|
| `E_SESSION_REQUIRED` | 缺 `session` | 补任意短名字 |
| `E_BLIND_INDEX_MIN_TOKEN` | 开了字段级加密，词少于 3 字符从未被索引 | 用 3 字以上查询；或关 vault 后重搜 |
| `E_VAULT_KEY_REQUIRED` | 有加密行但没有钥匙 | 给钥匙；闸门拒绝"只答半个库" |
| `E_VAULT_KEY_MISMATCH` | 给的钥匙不是封库那把 | 换正确的钥匙，不要尝试覆盖 |
| 0 命中但内容确实记过 | 看 `match_mode.mode` | `substring_fallback` 是慢路径；`blind_index_exact_token` 时看 `tokens_never_indexed` |
| 命中被扣下 | 状态不在默认两档 | 用 `states="ACTIVE,UNVERIFIED,STALE,DISPUTED,SUPERSEDED"` 显式要，看清为什么被扣 |

## 策略与身份

| 现象 | 含义 | 处置 |
|---|---|---|
| `verdict: "indeterminate"` | 没有加载策略文件，什么都没检查过 | 写 `policy.json`；`policy_show` 看当前生效的是哪一份 |
| `E_POLICY_DENY` | 策略明确拒绝 | 改策略要有人审，不要在运行时绕 |
| `E_PRINCIPAL_TIER` | 身份等级不够 | 换更高等级 principal，或调整策略最小值 |
| `TOOLFACE_PIN_MISMATCH` | 工具面和外部 pin 不一致 | **当作安全事件**：先确认是谁改了服务器字节，不要继续写入 |

## 链与证明

| 现象 | 含义 | 处置 |
|---|---|---|
| `chain_verify` 返回 `bounded` | 没坏，但有早期行没被重算 | 读 `verified_scope` 与 `chain_valid_reason`；`chain_valid=null` 不是失败 |
| `chain_verify` 返回 `broken` | 真的断了 | 停写，导出 `chain_anchor` 与告警，定位断点行 |
| `NOTE_UNVERIFIED` | 签名字节对，但没有可比 pin | 不是伪造；需要第三方 pin 才能升级为 `witnessed` |
| `E_PREV_ROOT_MISMATCH` | 新 checkpoint 不能接在旧 root 上 | 有人换了历史；不要覆盖，先出 `split_view_evidence` |
| `E_TSA_FAILED` | 时间戳服务不可达 | 检查网络/URL；可换 `MEMORY_GATE_TSA_URL`；**不要在失败时声称有时间戳** |

## 数据与加密

| 现象 | 含义 | 处置 |
|---|---|---|
| `undecryptable` 非空 | 有行打不开（钥匙换了或被 shred） | 看 `vault_status`；**丢钥匙等于丢数据**，没有后门 |
| 擦除后还能搜到摘要 | 擦除证明只覆盖本库 | 系统快照、云同步、外部备份要另行销毁 |
| Markdown 镜像缺失 | 有人手删了 `data/md/` | `sync` 重建；`health.check` 会一直报 `MD_MISSING` 直到修好 |
