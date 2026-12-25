# 见证人：从"机制跑通"到"真的有人独立见证"

这个文件是一份操作手册，不是声明。读完它你会知道：哪一步你一个人就能做完，哪一步必须**另一个组织**出现，以及为什么第二件事脚本做不到。

## 先说结论

- 一台机器上的两把钥匙 = **`self_witness`**：机制是真的，独立性是零。
- 独立性**不是**这个包能证明的东西，所以 `witness_readiness.independence_is_not_verifiable.state = "unverifiable_from_here"`。
- 谁要是告诉你"我们有 N 个独立见证人"，问他要 **N 个不同组织的名字**。设备数、进程数、kid 数都不是组织数。

## 第 1 步：本机第二把钥匙（15 分钟，一个人能做）

目的：把机制跑通，让**流程**先成立。

1. 生成第二把 Ed25519 钥匙（不是这个日志自己签出来的那把）：
   ```text
   python scripts/witness_drill.py
   ```
   它会在本机起第二个库、第二把钥匙，把"发布 checkpoint → 对方联签 → 我方验签"跑一遍，并把**它做不到的事打印出来**。看到那句话不是失败，是设计。
2. 把对方公钥写进 pin 文件（`MEMORY_GATE_WITNESS_PINS` 指向的 JSON）：
   ```json
   {"witnesses": {
      "w-lab": {"pubkey_hex": "<64 hex>", "alg": "ed25519", "source": "external"}
   }}
   ```
   `source` 是关键字段：写 `external` 表示"这把钥匙不是本日志生成的"，写 `self` 表示"是"。**不写就是 `unknown`**，而 `unknown` 永远不会被读成独立——这是故意的。
3. 发布一个 checkpoint 并请对方联签：
   ```text
   memory.admin(action="receipt_merkle", store=true)
   memory.admin(action="receipt_checkpoint_note")                  # 我方签名
   memory.admin(action="receipt_checkpoint_note_sign", encoding="cosignature/v1", time=<posix>)
   memory.admin(action="receipt_checkpoint_verify")                # verdict 必须 valid
   ```
4. 读 `policy_status.receipt_merkle.witness_readiness`：
   - `witness_mode` 应该是 `external_only`（若你只放了外部钥匙）或 `mixed`；
   - `needs` 为空；`countersigns` / `note_cosignatures` 大于 0。

做完这一步，`witness_mode` 仍然**不等于**独立。它只说明"钥匙不是我自己造的"。

## 第 2 步：第二个运营方（一个人做不到）

这一步的全部内容是**社交与流程**，没有代码可写：

1. 把见证钥匙交给一个**不是你**的组织（客户、审计方、合作方）。
2. 请他们用同一套服务器、把 `MEMORY_GATE_WITNESS_PINS` 指向**你的**公钥，于是关系是双向的，而不是单向订阅。
3. pin 通过**不经过这台机器**的通道交换（当面、带外邮件、对方官网公布）。

判据（外向可查，不是自我评价）：

- 你能说出**对方的组织名**，而不只是 kid；
- 对方能独立回答"我上次给你联签的是哪个 root、size 多少"；
- 你停掉自己的机器，对方的 pin 记录里仍有你之前的 checkpoint。

三条里有一条做不到，就别在对外材料里写"独立见证"。

## 它能买到什么，买不到什么

| 能 | 不能 |
|---|---|
| 同一个 root 上有第二个签名，**分叉需要两把钥匙而不是一把**才能藏住 | 证明两个 kid 属于两个组织 |
| 截断在**持有旧 pin 的人**眼里可见 | 阻止整条日志被删除后重建（只能让持有旧 pin 的人看见） |
| 联签失败会让 `receipt_checkpoint_verify` 变红 | 证明签名者没有被胁迫 |

## 常见误读

- **"pin 里有 3 个 kid，所以我们有 3 个见证人"** —— kid 是钥匙名。三个 kid 可以全在同一台机器上。
- **"witness_drill 全绿，所以我们是独立见证的"** —— drill 证明机制，最后一行会自己声明它证明不了独立性。
- **"`witness_mode=external_only`，所以独立"** —— 它只说钥匙来源不是本日志；组织和它无关。
- **"没有 witness 也能用"** —— 能用，但 `receipt_checkpoint_verify` 的 `witness=self_signed`，这种收据对第三方只证明"这台机器当时这么说"。
