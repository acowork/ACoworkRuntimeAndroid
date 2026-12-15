# ADR-AND-005: Android Node 远程交互式 Shell（对齐上游 ADR-130）

- **状态**：Accepted
- **日期**：2026-12-15（Accepted 同日）
- **相关**：
  - 上游 [ADR-130](../../../../ACowork/docs/adr/zh/ADR-130-device-node-remote-shell.md)（设备节点远程 Shell：协议、授权、帧、会话生命周期；**线协议 source of truth**）
  - 上游 [ADR-126](../../../../ACowork/docs/adr/zh/ADR-126-shell-soft-yield-background-jobs.md)（agent 一次性 / 后台 shell jobs——与本 ADR **无关**）
  - 本仓 [ADR-AND-001](ADR-AND-001-android-host-profiles-and-execution-backend.md)（宿主档位、`ExecutionBackend`、能力闸门）
  - 本仓 [ADR-AND-003](ADR-AND-003-independent-engine-and-spawn-contract.md)（独立引擎；只守 Gateway 协议）
  - 本仓 [ADR-AND-004](ADR-AND-004-independent-apk-deliverable.md)（APK 是宿主，不是客户端）
- **实现**：**部分落地（2026-12-15）** — `crates/acowork-android/src/node/shell/` + `proxy.rs` `/shell*`；`capability_tags` / `--no-shell` 同源；BLA-AL00 APK（`system-shell`，非 root）经远程 Gateway Desktop 开 shell **可用**。§5 勾选见下；termux / apk-sandbox / root-shell 矩阵与契约补测仍待钉。
- **EN mirror**：本仓库暂不维护 `docs/adr/en/`（与既有 AND ADR 一致）。

---

## 1. 背景与问题

上游已在 PC `acowork-node` 落地 **人机交互式远程 Shell**（ADR-130）：

```text
Desktop (xterm.js tab)
  → Gateway WS `/api/nodes/{id}/shell`   （auth: owner ∨ admin）
  → Node WS `/shell`                     （真实 PTY；1 WS = 1 子进程）
```

Android 节点今天具备的相近能力是：

| 通道 | 现状 | 是否等于 ADR-130 |
|---|---|---|
| **A** Agent 一次性 shell（`ShellTool` → `ExecutionBackend`） | termux / system-shell / root-shell 可用；apk-sandbox 拒绝 | **否**（工具调用，非交互 TTY） |
| **B** Node HTTP `/fs/browse` + MQTT 控制面 | 已有 | **否** |
| **C** 设备 SDK 桥（`android_use` 等） | 已有 | **否**（屏幕操控，非 shell） |
| **D** 交互式远程 PTY | **无** | 本 ADR 的对象 |

产品问题：

> Android 节点要不要、以及在什么边界内，像 PC node 一样支持 Desktop 侧栏/工作区打开的远程交互式 shell？

本 ADR 只回答 **决策与契约**；实现量级见先前评估（MVP 约 4–6 人周），不在此重复排期。

---

## 2. 约束（不可破）

1. **线协议跟 ADR-130，不发明第二套。** Gateway 是无状态帧桥；Desktop 已按 `proto: 1` 说话。Android node 必须能被现有 Desktop 当作「支持 shell 的 node」打开——差异只允许出现在「能不能开」与「子进程落在哪个 uid」，不允许出现在帧形状或路径上。
2. **实现独立（ADR-AND-003）。** 不 path/git 依赖、不链接上游 `acowork-node` crate；可对照其 `shell/*` 抄契约，不可把 PC 二进制当 sidecar 默认路径。
3. **Runtime 永不 uid 0（ADR-AND-001 / AGENTS.md）。** 提权只发生在 agent 工具调用路径的 ephemeral `su -c`；**不得**为远程 shell 拉起一个持有 Gateway/LLM 密钥环境的常驻 root PTY。
4. **远程 shell 不可编程化（ADR-130 D8）。** 不注册 MCP / builtin / Intent；不经 MQTT 控制面暴露；agent 不得「代开」远程 shell。
5. **授权只在 Gateway（ADR-130 D1/D2）。** Node 只校验 `X-ACowork-Node-Token`；`X-ACowork-Subject` 仅审计。不在设备上重算 owner/admin。
6. **与 A 通道解耦。** 既有 `ExecutionBackend` 的按命令分类 / Opaque fail-closed / 写锁回滚 **不**套用到交互式字节流；也不得为了开 PTY 而放宽 A 通道闸门。

---

## 3. 决策

### 3.1 做：Android Node 实现 ADR-130 的 Node 半边

| # | 决策 | 结论 |
|---|---|---|
| D1 | 要不要做 | **做。** Android 作为集群一等节点，排障与人工操作需要与 PC 同形的人机终端通道。 |
| D2 | 协议 | **字节级对齐 ADR-130**：`GET /shell`（WS）、`GET /shell/sessions`、`DELETE /shell/sessions/{sid}`；binary = TTY 字节；text JSON = `ready` / `resize` / `ping`/`pong` / `exit` / `error`；握手查询 `cols`/`rows`/`cwd`；`ready.proto = 1`。 |
| D3 | 能力位 | 可开时在 `NodeInfo.capabilities` / enroll 中加入字面量 **`"shell"`**（与 PC 同源）。与现有 `android:host-profile:*` / `android:cap:*` **并存**，不互相替代。`"shell"` 与 `/shell` 路由必须读同一配置开关（ADR-130 §1.3 不变量 5）。 |
| D4 | 关断 | Node 侧配置 / 旗标（名称实现期定，语义对齐 `--no-shell`）：关则 **不广播 `"shell"`** 且路由 404/等同「无此能力」。Gateway 总开关已有，本仓不重复发明。 |
| D5 | 会话模型 | 1 WS = 1 PTY；节点并发上限 **4**（与 PC 同）；tab 关即会话亡；帧内容永不入日志；子进程环境白名单，**剔除一切 `ACOWORK_*`**。 |
| D6 | 客户端 | **不做手机上的终端 UI**（ADR-130 §1.4「不做移动端客户端」仍然成立）。操作面仍是 Desktop；本仓 APK 是宿主（ADR-AND-004），不是 shell 客户端。 |

### 3.2 哪些宿主档广播 `"shell"`（首期）

| 宿主档（ADR-AND-001） | 广播 `"shell"`？ | 子进程身份 | 说明 |
|---|---|---|---|
| **termux** | **是**（默认开，可 `--no-shell`） | Termux / `$PREFIX` 用户 shell（bash 优先） | 首期主路径 |
| **system-shell** | **是**（默认开，可 `--no-shell`） | `/system/bin/sh`（mksh）等探测到的非 root shell | 首期主路径 |
| **apk-sandbox** | **否** | — | 今日 `AppSandboxBackend` 拒绝 exec；首期保持「无 shell 能力」→ Gateway 下发 `shell_access: node_unsupported`。内嵌 mksh 的受限 app-uid TTY **单开后续 ADR / 修订本 ADR**，不在首期偷渡 |
| **root-shell** | **条件是** | **仅非 root 登录 shell**（与 system-shell 同 uid 语义） | **禁止** `su` / Magisk 域交互式 PTY。若探测表明除 root 外没有可用登录 shell，则 **不广播** `"shell"` |

判据写进代码时必须可测：`capabilities` 含 `"shell"` ⟺ `/shell` 握手在鉴权通过后会进入 PTY 拉起路径（失败以 `shell_spawn_failed` 结束，而不是静默 409）。

### 3.3 安全模型（交互面 ≠ 工具面）

| 轴 | Agent 一次性 shell（A） | 远程交互式 shell（本 ADR） |
|---|---|---|
| 调用者 | LLM 工具 | 已通过 Gateway `can_shell` 的人类 |
| 进程 | `sh -s`，stdin 脚本后关闭 | 真实 PTY，长期双向 |
| 闸门 | 命令分类 + Opaque fail-closed + 能力 + 审批 + 回滚 | **会话级**：能开则整会话在声明的 uid/cwd 内自由交互；**不**按键分类 |
| 提权 | 允许 ephemeral `su -c`（root-shell 档） | **禁止**会话内默认 root；不提供「点一下变 root PTY」 |
| 审计 | 命令摘要 / 能力 / 结果 | `node_id` / `session_id` / `subject` / 字节计数 / 时长 / `exit.reason`——**无帧内容** |
| 硬禁 | ADR-AND-001 §4.6.3 列表 | 仍禁止把本 ADR 做成绕过硬禁的可编程入口；交互面靠「谁能开会话」收窄，不靠逐行拒绝 |

**会话打开时的本地就绪**（设备侧，与 Gateway 归属判定合取）：

- 本档允许广播 `"shell"`（§3.2）；
- 开关未关；
- 槽位未满；
- `cwd` 若给出：必须是本机绝对路径且为目录，否则 `shell_spawn_failed`（对齐 ADR-130 §7.1，禁止静默回落 `$HOME`）。

不在设备侧重做 owner 判定。

### 3.4 HTTP 面怎么长出来

今日 [proxy.rs](../../../crates/acowork-android/src/node/proxy.rs) 是手写 TCP HTTP（`/health`、`/fs/browse`、改名、agent 反代），**无 WebSocket**。

裁定：

1. **在 Node 的 `http_endpoint`（默认 `:19900`）上增加 ADR-130 路由**，与现有 browse/反代共存。
2. 实现可选用：给现有 listener 补 upgrade，或把 proxy 迁到能原生 WS 的栈——**产品契约不变**；选栈是实现细节，但必须在落地 PR 里用契约测试钉住帧与会话状态机（对齐 ADR-130 §5–§6 的精神：状态机是契约）。
3. **不**把 shell 挂到 agent loopback 端口上（那是 Runtime，不是 Node）。

### 3.5 与上游 / Desktop 的边界

| 层 | 本仓是否改 | 说明 |
|---|---|---|
| Gateway `shell_proxy` | **否**（预期） | 已按能力位与路径工作；Android 广播 `"shell"` 即出现在 `shell_access` |
| Desktop xterm / tab | **否**（预期） | 已按 node 打开；Android 差异只体现在灰显原因（`node_unsupported` vs `granted`） |
| 本仓 Node | **是** | 本 ADR 的实现主体 |
| 上游协议文档 | 可选跟进 | `/shell` 尚未写入 `docs/protocols/*/http.md` 时，以 ADR-130 为准 |

若日后 Gateway/Desktop 发现 Android 特有文案需求（例如「APK 节点不支持 shell」），在**上游**改文案，不在本仓复制一套 `shell_access` 枚举。

### 3.6 明确不做（首期）

- 不做 APK 沙箱档交互式 shell（见 §3.2）。
- 不做交互式 root / `su` PTY。
- 不做手机端终端 Activity / 把 APK 当 shell 客户端。
- 不做把远程 shell 接到 agent / MCP / MQTT。
- 不做命令录制回放、会话跨进程恢复、跨节点配额（与 ADR-130 §1.4 一致）。
- 不做「伪交互」（纯管道假装 TTY）冒充 `"shell"`——没有 PTY 就不要广播该能力。

---

## 4. 后果

**正面**

- Android 节点在 Desktop 上获得与 PC 同形的排障通道；用户不必另开 SSH/adb。
- 协议复用使 Gateway/Desktop 零改或微改；本仓工作量集中在 Node 半边与档位策略。
- 与 A 通道拆开，避免为了交互体验挖空 Opaque fail-closed。

**承担**

- 新增长期连接类型与 PTY 依赖（`portable-pty` 或等价）；NDK / SELinux / `/dev/ptmx` 权限必须真机验证，失败则该档不广播 `"shell"`，而不是降级成假 TTY。
- 交互面的安全边界从「命令分类」换成「谁能开会话 + 子进程 uid」——文档与审计必须写清，避免评审误以为 A 闸门仍罩着击键流。
- 手写 proxy 补 WS 或迁栈，都是对 `:19900` 关键口面的结构性改动，需回归 `/fs/browse` 与 agent 反代。

**有意留下的缺口**

- apk-sandbox 用户仍只能靠设备桥工具与 `/fs/browse`，不能开远程 TTY。
- root 设备上的「进 magisk 域敲命令」仍只走 agent 工具面的审批链，不走人机 PTY。

---

## 5. 验证（接受本 ADR 时必须可指出的证据）

契约级（可在无设备或模拟 PTY 上先钉）：

1. ✅ 握手查询与 `ready`/`resize`/`exit` 帧形状与 ADR-130 `proto: 1` 一致（`shell/protocol.rs` 单测钉字段名与枚举）。
2. ✅ `"shell"` 能力与 offer 同源开关（`capability_tags` + `shell_offer`；`--no-shell` 抑制 tag；关断时 sessions HTTP → 409 `shell_not_supported`）。路由与 tag 共用 `ShellRuntime::advertise()`。
3. ✅ 环境白名单剔 `ACOWORK_*`（`shell/pty` 单测）；审计契约为「不记帧内容」（实现未写帧入日志）。
4. ✅ 并发上限 4（`MAX_SESSIONS_PER_NODE` + registry 单测）；HTTP 满槽 → 429（`proxy` 路径）。
5. ✅ 相对 `cwd` 拒绝（`resolve_cwd` 单测）；绝对但非目录在会话内 `shell_spawn_failed`。

真机级（接受实现时）：

6. ⬜ termux：未测。✅ **system-shell**（BLA-AL00 APK Node，远程 Gateway，Desktop 开 shell 可用，2026-12-15）。resize / `exit` 码 / 断线收槽仍建议在 Desktop 再点一次留证。
7. ⬜ apk-sandbox 构建：**不**出现 `"shell"`（单测已钉 offer；真机沙箱档 APK 未另装验证）。
8. ⬜ root-shell：无 root 设备；逻辑为「仅非 root 登录 shell」（`offer.rs`）。

---

## 6. 预期实现落点（非规范性，便于拆 PR）

| 区域 | 路径（预期） |
|---|---|
| 能力 tags + 开关 | [`crates/acowork-android/src/node/tags.rs`](../../../crates/acowork-android/src/node/tags.rs)、enroll/info 组装 |
| WS + 路由 | [`crates/acowork-android/src/node/proxy.rs`](../../../crates/acowork-android/src/node/proxy.rs) 或并列 `node/shell/` |
| PTY / 会话状态机 | 新模块 `crates/acowork-android/src/node/shell/`（对照上游，不链接） |
| CLI 关断 | `acowork-android serve` 旗标 / 配置 |
| 文档 | 本 ADR；实现合并时回写 README「能力」小节一句 |

**禁止**：改 [`host/commands.rs`](../../../crates/acowork-android/src/host/commands.rs) 分类器「顺便」放行交互脚本；禁止在 vendor `shell.rs` 里挂远程会话。

---

## 7. 开放项（不阻塞 Accepted，但阻塞对应实现切片）

| ID | 问题 | 默认倾向 | 谁关 |
|---|---|---|---|
| O1 | apk-sandbox 是否二期用内嵌 mksh 开 app-uid TTY | 另案；首期否 | 产品 + 修订本 ADR |
| O2 | PTY 库选型（`portable-pty` vs 自建 pts）与 NDK 可行性 | ✅ 真机 `portable-pty` 可用（BLA-AL00）；保持该选型 | 已关 |
| O3 | proxy 手写 upgrade vs 迁 axum/hyper | ✅ 现有 listener 上手写 101 + `from_raw_socket`；未迁栈 | 已关（可再议） |
| O4 | root-shell 在「仅有 root、无普通登录 shell」时的产品文案 | 不广播 + Desktop 已有 `node_unsupported` | 无需本仓文案 |

---

## 8. 状态流转

- **Proposed** → **Accepted**（2026-12-15）：§3.2 档位表与 §3.3「交互面不跑逐行分类」按开工确认冻结。
- **部分落地 / Done**：在文首「实现」栏改为具体 commit / 模块，并勾掉 §5 证据。
