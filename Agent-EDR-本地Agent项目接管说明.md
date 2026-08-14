# Agent EDR：本地 Windows Agent 项目接管说明

> 用途：将本文放到本地 `agent-edr` 仓库根目录，交给本地 Codex/Agent 阅读并继续开发。
>
> 当前阶段：M0 离线骨架已经完成；下一阶段应先完成 Windows 构建验证，再实现 M1「Tool Call → 根进程 → ETW Process Start」确定性闭环。

---

## 0. 本地 Agent 首要指令

你正在接管一个 Windows Agent Security / Agent EDR 工程。不要脱离现有架构重新生成一个平行项目，也不要一次性实现所有模块。

请遵守以下工作顺序：

1. 阅读本文以及仓库中的 `README.md`、`docs/architecture.md`、`docs/milestones.md`。
2. 检查仓库实际文件和 Git 状态，事实以本地文件为准。
3. 在 Windows 原生环境运行 `scripts/build.ps1`，解决 M0 的编译和测试问题。
4. 保证现有离线测试全部通过，不能为了接入 ETW 删除已有因果归属测试。
5. 然后只推进 M1：实现 Execution Broker 与进程 ETW 采集的最小闭环。
6. 每次改动后展示 `git diff`、构建结果、测试结果和仍未验证的假设。
7. 未经确认，不实现文件 Minifilter、驱动、WFP、Neo4j、复杂 UI 或自动处置。

### 第一轮推荐任务

```text
先阅读 Agent-EDR-本地Agent项目接管说明.md、README.md、
docs/architecture.md 和 docs/milestones.md。

第一步：检查项目结构和 Git 状态，在 Windows 原生 PowerShell 中运行
scripts/build.ps1，修复所有 M0 编译/测试问题，但不要改变现有数据模型的
核心语义。

第二步：检查 Windows 平台占位模块，给出 M1 的最小实现计划。计划必须覆盖：
1. CreateProcessW(CREATE_SUSPENDED)；
2. 在 ResumeThread 前持久化 execution binding；
3. ETW Process Start 实时订阅与 TDH 解析；
4. PID + start time / ProcessKey 到 process_uid 的解析；
5. tool_call_uid 到 root_process_uid 的确定性绑定；
6. ETW 丢事件与失败状态可见；
7. 并发 Tool Call 和 PID 复用回归测试。

计划经确认后再实现 M1。暂时不要做文件、网络、DNS、服务、数据库和 UI。
```

---

## 1. 项目是什么

项目名称：`Agent EDR`

远程仓库：`https://github.com/DLRB888/agent-edr`

项目目标：

> 将 AI Agent 的 Session、Turn、Message、Tool Call 与 Windows 上实际发生的进程、文件、注册表、DNS、网络、服务等终端行为建立可验证的因果关系；当终端检测规则命中危险行为时，能够反向定位到具体会话、具体消息和具体 Tool Call。

系统必须同时回答两个方向的问题：

```text
正向：某个 Tool Call 在终端上实际做了什么？

Session
→ Turn
→ Tool Call
→ 根进程
→ 子进程
→ 文件/网络/服务行为
→ Finding

反向：某条危险终端告警来自哪次 Agent 会话？

Finding
→ 证据事件
→ 行为进程
→ 根进程
→ Tool Call
→ Message/Turn
→ Session
```

这不是单纯的「ETW 日志转 JSON」项目。核心工程问题是：

> 在 Agent Tool Execution 边界生成可追踪身份，将 `tool_call_uid` 与真实根进程实例确定性绑定，再通过进程实例 UID 和系统对象 UID，把终端行为连接成有证据的关系图。

---

## 2. 第一性原理：三层必须分开

### 2.1 ETW：提供系统事实

ETW负责回答：Windows 实际观察到了什么？

例如：

```text
PID 4132 创建了 PID 5260
PID 5260 写入 C:\Temp\payload.exe
PID 5260 查询 example.com
PID 5260 连接 203.0.113.10:443
```

ETW事件是证据来源，但ETW原始字段可能因 Provider、Event ID、Version、Opcode 和操作系统版本而变化。

约束：

- 不能仅按 Event ID 判断事件含义；
- 映射键至少考虑 `Provider GUID + Event ID + Version + Task + Opcode`；
- 必须保存原始事件来源坐标；
- 必须记录丢事件计数；
- 没有采集到对应事件时，不能凭 Tool 参数虚构行为。

### 2.2 OCSF：统一事件语义

OCSF负责回答：如何用统一语言表达事实？

```text
actor.process --Launch--> process
actor.process --Write--> file
actor.process --Query--> domain
actor.process --Connect--> network_endpoint
actor.process --Create--> windows_service
```

项目固定以 OCSF `1.9.0` 为当前基线。

OCSF解决字段、对象和活动的统一表达，但不自动证明两个事件之间存在因果关系。

### 2.3 关系图：连接有身份、有证据的事实

关系图由稳定实体和有证据的边组成：

```text
图边 = source_uid
     + relation
     + target_uid
     + evidence_event_uid
     + timestamp
     + correlation_method
     + correlation_confidence
```

例如：

```text
call-23 --Executes[binding-72]--> proc-100
proc-100 --ProcessCreate[event-1]--> proc-200
proc-200 --Write[event-2]--> file-300
```

图不是根据节点名称、显示位置或时间接近程度生成的，而是不同事件通过相同稳定 UID 首尾连接后的投影。

---

## 3. 核心因果链

```mermaid
flowchart TD
    S["Session"] -->|HasTurn| T["Turn"]
    T -->|Invokes| C["Tool Call"]
    C -->|Executes| R["Root Process"]
    R -->|ProcessCreate| P["Child Process"]
    P -->|Write| F["File"]
    P -->|DnsQuery| D["Domain"]
    P -->|Connect| N["Network Endpoint"]
    P -->|CreateService| V["Windows Service"]
```

其中最重要、最难替代的一条边是：

```text
Tool Call --Executes--> Root Process
```

如果这条边只使用 pre-hook/post-hook 时间窗口推测，那么多个 Tool Call 并发时必然可能串线。正确机制是通过 Execution Broker 直接创建工具进程并获得根 PID/进程句柄。

---

## 4. Execution Broker 设计

Agent不应直接随意创建工具进程。第一版统一经过本地 C++ Execution Broker：

```text
Agent Runtime
→ Tool Call Hook
→ Execution Broker
→ CreateProcessW
→ Tool Root Process
```

推荐流程：

```text
1. Agent生成 session_uid / turn_uid / message_uid / tool_call_uid
2. Broker生成 execution_uid
3. CreateProcessW(CREATE_SUSPENDED)
4. Broker获得 PID、进程句柄、主线程句柄、创建时间
5. 在持久化层写入 ExecutionBinding
6. 持久化成功后才 ResumeThread
7. ETW接收真实 Process Start
8. Entity Resolver把 Binding 与 Process Start 合并
9. 得到 tool_call_uid → root_process_uid
```

必须满足：

- Binding持久化失败时，不允许无记录地恢复子进程执行；
- 命令行缓冲区必须满足 `CreateProcessW` 的可写要求；
- 句柄使用RAII管理；
- 正确处理创建失败、恢复失败、进程提前退出和超时；
- 后续可以将每次Execution加入独立Job Object，但M1暂不扩展响应功能。

建议 Binding 数据：

```json
{
  "event_type": "execution_binding",
  "device_uid": "host-01",
  "boot_uid": "boot-01",
  "session_uid": "session-01",
  "turn_uid": "turn-08",
  "message_uid": "message-15",
  "tool_call_uid": "call-23",
  "execution_uid": "exec-72",
  "pid": 5260,
  "process_start_time": 1786523400123,
  "image": "powershell.exe"
}
```

---

## 5. 稳定实体身份

### 5.1 进程

PID会复用，所以不能使用以下键：

```text
错误：device_uid + pid
```

进程实例 UID：

```text
优先：
process_uid = hash(device_uid + boot_uid + ETW_ProcessKey)

降级：
process_uid = hash(device_uid + boot_uid + pid + process_start_time)
```

说明：

- `ProcessGuid` 是 Sysmon 概念，不能假定纯ETW天然提供；
- ETW ProcessKey 是否可用、在哪个事件版本可用，需要在目标 Windows版本上实测；
- 如果降级使用 PID + StartTime，必须明确精度和匹配容差；
- 不允许只用映像名、命令行或时间窗口作为进程身份。

### 5.2 文件

```text
优先：volume identity + file ID
中间解析：FileObject/FileKey → path
降级：规范化路径实体
```

路径实体只能证明“同一路径”，不能严格证明重命名前后是同一个物理文件。

### 5.3 网络流

```text
flow_uid = hash(
    process_uid + protocol
    + src_ip + src_port
    + dst_ip + dst_port
    + connect_time
)
```

### 5.4 Agent上下文

必须保留：

```text
session_uid
turn_uid
message_uid
tool_call_uid
execution_uid
conversation_location
root_process_uid
correlation_method
correlation_confidence
```

同一 Tool Call 如果重试执行，每次必须生成新的 `execution_uid`。

---

## 6. OCSF主谓宾映射

### 6.1 进程创建

```text
主体：actor.process
谓语：ProcessCreate / Launch
客体：process
```

```text
parent_process_uid --ProcessCreate[event_uid]--> child_process_uid
```

### 6.2 文件行为

```text
主体：actor.process
谓语：Create / Read / Write / Delete / Rename
客体：file
```

### 6.3 DNS

应区分：

```text
process --DnsQuery--> domain
domain --ResolveTo--> ip
```

不能把“查询域名”和“连接IP”混成一件事。

### 6.4 网络连接

```text
process --Connect--> network_endpoint
```

需要保留协议、源/目标地址端口以及flow_uid。

### 6.5 Windows服务

```text
process --CreateService--> windows_service
windows_service --Starts--> process
```

第二条边可能跨时间、跨进程，属于后续断链修复场景，不能伪装成普通父子进程关系。

### 6.6 Agent归因扩展

标准终端行为尽可能使用 OCSF Core。Agent EDR 特有字段在MVP阶段放入：

```json
{
  "unmapped": {
    "eadr": {
      "session_uid": "session-01",
      "turn_uid": "turn-08",
      "message_uid": "message-15",
      "tool_call_uid": "call-23",
      "execution_uid": "exec-72",
      "root_process_uid": "process-abcd",
      "correlation_method": "execution_broker",
      "correlation_confidence": "exact"
    }
  }
}
```

当前代码中的 `9901/9902` 是实验阶段的 EADR 扩展编号，不属于 OCSF Core。正式发布前必须定义独立 Extension并执行Schema校验，不能把实验编号描述成官方标准。

---

## 7. 关联可信度

| 等级 | 依据 | 允许的结论 |
|---|---|---|
| `exact` | Broker直接绑定根进程实例 | 确定属于该Execution |
| `inherited` | 已绑定父进程创建子进程 | 强因果继承 |
| `object-linked` | 计划任务、服务、WMI等对象关系 | 强关联，但不是父子进程 |
| `window` | 仅时间窗口、参数相似等 | 推测关系 |
| `unobservable` | 采集源没有对应行为事件 | 明确不可观测 |

任何图边必须携带 `correlation_method` 和 `correlation_confidence`。

严禁：

- 把 `window`显示成`exact`；
- 因为Tool参数写了“读取文件”就生成FileRead；
- 因为两个进程同名就合并节点；
- 因为PID相同就合并不同生命周期的进程；
- 因为路径相同就断言是同一个物理文件。

---

## 8. 规则与Finding

规则命中结果不能只有一句告警描述。Finding至少包含：

```json
{
  "finding_uid": "finding-88",
  "rule_uid": "rule.agent.tool_writes_executable",
  "severity": "high",
  "anchor_process_uid": "proc-200",
  "evidence_event_uids": [
    "event-process-launch",
    "event-file-write"
  ],
  "session_uid": "session-01",
  "turn_uid": "turn-08",
  "tool_call_uid": "call-23"
}
```

界面中的红色告警边应表示：

> 该真实行为事件被规则选为Finding证据。

不能简单把进程整体标红并假设其所有行为都恶意。

---

## 9. 当前仓库骨架

预期目录：

```text
agent-edr/
├── apps/
│   ├── agent-sensor/          # Agent会话和Tool Call入口
│   ├── execution-broker/      # Windows进程执行边界
│   ├── etw-collector/         # ETW实时订阅
│   ├── agent-edr-server/      # 双向查询API（尚未实现）
│   └── demo/                  # 离线最小闭环
├── config/
│   └── ocsf-mapping.v1.9.0.yaml
├── docs/
│   ├── architecture.md
│   ├── cloud-local-workflow.md
│   └── milestones.md
├── include/agent_edr/
│   ├── core/
│   ├── domain/
│   └── platform/
├── rules/
│   └── agent-tool-rules.yaml
├── schemas/
│   └── eadr-extension.md
├── src/
│   ├── core/
│   └── platform/windows/
├── tests/
│   └── pipeline_test.cpp
├── scripts/
│   ├── build.ps1
│   └── build.sh
└── CMakeLists.txt
```

如果本地仓库只有一行README，说明项目骨架还没有导入。此时应将 `agent-edr-framework.zip` 解压到仓库根目录，但必须保留 `.git`，并确认ZIP和`build/`不进入提交。

---

## 10. 当前已经完成的事实

M0离线骨架已经在Linux环境使用 `g++ -std=c++20` 编译并通过测试。

已经实现：

- Raw Event数据模型；
- AgentContext数据模型；
- OCSF风格统一事件；
- Graph Node / Graph Edge；
- Finding数据模型；
- 进程实例UID生成；
- `tool_call_uid → root process` 的模拟精确绑定；
- 会话上下文沿父子进程继承；
- Raw Event → Normalize → Graph → Detection流水线；
- 示例规则：Agent Tool进程写入EXE；
- Finding反向携带Session和Tool Call；
- 并发同名工具进程不串线测试；
- PID复用不串线测试；
- 子进程继承归属测试。

离线Demo曾得到：

```text
OCSF events: 7
Graph nodes: 8
Graph edges: 7
Findings: 1

Finding:
session=session-01
tool_call=call-23
```

---

## 11. 当前尚未完成的事实

下列模块仍是空实现、占位接口或设计草案：

- 真实 `CreateProcessW(CREATE_SUSPENDED)` Execution Broker；
- 真实 ETW Controller/Consumer；
- TDH动态事件解析；
- Kernel Process Provider字段实测与版本映射；
- File、Network、DNS、Registry、Windows Service实时采集；
- ETW丢事件监控；
- SQLite持久化；
- OCSF JSON序列化和Schema校验；
- 正式EADR OCSF Extension；
- 图查询API；
- 多事件/图路径规则引擎；
- 计划任务、服务、WMI、RPC、MSI等断链修复；
- 图形化溯源页面；
- Job Object和自动响应。

因此，不要把离线Demo描述成已经完成真实Agent EDR采集闭环。

---

## 12. 分阶段路线

### M0：离线骨架

目标：验证数据模型、归属传播、建图和Finding反查。

状态：已完成，需在本地Windows重新构建验证。

### M1：Windows进程闭环

目标：

```text
Tool Call
→ C++ Broker挂起创建PowerShell
→ 持久化Binding
→ ResumeThread
→ ETW Process Start
→ process_uid
→ tool_call_uid关联成功
```

验收：

- 根进程为`exact`；
- 子进程为`inherited`；
- 并发执行不串线；
- PID复用不串线；
- 采集或绑定失败有明确状态；
- 进程退出后生命周期正确关闭。

### M2：文件、DNS和网络

目标：真实形成：

```text
Tool Call
→ Root Process
→ Child Process
→ File / Domain / Endpoint
```

注意先做字段实测工具，再固化映射；不要凭记忆硬编码Provider Payload偏移。

### M3：存储与双向查询

建议第一版使用SQLite，不急于引入Neo4j。

最小表：

```text
agent_contexts
execution_bindings
raw_events
ocsf_events
process_instances
graph_nodes
graph_edges
findings
finding_evidence
```

接口：

```http
GET /api/tool-calls/{tool_call_uid}/behaviors
GET /api/processes/{process_uid}/conversation
GET /api/findings/{finding_uid}/provenance
```

### M4：图检测

从单事件规则扩展为：

- 单事件规则；
- 同一进程多事件规则；
- 父子进程链规则；
- 时间窗规则；
- 图路径规则。

### M5：断链修复

重点对象：

- 计划任务；
- Windows服务；
- WMI；
- COM/RPC；
- MSI；
- 重启后持久化执行。

正确模型示例：

```text
Tool Call
→ CreatesScheduledTask
→ ScheduledTask对象
→ Triggers
→ 新进程
```

不要错误连接为原进程直接创建后续进程。

### M6：响应

最后再增加：

- Job Object；
- 超时终止进程树；
- CPU/内存限制；
- 高风险操作审批；
- 终端隔离和恢复。

---

## 13. 必须保留的验收实验

### 实验1：多层子进程

```text
Tool Call → PowerShell → cmd → test.exe
```

所有后代行为必须归属同一Execution，并区分`exact`与`inherited`。

### 实验2：并发相同命令

10个Tool Call同时执行相同PowerShell命令，不得串错Session或Tool Call。

### 实验3：PID复用

旧进程退出后新进程复用同一PID，两个进程必须具有不同`process_uid`。

### 实验4：不可观测行为

Tool参数声称读取文件，但ETW没有FileRead事件时，图必须标记`unobservable`或缺少证据，不能生成虚假FileRead边。

### 实验5：ETW丢事件

压力条件下必须能够看到Buffer/Event Loss指标，并标记相关图可能不完整。

### 实验6：计划任务断链

```text
Agent → schtasks创建任务 → 原进程退出
→ Task Scheduler稍后启动payload.exe
```

系统应当通过计划任务对象修复为`object-linked`，或者明确显示断链；不能伪装成父子进程。

---

## 14. Windows本地开发环境

建议：

- Windows 10/11虚拟机或隔离测试机；
- Visual Studio 2022；
- “使用C++的桌面开发”；
- Windows SDK；
- CMake；
- Git；
- GitHub CLI；
- 管理员权限运行需要内核Provider的采集实验。

构建：

```powershell
./scripts/build.ps1
./build/Debug/agent-edr-demo.exe
```

如果CMake使用多配置生成器，测试需要带配置：

```powershell
ctest --test-dir build -C Debug --output-on-failure
```

项目应放在Windows原生磁盘路径，例如：

```text
E:\projects\agent-edr
```

不要将真实恶意样本直接放入公开GitHub仓库。测试优先使用无害模拟程序和可控脚本。

---

## 15. 工程约束

### 15.1 安全边界

- 所有测试仅在授权的隔离环境进行；
- 不提交真实凭据、Token、Cookie、内部日志和个人数据；
- 不把真实恶意样本提交到公开仓库；
- 优先使用无害行为模拟器验证遥测；
- 引入处置能力前必须增加人工确认和目标范围校验。

### 15.2 代码边界

- C++20；
- Windows资源使用RAII；
- 平台无关核心保持可在Linux构建；
- Windows API封装放在`src/platform/windows`；
- Provider解析规则与核心图逻辑解耦；
- 原始事件、标准事件和图边不可混成同一个数据结构；
- 所有映射失败、降级和丢事件必须可观测。

### 15.3 事实边界

本地 Agent 在输出中区分：

```text
事实：代码、测试或目标Windows系统已经验证。
假设：基于文档或设计推断，但尚未在目标系统实测。
结论：由事实和假设推导出的当前决策。
```

遇到ETW Provider字段不确定时，应先使用：

```text
logman query providers
wevtutil gp
tracelog / traceview（如适用）
TDH元数据枚举工具
WPA/WPR或自建事件dump工具
```

进行实测，不要凭记忆写死Payload偏移。

---

## 16. M1推荐实现拆分

### 子任务A：Windows进程资源封装

- `unique_handle`；
- 错误码转可读消息；
- 可写命令行缓冲区；
- 进程创建时间读取；
- 进程退出和句柄关闭。

### 子任务B：Execution Broker

- 请求结构校验；
- `CreateProcessW(CREATE_SUSPENDED)`；
- 生成`execution_uid`；
- 在恢复线程前写Binding；
- 失败回滚；
- 返回PID与Binding Event。

### 子任务C：ETW Process Collector

- `StartTraceW`；
- `EnableTraceEx2`；
- `OpenTraceW`；
- `ProcessTrace`；
- `EVENT_RECORD`回调；
- TDH动态解析；
- Session关闭；
- 丢事件统计。

### 子任务D：Process Resolver

- PID生命周期表；
- ProcessKey / StartTime索引；
- 父进程解析；
- pending binding匹配；
- 上下文继承；
- 进程退出清理。

### 子任务E：集成测试

- 单Tool Call；
- 多层子进程；
- 10路并发；
- PID复用；
- Binding先于事件和事件先于Binding的乱序处理；
- ETW事件缺失和超时。

---

## 17. M1完成定义

只有满足以下条件，才能宣布M1完成：

```text
[ ] Windows本地Debug构建通过
[ ] 现有离线单元测试通过
[ ] Broker真实创建挂起进程
[ ] Binding在ResumeThread前成功持久化
[ ] ETW真实收到Process Start
[ ] 根进程process_uid稳定生成
[ ] tool_call_uid精确绑定root_process_uid
[ ] 子进程上下文正确继承
[ ] 10路并发不串线
[ ] PID复用不串线
[ ] 失败、超时、丢事件均可见
[ ] README和架构文档与实现同步
```

---

## 18. 参考资料

- OCSF Schema：<https://github.com/ocsf/ocsf-schema>
- OCSF Schema Browser：<https://schema.ocsf.io/>
- Microsoft ETW概述：<https://learn.microsoft.com/windows/win32/etw/about-event-tracing>
- 实时消费ETW事件：<https://learn.microsoft.com/windows/win32/etw/consuming-events>
- TDH事件元数据：<https://learn.microsoft.com/windows/win32/etw/retrieving-event-metadata>
- `CreateProcessW`：<https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw>
- 进程创建标志：<https://learn.microsoft.com/windows/win32/procthread/process-creation-flags>
- Windows Job Objects：<https://learn.microsoft.com/windows/win32/procthread/job-objects>

---

## 19. 最终项目定义

用一句话定义：

> Agent EDR在Tool执行边界建立Agent语义世界与Windows进程世界之间的确定性桥梁，再用ETW事实、OCSF统一语义、稳定实体UID和有证据的图边，把危险终端行为反向还原到Agent会话中的具体位置。

本项目成功与否不取决于界面是否像传统EDR，而取决于下面这条证据链是否真实、稳定、可验证：

```text
Finding
→ evidence_event_uid
→ actor.process.uid
→ root_process_uid
→ execution_uid
→ tool_call_uid
→ message_uid / turn_uid
→ session_uid
```

如果其中任意一条关系只能靠猜测，必须显式降低可信度，而不是隐藏不确定性。
