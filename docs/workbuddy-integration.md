# WorkBuddy 接入边界

## 1. 已验证事实

- 本机 WorkBuddy 版本为 5.3.11，主程序是签名有效的 Electron 应用。
- unpacked CLI 包为 `@genie/agent-cli`，包含 Agent Client Protocol、MCP、node-pty、
  Sandbox Runtime 和 `sandbox-cli.exe`。
- 打包代码会向工具环境传入 `CODEBUDDY_SESSION_ID`、`CODEBUDDY_TOOL_CALL_ID` 和
  `CODEBUDDY_CONVERSATION_REQUEST_ID`。
- `WindowsAgentRuntime` 已提供 C++ 调用边界；PowerShell 原生、ConPTY 和 Sandbox 路径都会读取
  `CODEBUDDY_POWERSHELL_PATH`，因此可以统一进入外部 C++ 代理。
- Broker 的真实 Windows 测试证明：Binding 持久化完成前，挂起子进程不会执行。
- 普通权限无法启用目标 Process ETW Provider；错误会显式返回，不会被描述成“零事件”。
- PowerShell 工具读取 `CODEBUDDY_POWERSHELL_PATH`，直连和 ConPTY 分支都使用该路径；真正执行时
  会把 Session 和 Tool Call 标识放进子进程环境。
- `sandbox-cli` 是长驻 IPC 服务。`SANDBOX_CLI_PATH` 只替换服务程序，不能直接观察服务内部每次
  Tool Call 创建的根进程。
- Sandbox 的 `RunExecutable` 请求包含顶层 `sessionId`，并在 `data.env` 中携带 Tool Call 环境；
  响应包含 `processId` 和 `pid`。request/response 配对可作为通用 Sandbox 命令的精确关联依据，
  当前已实现严格 JSONL 解析、配对、真实 PID 启动时间/镜像查询和 Binding 生成，并已用透明 Named
  Pipe 中继完成本机真实 sandbox-cli 的 Ping 与 RunExecutable Binding 烟测。

## 2. 接入前提

WorkBuddy 在准备执行工具时，需要生成并传入：

```text
session_uid
turn_uid
message_uid
tool_call_uid
```

当前环境变量只能直接证明 `session_uid` 和 `tool_call_uid`。`conversation_request_uid` 会原样保存，
但不能未经产品语义确认就改名成 Turn 或 Message。`workbuddy_context_from_environment` 因此产生：

```text
context_status = partial_missing_turn_and_message
```

只有 WorkBuddy 内部 Tool Hook 能额外提供真实 Turn/Message UID 时，才能升级为完整上下文。

同一 Tool Call 每次重试都必须重新生成 `execution_uid`。如果 WorkBuddy 绕过 Broker 自行创建进程，
系统只能做弱时间关联，不能给出 `exact` 结论。

## 3. 动态过程

```text
WorkBuddy Tool Hook
→ WindowsAgentRuntime::execute
→ CreateProcessW(CREATE_SUSPENDED)
→ FlushFileBuffers(binding journal)
→ ResumeThread
→ Process ETW Start
→ PID + start time / ProcessKey
→ root_process_uid
→ tool_call_uid --Executes[exact]--> root_process_uid
```

WorkBuddy 适配层只负责把会话身份和命令交给 Runtime。Windows 句柄、挂起创建、Binding、ETW 和
进程身份解析仍由本项目负责，避免两个执行路径产生不同语义。

WorkBuddy 同时存在 node-pty 直连执行和 sandbox-cli IPC 执行。PowerShell 两条路径最终都会执行
`CODEBUDDY_POWERSHELL_PATH`，所以代理能在 Sandbox 内继续通过 Broker 创建真实 PowerShell。Bash
和其他通用 Sandbox 可执行文件不经过该路径，必须使用 `RunExecutable` request/response 关联；仅
包装 `child_process.spawn` 仍会漏采。

CLI 依赖中的 `@tencent/agentdr-sdk` 已观察到 `auditCommand` 和 Sandbox Audit 逻辑。它负责命令
风险审核，不提供本项目所需的 Windows 根进程句柄，因此不能替代 Execution Binding。

## 4. 可回滚 PowerShell/ConPTY/Sandbox 接入

`agent-edr-workbuddy-proxy.exe` 是一个透明 C++ 进程代理：

```text
WorkBuddy PowerShell Tool（原生 / ConPTY / Sandbox）
→ CODEBUDDY_POWERSHELL_PATH
→ Agent EDR Proxy
→ Execution Broker 挂起创建真实 PowerShell
→ Binding 落盘
→ 管理员传感器读取 Binding 并写入 Event UID ACK
→ Proxy 校验 ACK
→ 继承原 stdin/stdout/stderr 并恢复 PowerShell
→ Proxy 等待并返回真实退出码
```

代理只允许两种输入：

1. 有真实 `CODEBUDDY_SESSION_ID` 和 `CODEBUDDY_TOOL_CALL_ID` 的工具执行；
2. WorkBuddy 启动时固定的 PowerShell 版本探测。版本探测没有 Tool Call，因此只透明转发，不伪造
   Agent 上下文。其他缺少上下文的命令会被拒绝。

构建后，关闭已经运行的 WorkBuddy，再执行：

```powershell
./scripts/start-workbuddy-with-agent-edr.ps1 -WorkBuddyPath "C:\Path\To\WorkBuddy.exe"
```

脚本只给新启动的 WorkBuddy 进程设置环境变量，不修改 `app.asar` 或安装文件。正常关闭该实例后，
配置随进程消失。Binding 默认写入：

```text
%LOCALAPPDATA%\AgentEDR\execution-bindings.jsonl
```

管理员态传感器可用 `BindingJournalWatcher` 读取该 durable journal。这样短生命周期代理负责创建与
绑定，独立高权限进程负责 ETW；同一 Event UID 若同时经 callback 和 journal 到达，会在 Pipeline
去重，不生成重复图边或 Finding。

Journal 落盘本身还不够：快速工具可能在 watcher 读取前产生遥测。正式启动脚本因此配置
`AGENT_EDR_BINDING_ACK_DIRECTORY`。Watcher 只有在 Binding 成功进入 Pipeline 后才写入包含
`event_uid` 的 ACK，代理校验 ACK 后才恢复挂起进程。5 秒内没有 ACK 时，Broker 终止挂起进程，
不会让无归属工具继续执行。

PowerShell 的 Sandbox 分支同样使用代理。Bash 和其他通用 Sandbox 命令通过透明 Named Pipe 中继
原样双向转发 JSONL；中继只旁路提取 Session、Tool Call、消息 ID 和响应 PID，不保留命令、参数、
密钥或其他环境变量。不能把长驻 daemon PID 当作每次 Tool Call 的根进程。

Sandbox daemon 已经拥有创建工具进程的职责，因此这条路径不能复用 Broker 的
`CREATE_SUSPENDED → Binding ACK → ResumeThread`。中继在请求转发前登记最小归因字段，在响应到达后
用 PID 查询启动时间和镜像并生成 Binding。Pipeline 会暂存更早到达的 ETW 行为，待 Binding 到达后
重放；若同步响应只有 `pid=0`，则明确记录为不可观察，不做时间窗口猜测。

## 5. 注入审查的后续边界

后续使用无害注入模拟程序验证时，至少把证据拆成：

```text
源进程 --RemoteAllocate--> 目标进程
源进程 --RemoteWrite--> 目标进程
源进程 --TransferExecution--> 目标进程
```

只有远程分配只能证明分配行为，不能直接结论为“注入成功”。完整审查还需要远程写入和执行转移
证据，并且每条边都必须保留原始事件 UID、进程实例 UID 和 Agent Tool Call 归属。

本阶段不实现真实注入载荷、自动处置或绕过安全产品的代码。

## 6. 本机注入遥测能力发现

当前 Windows 构建枚举到了 `Microsoft-Windows-Threat-Intelligence`：

```text
Provider GUID: F4E1897C-BB5D-5668-F1D8-040F4D8DD344
ALLOCVM_REMOTE keyword:         0x0000000000000004
QUEUEUSERAPC_REMOTE keyword:    0x0000000000001000
SETTHREADCONTEXT_REMOTE:        0x0000000000004000
WRITEVM_REMOTE keyword:         0x0000000000080000
```

这些关键词说明 Provider 声明了相关行为类别，但不能单独证明当前进程有订阅权限，也不能代替
目标系统上的事件字段实测。构建后可用 TDH 元数据探针读取当前系统 Manifest：

```powershell
./build/Debug/agent-edr-etw-metadata-probe.exe
```

探针只读枚举事件描述和属性名，不启动 ETW 会话，不执行注入行为。

管理员烟雾测试现在使用跨进程链路：

```text
WorkBuddy 风格环境 → 独立 Proxy → Binding journal
                                  ↓
独立 Runtime watcher → ETW → Graph → Finding
```

执行：

```powershell
./scripts/run-injection-smoke.ps1
```

实际 WorkBuddy 验证需要两个 PowerShell 窗口：

```powershell
# 窗口 1：管理员权限，先启动传感器并保持运行。
./scripts/run-workbuddy-sensor.ps1

# 窗口 2：关闭旧 WorkBuddy 后，用相同 journal/ACK 配置启动新实例。
./scripts/start-workbuddy-with-agent-edr.ps1 -WorkBuddyPath "C:\Path\To\WorkBuddy.exe"
```

两个脚本都从 Windows `LastBootUpTime` 生成同一 Boot UID。若传感器未运行，代理会失败关闭，这是
为了保持 `Tool Call → Root Process` 的确定性，不会静默降级成时间窗口关联。

## 7. 当前信任边界

Binding journal 和文件 ACK 解决的是跨进程顺序与崩溃可见性，尚不是防篡改信任通道。WorkBuddy、
代理和 `%LOCALAPPDATA%` 默认属于同一 Windows 用户；如果该用户下的其他进程已经恶意，它可能尝试
伪造或修改文件记录。

因此当前 `exact` 表示“由 Broker 直接取得进程实例”，不表示“面对同用户恶意进程仍具密码学完整
性”。正式强化应把传感器变成管理员服务，使用服务拥有且带 ACL 的 Named Pipe，校验连接方 PID、
映像签名和协议版本，并由服务对 Binding 签名。ETW 行为事件仍是 Windows 内核来源，应与 Agent
提交的上下文身份分开标记 provenance。
