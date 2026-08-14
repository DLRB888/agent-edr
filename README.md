# Agent EDR

Agent EDR 将 Agent 会话、Tool Call 与 Windows 上真实发生的进程、文件、DNS、网络和服务行为连接成可验证的因果图。当检测规则命中终端行为时，系统能够反向定位到具体 `session_uid`、`turn_uid` 和 `tool_call_uid`。

## 核心原则

```text
ETW 提供系统事实
OCSF 统一事件语义
稳定 UID 识别同一实体
Execution Binding 建立 Tool Call 与根进程的确定关系
Graph Edge 保存主谓宾关系及原始证据
Finding 保存命中规则及证据事件
```

OCSF 基线固定为 `1.9.0`。项目中的 `9901/9902` 是实验阶段的 EADR 扩展类，不冒充 OCSF Core；正式上线前必须通过独立 Extension 定义和 Schema 校验。

## 当前最小闭环

```text
Tool Call
  --Executes--> PowerShell根进程
  --ProcessCreate--> 子进程
  --Write--> payload.exe
  --DnsQuery--> 域名
  --Connect--> 网络端点
  --CreateService--> Windows服务
  --Triggers--> Finding
```

当前代码已经实现：

- 进程实例 UID：优先使用 `device + boot + ProcessKey`，降级使用 `PID + StartTime`；
- `tool_call_uid → root process` 精确绑定；
- 会话上下文沿父子进程关系继承；
- Raw Event → OCSF 风格事件 → 图节点/图边；
- 示例规则：Agent Tool 进程写入 EXE 文件；
- Finding 反向携带 Session 与 Tool Call；
- Linux/macOS 可编译的核心逻辑和 Windows 平台适配边界。

Windows M1 雏形已经实现：

- `CreateProcessW(CREATE_SUSPENDED)` 创建工具根进程；
- Binding journal 经 `FlushFileBuffers` 成功后才 `ResumeThread`；
- `Microsoft-Windows-Kernel-Process` 实时 ETW 会话；
- TDH 动态属性读取，不硬编码 Payload 偏移；
- Process Start/Stop 生命周期、Binding/ETW 乱序合并；
- Collector 接收、解析失败、Event Loss 和 Buffer Loss 状态；
- 供 WorkBuddy 等 Agent Runtime 调用的 `WindowsAgentRuntime` 边界。
- 统一能力状态：必需组件失败会阻止就绪；可选组件失败保留为 `blocked/degraded`，不会拖死进程审计主干。

当前本机普通权限构建及 4 项 CTest 全部通过，覆盖核心归因、Windows Broker、Sandbox 透明中继
和无害注入模拟。真实 Process ETW 烟雾测试在
`EnableTraceEx2` 返回 `ERROR_ACCESS_DENIED`，需要在管理员 PowerShell 中复验，因此尚不能宣布
M1 真实采集闭环完成。

WorkBuddy PowerShell 执行边界和通用 Sandbox IPC 中继已经实现；本机真实 sandbox-cli 已验证
70 KB 消息往返和 RunExecutable 精确 Binding。尚未实现：文件/网络/DNS 实时遥测、SQLite、正式
OCSF JSON 序列化、图数据库和 UI。Threat Intelligence 注入遥测适配器已经实现并通过 Manifest
字段枚举。提升管理员会话已证明直接 Provider 启用返回错误 5；采集器现会去掉非必要扩展属性重试，
仍拒绝时改由 Windows Event Log 服务控制同一 Analytic Provider，在停止时禁用并正向回放捕获
记录。该路径仅用于受控诊断；常驻传感器默认关闭 TI，生产实时采集仍要求合法的受保护服务边界。
端到端 Finding 需重新验证，详见
[ETW 字段实测矩阵](docs/etw-field-matrix.md)。

无害的注入证据回放不会调用任何注入 API，可直接运行：

```powershell
./build/Debug/agent-edr-injection-review.exe
```

它分别展示“只有远程分配，结论不足”和“分配→写入→执行转移，行为序列已观察到”。后者仍只
证明行为，不自动证明恶意意图。

管理员 PowerShell 中可运行受控的真实 API 烟雾测试：

```powershell
./scripts/run-injection-smoke.ps1
```

只有根进程归因、三段注入证据、Process/Threat Intelligence ETW 健康、零丢事件和跨进程 Binding
全部满足时脚本才返回成功；仅出现部分事件或单独 Finding 不再视为完整通过。

测试只向协作目标的 `PAGE_READWRITE` 内存写普通文本，再向其可警报线程排队一个已有系统
`Sleep` 函数 APC；不写可执行内存，不包含 shellcode。测试仍应只在授权隔离环境执行。

## 构建

Linux/macOS：

```bash
./scripts/build.sh
./build/agent-edr-demo
```

Windows PowerShell（Visual Studio 2022 + CMake）：

```powershell
./scripts/build.ps1
./build/Debug/agent-edr-demo.exe
```

管理员 PowerShell 中可用无害程序验证真实进程闭环：

```powershell
./scripts/run-m1-smoke.ps1
```

`agent-edr-agent.exe` 是本地接入样例，不代表已经自动接管 WorkBuddy。接入契约见
[WorkBuddy 接入边界](docs/workbuddy-integration.md)。

WorkBuddy 5.3.11 已验证会向工具环境传入 Session、Tool Call 和 Conversation Request 标识。
`workbuddy_context_from_environment` 会保留这些标识，并把尚未取得的 Turn/Message 标成部分上下文，
不会伪造会话节点。`agent-edr-workbuddy-proxy.exe` 现可通过
`CODEBUDDY_POWERSHELL_PATH` 接管 PowerShell 的原生、ConPTY 与 Sandbox 创建路径，并透明保留
标准输入输出和真实退出码。独立传感器通过 `BindingJournalWatcher` 消费 durable Binding，解决代理
与高权限 ETW 不同进程的问题。通用 Sandbox 的 `RunExecutable` 路径已有透明 Named Pipe 中继、
结构化 JSONL 解析、request/response 关联和 Windows PID 身份桥接；本机真实 sandbox-cli 的 Ping
往返及带 Tool Call 的进程 Binding 已验证，且不会用 daemon PID 伪装成 Tool Call 根进程。

真实 WorkBuddy 接入先在管理员 PowerShell 启动传感器：

```powershell
./scripts/run-workbuddy-sensor.ps1
```

再在另一个 PowerShell 关闭旧实例并启动受审查的 WorkBuddy：

```powershell
./scripts/start-workbuddy-with-agent-edr.ps1 -WorkBuddyPath "C:\Path\To\WorkBuddy.exe"
```

传感器成功接收 Binding 后通过 Event UID ACK 允许 Broker 恢复工具；没有传感器时工具失败关闭，
不会在无归属状态下执行。

通用 Sandbox 进程由 sandbox-cli 创建，不能复用 Broker 的挂起门控。中继会在转发请求前保存最小
Agent 标识，在成功响应后用 PID 查询启动时间和镜像并生成 Binding；响应前到达的 ETW 行为由
Pipeline 暂存并在 Binding 到达后重放。同步响应若只有 `pid=0`，会明确记为不可观察而不猜测归因。

当前 journal/文件 ACK 是雏形期的顺序保障，不是抵御同用户恶意进程的最终信任通道。生产强化需
使用管理员服务拥有的认证 Named Pipe，并校验客户端 PID、签名和协议版本。

## 项目结构

```text
agent-edr/
├── apps/demo/                 # 可运行的离线闭环
├── config/                    # ETW→OCSF映射契约
├── docs/                      # 架构、数据流和同步说明
├── include/agent_edr/
│   ├── core/                  # 解析、标准化、图、规则、流水线
│   ├── domain/                # Raw/OCSF/Finding/Graph数据对象
│   └── platform/              # 平台接口
├── schemas/                   # EADR OCSF扩展草案
├── src/core/                  # 平台无关实现
├── src/platform/windows/      # ETW和Broker适配器
├── tests/                     # 最小因果链回归测试
└── scripts/                   # 云端和Windows构建脚本
```

继续开发前先阅读 [项目接管说明](docs/project-takeover.md)、[架构说明](docs/architecture.md) 和
[云端—本地工作流](docs/cloud-local-workflow.md)。发现安全问题时，请按 [安全策略](SECURITY.md) 私下报告。
