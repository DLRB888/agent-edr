# 整体架构

## 1. 目标

系统回答两个对称问题：

1. 正向：某个 Agent Tool Call 在终端上实际产生了什么行为？
2. 反向：某条危险终端规则来自哪次会话、哪轮消息和哪个 Tool Call？

## 2. 前提、机制、结果

### 前提

- ETW 只能观察 Windows 实际上报的行为；没有事件就不能伪造边。
- PID 会复用，不能作为进程实体唯一键。
- OCSF 统一字段语义，但不会自动证明两个事件存在因果关系。
- 多个 Tool Call 在同一个长期进程内并发时，单靠 ETW 无法区分进程内部归属。

### 机制

```mermaid
flowchart TD
    A["Agent Session / Tool Call"] --> B["Execution Broker"]
    B --> C["Binding: Tool Call → Root Process"]
    C --> K["Durable Binding Journal"]
    K --> F
    F --> L["Binding ACK"]
    L --> B
    D["Windows ETW"] --> E["Raw Event"]
    C --> F["Entity Resolver"]
    E --> F
    F --> G["OCSF Normalizer"]
    G --> H["Graph Builder"]
    H --> I["Detection Engine"]
    I --> J["Finding → Conversation Location"]
```

### 结果

每条图边都有：

```text
source_uid + relation + target_uid
+ evidence_event_uid
+ correlation_method/confidence
+ timestamp
```

图不是根据界面布局生成的，而是 OCSF 行为事件在稳定实体 UID 上连接后的投影。

## 3. 分层

| 层 | 输入 | 职责 | 输出 |
|---|---|---|---|
| Execution Broker | Tool Call | 挂起创建进程并先持久化绑定 | Binding Event |
| Binding Watcher | 跨进程 Binding journal | 重放/跟随代理提交的 Binding并报告解析失败 | Binding Event |
| Binding ACK | 已进入 Pipeline 的 Binding | 在 Resume 前向代理确认 Event UID | 允许恢复或失败关闭 |
| ETW Collector | ETW EventRecord | 无损解析、报告丢事件 | Raw Event |
| Entity Resolver | Raw Event + Binding | 管理 PID 生命周期、ProcessKey、上下文继承 | 稳定实体 UID |
| OCSF Normalizer | 已解析实体 | 统一事件类、活动、对象字段 | OCSF Event |
| Graph Builder | OCSF Event | 建节点与有证据的边 | Provenance Graph |
| Detection Engine | 单事件/图路径 | 命中规则并保存证据 | Finding |
| Query/API | Finding/UID | 双向追踪 | 会话位置或行为子图 |

## 3.1 运行能力契约

框架用统一状态报告每项能力，调用方不能根据“组件对象存在”推断能力已经可用：

| 状态 | 含义 |
|---|---|
| `available` | 必需前提成立，组件正在提供证据 |
| `degraded` | 能提供部分或延迟证据，但不能冒充完整实时能力 |
| `blocked` | 已尝试但被权限、平台或运行错误阻塞 |
| `disabled` | 配置明确关闭 |
| `planned` | 只有框架边界，尚无采集或处置实现 |

Execution Broker 与 Process ETW 是当前必需能力。Binding Journal 是 WorkBuddy 跨进程模式的可选
能力。Threat Intelligence 默认关闭；只有部署了合法受保护服务边界时才应配置为必需。File、
Network、Persistence 和 Response 当前仅报告 `planned`。

## 4. 实体与关系

```mermaid
flowchart LR
    S["Session"] -->|HasTurn| T["Turn"]
    T -->|Invokes| C["Tool Call"]
    C -->|Executes| P1["Root Process"]
    P1 -->|ProcessCreate| P2["Child Process"]
    P2 -->|Write / Connect / Query| O["File / Endpoint / Domain"]
```

主要实体 UID：

| 实体 | UID依据 |
|---|---|
| Process | `device_uid + boot_uid + ProcessKey`；降级为 `PID + start_time` |
| File | 优先 `volume + file_id`；降级为规范化路径实体 |
| Network flow | `process_uid + protocol + 5-tuple + start_time` |
| Domain | 规范化 FQDN |
| Tool Call | Agent 运行时生成的稳定 `tool_call_uid` |

## 5. 关联可信度

| 级别 | 来源 | 含义 |
|---|---|---|
| `exact` | Broker取得并持久化根PID/进程实例 | 确定性绑定 |
| `inherited` | 已绑定进程创建子进程 | 强因果继承 |
| `object-linked` | 计划任务、服务、WMI等系统对象 | 断链修复 |
| `window` | 只有时间窗口 | 推测，不得伪装为确定关系 |
| `unobservable` | 采集源无对应事件 | 明确不可观测 |

## 6. 开发阶段

1. 离线闭环：当前阶段，模拟事件验证绑定、传播、建图和反查。
2. Windows进程链路：Execution Broker、Binding 与 ETW Process 已形成主干；其他采集能力按里程碑逐项接入。
3. 持久化与查询：SQLite事件、节点、边、Finding及反向查询API。
4. 图规则与断链：进程链规则、计划任务/服务对象关联。
5. 响应：Job Object、终止进程树、隔离和审批。
