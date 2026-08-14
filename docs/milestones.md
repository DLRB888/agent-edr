# 实现里程碑

| 阶段 | 交付物 | 验收条件 |
|---|---|---|
| M0 离线骨架 | Raw→OCSF→Graph→Finding | 上下文继承、并发和PID复用测试通过 |
| M1 进程闭环 | Broker + Binding Watcher + Kernel Process ETW | Broker、跨进程Binding、WorkBuddy代理、Sandbox中继与真实Process ETW通过；TI不属于M1验收 |
| M2 文件/网络 | File、DNS、Network ETW | 危险行为能反查 Tool Call，丢事件可见 |
| M3 存储/API | SQLite + HTTP查询 | 双向查询返回证据路径 |
| M4 图检测 | 多事件/时间窗/图路径规则 | 告警保存全部证据事件 UID |
| M5 断链修复 | 计划任务、服务、WMI对象 | 关系标记 `object-linked`，不伪装父子链 |
| M6 响应 | Job Object与处置审批 | 能终止一次 Tool Execution 的进程树 |

当前框架统一报告能力状态。M2-M6 在开始实现前保持 `planned`，不得用占位接口宣称已经完成。
Threat Intelligence 注入采集因受保护消费者边界保持 `disabled/blocked`，不阻塞 M1 进程审计主干。
