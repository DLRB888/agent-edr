# Windows ETW 字段实测矩阵

## 实测环境

```text
Windows 11 Home
OS Build: 26200
Windows SDK: 10.0.26100
Provider metadata source: TDH manifest enumeration
```

元数据探针：

```powershell
./build/Debug/agent-edr-etw-metadata-probe.exe
```

## Microsoft-Windows-Threat-Intelligence

Provider GUID：`F4E1897C-BB5D-5668-F1D8-040F4D8DD344`

| 行为 | Manifest 坐标 | 关键词 | 已验证关键属性 |
|---|---|---:|---|
| RemoteAllocate | Event 1 / Version 1 / Task 1 | `0x4` | `CallingProcessId/CreateTime/StartKey`、`TargetProcessId/CreateTime/StartKey`、`BaseAddress`、`RegionSize`、`AllocationType`、`ProtectionMask` |
| RemoteWrite | Event 14 / Version 2 / Task 7 | `0x80000` | `OperationStatus`、Calling/Target Process 三元身份、`BaseAddress`、`BytesCopied`、VAD 属性 |
| RemoteQueueApc | Event 4 / Version 1 / Task 4 | `0x1000` | Calling/Target Process 三元身份、`TargetThreadId/CreateTime`、`ApcRoutine`、参数和 VAD 属性 |
| RemoteSetThreadContext | Event 5 / Version 1 / Task 5 | `0x4000` | Calling/Target Process 三元身份、`TargetThreadId/CreateTime`、`ContextFlags`、`Pc/Sp` 和 VAD 属性 |

“三元身份”指 PID、CreateTime、StartKey。Collector 使用关键词判断行为类别，用 Manifest 属性名通过
TDH 取值；不依赖固定 Payload 偏移，也不只按 Event ID 判断。

## Microsoft-Windows-Kernel-Process

Provider GUID：`22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716`

Thread Start 的当前 Manifest 坐标为 Event 3 / Task 3 / Opcode 1，包含目标
`ProcessID`、`ThreadID`、`StartAddr` 和 `Win32StartAddr`，但不包含创建线程的源进程身份。

结论：Thread Start 可以证明目标进程出现新线程，但单独不足以生成：

```text
source_process --TransferExecution--> target_process
```

因此 M1 注入闭环优先使用 Threat Intelligence 的 Remote APC 或 Remote SetThreadContext 事件。

## 已验证的访问边界

在 Windows 11 Home Build 26200 的提升管理员 PowerShell 中，直接调用 `EnableTraceEx2` 启用
Threat Intelligence Provider 返回 `ERROR_ACCESS_DENIED (5)`。这已经排除“只需普通管理员令牌”
的假设，但尚不能仅凭该错误断言具体要求一定是 PPL、ELAM 或某一签名级别。

采集器现在按以下顺序尝试：

1. 直接启用 Provider，并请求扩展 Process Start Key；
2. 若错误 5，则去掉扩展属性重试，因为 payload 本身已有 Calling/Target StartKey；
3. 若仍错误 5，则临时启用同一 Provider 的 Analytic 通道，由 Windows Event Log 服务控制
   Provider；停止采集时先禁用并刷新循环日志，再用 `EvtQuery` 正向读取 Event ID 1/14/4/5，
   最后恢复原通道启用状态。

健康状态会分别显示 `running`、`running_without_extended_process_key` 或
`running_event_log_capture_delayed`。微软明确规定 `EvtSubscribe` 不支持 Analytic/Debug 通道，
所以第三条只是 M0 受控验证的停止时回放路径，不是生产实时采集。

2026-08-13 的管理员实测进一步确认：受控模拟器成功完成 `VirtualAllocEx`、
`WriteProcessMemory` 和 `QueueUserAPC`，进程 ETW 收到 7 条事件，Binding 也成功归属；但是 TI
Analytic 日志只留下 Event ID 0、Provider `{68fdd900-4a3e-11d1-84f4-0000f80464e3}` 的会话头，
其中 `ProcessingErrorData/ErrorCode=15003`，没有 TI Provider
`{f4e1897c-bb5d-5668-f1d8-040f4d8dd344}` 的 Event ID 1/4/14。采集器现在会忽略会话头，报告
`stopped_event_log_capture_no_provider_events`，不会把它计为 TI 遥测。

由此只能得出：普通提升管理员令牌不足以在本机得到该 Provider 的事件。公开研究普遍将合法消费
边界描述为 PPL-Antimalware/ELAM；微软公开 Win32 文档没有给出可由普通桌面程序申请的等价权限。
在未引入签名 ELAM/受保护服务之前，不能宣布真实 TI 注入闭环完成。

## 尚未验证

- 无扩展属性的直接重试能否成功；
- 合法签名的 PPL-Antimalware/ELAM 服务能否在目标部署环境收到三类真实事件；
- 真实事件回调中的字段值是否与 Manifest 声明一致；
- 受控模拟行为是否完整产生 RemoteAllocate、RemoteWrite、Remote APC 三类事件；
- 压力条件下的事件丢失率。

以上必须通过管理员 PowerShell 中的 `scripts/run-injection-smoke.ps1` 验证。元数据存在不能替代
真实事件采集成功。
