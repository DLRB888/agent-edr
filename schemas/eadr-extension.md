# EADR OCSF Extension 草案

OCSF Core 1.9.0 用于表示通用终端行为。以下字段属于 Agent EDR 的归因需求，MVP 先放在 `unmapped.eadr`，稳定后再实现正式 Extension：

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
      "conversation_location": "/messages/14/tool_calls/0",
      "correlation_method": "execution_broker",
      "correlation_confidence": "exact"
    }
  }
}
```

约束：

- `tool_call_uid` 必须由 Agent 运行时生成，不能用工具名或参数哈希代替。
- `execution_uid` 表示一次实际执行；重试同一 Tool Call 时每次执行必须不同。
- `root_process_uid` 只能来自 Broker 与进程实例的确定性绑定。
- `conversation_location` 使用结构化位置，不能依赖全文搜索 Prompt。
- `correlation_method` 与 `correlation_confidence` 必须随每条图边保存。

实验类 `9903 EADR Process Memory Activity` 仅供 MVP 内部表达：

```text
RemoteAllocate     源进程在目标进程中分配内存
RemoteWrite        源进程向目标进程内存写入
TransferExecution  源进程把执行流转移到目标进程
```

`9903` 不是 OCSF Core 编号。正式发布前必须创建并验证独立 Extension。检测逻辑只在同一
`execution_uid + source_process_uid + target_process_uid` 中按时间顺序聚合。单独的
`RemoteAllocate` 必须保持 `injection_inconclusive`。
