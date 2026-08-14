# execution-broker

Windows 本地执行边界。目标流程：`CreateProcessW(CREATE_SUSPENDED) → 持久化 execution binding → ResumeThread`。
