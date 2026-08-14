#include "agent_edr/core/pipeline.hpp"
#include "agent_edr/domain/capabilities.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "agent_edr/integrations/sandbox_execution_correlator.hpp"
#include "agent_edr/integrations/sandbox_ipc_protocol.hpp"
#include "agent_edr/integrations/workbuddy_context.hpp"

using namespace agent_edr;

void test_context_inherits_to_child() {
    Pipeline pipeline;
    const AgentContext context{
        "session-test", "turn-test", "message-test", "call-test", "exec-test", "", ""};
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef root{20, 20, "root-key", "powershell.exe"};
    const ProcessRef child{30, 30, "child-key", "writer.exe"};

    pipeline.ingest(
        {RawEventKind::ExecutionBinding, "binding", 19, "host", "boot", {}, root, {}, {}, context});
    pipeline.ingest(
        {RawEventKind::ProcessStart, "root-start", 20, "host", "boot", agent, root, {}, {}, {}});
    pipeline.ingest(
        {RawEventKind::ProcessStart, "child-start", 30, "host", "boot", root, child, {}, {}, {}});
    pipeline.ingest({RawEventKind::FileWrite,
                     "file-write",
                     40,
                     "host",
                     "boot",
                     child,
                     {},
                     "C:\\Temp\\payload.exe",
                     "file-identity",
                     {}});

    assert(pipeline.events().size() == 4);
    assert(pipeline.graph().edges.size() == 4);
    assert(pipeline.findings().size() == 1);
    assert(pipeline.findings().front().agent_context.session_uid == "session-test");
    assert(pipeline.findings().front().agent_context.tool_call_uid == "call-test");
    assert(pipeline.events().back().agent_context.correlation_confidence == "inherited");
}

void test_pid_reuse_does_not_merge_context() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef first{44, 100, "process-key-a", "worker.exe"};
    const ProcessRef second{44, 900, "process-key-b", "worker.exe"};
    const AgentContext first_context{"session-a", "turn-a", "message-a", "call-a",
                                     "exec-a",    "",       ""};
    const AgentContext second_context{"session-b", "turn-b", "message-b", "call-b",
                                      "exec-b",    "",       ""};

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-a",
                     90,
                     "host",
                     "boot",
                     {},
                     first,
                     {},
                     {},
                     first_context});
    pipeline.ingest(
        {RawEventKind::ProcessStart, "start-a", 100, "host", "boot", agent, first, {}, {}, {}});
    pipeline.ingest({RawEventKind::FileWrite,
                     "write-a",
                     110,
                     "host",
                     "boot",
                     first,
                     {},
                     "C:\\Temp\\a.exe",
                     "file-a",
                     {}});

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-b",
                     890,
                     "host",
                     "boot",
                     {},
                     second,
                     {},
                     {},
                     second_context});
    pipeline.ingest(
        {RawEventKind::ProcessStart, "start-b", 900, "host", "boot", agent, second, {}, {}, {}});
    pipeline.ingest({RawEventKind::FileWrite,
                     "write-b",
                     910,
                     "host",
                     "boot",
                     second,
                     {},
                     "C:\\Temp\\b.exe",
                     "file-b",
                     {}});

    assert(pipeline.findings().size() == 2);
    assert(pipeline.findings()[0].agent_context.tool_call_uid == "call-a");
    assert(pipeline.findings()[1].agent_context.tool_call_uid == "call-b");
    assert(pipeline.findings()[0].anchor_entity_uid != pipeline.findings()[1].anchor_entity_uid);
}

void test_concurrent_same_image_does_not_cross_link() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef worker_a{51, 200, "worker-a", "powershell.exe"};
    const ProcessRef worker_b{52, 201, "worker-b", "powershell.exe"};
    const AgentContext context_a{"session", "turn", "message-a", "call-a", "exec-a", "", ""};
    const AgentContext context_b{"session", "turn", "message-b", "call-b", "exec-b", "", ""};

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-a",
                     190,
                     "host",
                     "boot",
                     {},
                     worker_a,
                     {},
                     {},
                     context_a});
    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-b",
                     191,
                     "host",
                     "boot",
                     {},
                     worker_b,
                     {},
                     {},
                     context_b});
    pipeline.ingest(
        {RawEventKind::ProcessStart, "start-b", 201, "host", "boot", agent, worker_b, {}, {}, {}});
    pipeline.ingest(
        {RawEventKind::ProcessStart, "start-a", 202, "host", "boot", agent, worker_a, {}, {}, {}});
    pipeline.ingest({RawEventKind::FileWrite,
                     "write-b",
                     210,
                     "host",
                     "boot",
                     worker_b,
                     {},
                     "C:\\Temp\\b.exe",
                     "file-b",
                     {}});
    pipeline.ingest({RawEventKind::FileWrite,
                     "write-a",
                     211,
                     "host",
                     "boot",
                     worker_a,
                     {},
                     "C:\\Temp\\a.exe",
                     "file-a",
                     {}});

    assert(pipeline.findings().size() == 2);
    assert(pipeline.findings()[0].agent_context.tool_call_uid == "call-b");
    assert(pipeline.findings()[1].agent_context.tool_call_uid == "call-a");
}

void test_process_start_before_binding_is_reconciled() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef etw_root{70, 1'005, "etw-process-key", "powershell.exe"};
    const ProcessRef broker_root{70, 1'000, "", "powershell.exe"};
    const ProcessRef child{71, 1'100, "child-key", "cmd.exe"};
    const AgentContext context{
        "session-order", "turn-order", "message-order", "call-order", "exec-order", "", ""};

    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-first",
                     1'005,
                     "host",
                     "boot",
                     agent,
                     etw_root,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "binding-second",
                     1'006,
                     "host",
                     "boot",
                     {},
                     broker_root,
                     {},
                     {},
                     context});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "child-start",
                     1'100,
                     "host",
                     "boot",
                     etw_root,
                     child,
                     {},
                     {},
                     {}});

    assert(pipeline.events()[1].agent_context.tool_call_uid == "call-order");
    assert(pipeline.events()[1].agent_context.correlation_confidence == "exact");
    assert(pipeline.events()[2].agent_context.tool_call_uid == "call-order");
    assert(pipeline.events()[2].agent_context.correlation_confidence == "inherited");
}

void test_injection_events_before_binding_are_replayed_with_context() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef source{72, 1'200, "late-source", "tool.exe"};
    const ProcessRef target{73, 1'210, "late-target", "target.exe"};
    const AgentContext context{
        "session-late", "turn-late", "message-late", "call-late", "exec-late", "", ""};

    pipeline.ingest({RawEventKind::ProcessStart,
                     "late-source-start",
                     1'200,
                     "host",
                     "boot",
                     agent,
                     source,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "late-target-start",
                     1'210,
                     "host",
                     "boot",
                     agent,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteAllocate,
                     "late-allocate",
                     1'220,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteWrite,
                     "late-write",
                     1'230,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::TransferExecution,
                     "late-execute",
                     1'240,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});

    assert(pipeline.pending_attribution_events() == 3);
    assert(pipeline.findings().empty());

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "late-binding",
                     1'250,
                     "host",
                     "boot",
                     {},
                     source,
                     {},
                     {},
                     context});

    assert(pipeline.pending_attribution_events() == 0);
    assert(pipeline.findings().size() == 2);
    const auto& finding = pipeline.findings().back();
    assert(finding.rule_uid == "rule.agent.remote_injection_sequence");
    assert(finding.agent_context.tool_call_uid == "call-late");
    assert(finding.evidence_event_uids ==
           std::vector<std::string>({"late-allocate", "late-write", "late-execute"}));
}

void test_late_root_binding_propagates_to_already_observed_child() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef root{74, 1'300, "late-root", "powershell.exe"};
    const ProcessRef parent_pid_only{74, 0, {}, {}};
    const ProcessRef child{75, 1'310, "late-child", "cmd.exe"};
    const AgentContext context{"session-child-late",
                               "turn-child-late",
                               "message-child-late",
                               "call-child-late",
                               "exec-child-late",
                               "",
                               ""};

    pipeline.ingest({RawEventKind::ProcessStart,
                     "late-root-start",
                     1'300,
                     "host",
                     "boot",
                     agent,
                     root,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "late-child-start",
                     1'310,
                     "host",
                     "boot",
                     parent_pid_only,
                     child,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::FileWrite,
                     "late-child-write",
                     1'320,
                     "host",
                     "boot",
                     child,
                     {},
                     "C:\\Temp\\late-child.exe",
                     "late-child-file",
                     {}});
    assert(pipeline.pending_attribution_events() == 1);

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "late-root-binding",
                     1'330,
                     "host",
                     "boot",
                     {},
                     root,
                     {},
                     {},
                     context});

    assert(pipeline.pending_attribution_events() == 0);
    assert(pipeline.findings().size() == 1);
    assert(pipeline.findings()[0].agent_context.tool_call_uid == "call-child-late");
    assert(pipeline.findings()[0].agent_context.correlation_confidence == "inherited");
}

void test_ten_interleaved_tool_calls_do_not_cross_link() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    std::vector<ProcessRef> workers;
    workers.reserve(10);

    for (int index = 0; index < 10; ++index) {
        const auto suffix = std::to_string(index);
        ProcessRef worker{
            static_cast<std::uint32_t>(100 + index),
            static_cast<std::uint64_t>(2'000 + index),
            "worker-key-" + suffix,
            "powershell.exe",
        };
        workers.push_back(worker);
        const AgentContext context{"session-concurrent",
                                   "turn-concurrent",
                                   "message-" + suffix,
                                   "call-" + suffix,
                                   "exec-" + suffix,
                                   "",
                                   ""};
        pipeline.ingest({RawEventKind::ExecutionBinding,
                         "bind-" + suffix,
                         static_cast<std::uint64_t>(1'900 + index),
                         "host",
                         "boot",
                         {},
                         worker,
                         {},
                         {},
                         context});
    }

    for (int index = 9; index >= 0; --index) {
        const auto suffix = std::to_string(index);
        pipeline.ingest({RawEventKind::ProcessStart,
                         "start-" + suffix,
                         static_cast<std::uint64_t>(2'000 + index),
                         "host",
                         "boot",
                         agent,
                         workers[static_cast<std::size_t>(index)],
                         {},
                         {},
                         {}});
        pipeline.ingest({RawEventKind::FileWrite,
                         "write-" + suffix,
                         static_cast<std::uint64_t>(2'100 + index),
                         "host",
                         "boot",
                         workers[static_cast<std::size_t>(index)],
                         {},
                         "C:\\Temp\\tool-" + suffix + ".exe",
                         "file-" + suffix,
                         {}});
    }

    assert(pipeline.findings().size() == 10);
    for (int finding = 0; finding < 10; ++finding) {
        const auto expected = "call-" + std::to_string(9 - finding);
        assert(pipeline.findings()[static_cast<std::size_t>(finding)].agent_context.tool_call_uid ==
               expected);
    }
}

void test_process_stop_prevents_pid_reuse_inheritance() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef first{88, 3'000, "", "worker.exe"};
    const ProcessRef reused{88, 9'000, "", "worker.exe"};
    const AgentContext context{
        "session-old", "turn-old", "message-old", "call-old", "exec-old", "", ""};

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-old",
                     2'999,
                     "host",
                     "boot",
                     {},
                     first,
                     {},
                     {},
                     context});
    pipeline.ingest(
        {RawEventKind::ProcessStart, "start-old", 3'000, "host", "boot", agent, first, {}, {}, {}});
    pipeline.ingest(
        {RawEventKind::ProcessStop, "stop-old", 3'500, "host", "boot", {}, first, {}, {}, {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-reused",
                     9'000,
                     "host",
                     "boot",
                     agent,
                     reused,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::FileWrite,
                     "write-reused",
                     9'100,
                     "host",
                     "boot",
                     reused,
                     {},
                     "C:\\Temp\\reused.exe",
                     "file-reused",
                     {}});

    assert(pipeline.events().back().agent_context.empty());
    assert(pipeline.findings().empty());
}

void test_remote_allocate_is_not_reported_as_completed_injection() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef source{120, 4'000, "source-key", "tool.exe"};
    const ProcessRef target{220, 4'100, "target-key", "target.exe"};
    const AgentContext context{"session-injection",
                               "turn-injection",
                               "message-injection",
                               "call-injection",
                               "exec-injection",
                               "",
                               ""};

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-source",
                     3'999,
                     "host",
                     "boot",
                     {},
                     source,
                     {},
                     {},
                     context});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-source",
                     4'000,
                     "host",
                     "boot",
                     agent,
                     source,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-target",
                     4'100,
                     "host",
                     "boot",
                     agent,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteAllocate,
                     "remote-allocate",
                     4'200,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});

    assert(pipeline.findings().size() == 1);
    assert(pipeline.findings()[0].rule_uid == "rule.agent.remote_memory_allocate");
    assert(pipeline.findings()[0].evidence_strength == "allocation_only");
    assert(pipeline.findings()[0].assessment == "injection_inconclusive");
}

void test_ordered_remote_injection_sequence_is_attributed_to_tool_call() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef source{121, 5'000, "source-key", "tool.exe"};
    const ProcessRef target{221, 5'100, "target-key", "target.exe"};
    const AgentContext context{"session-injection",
                               "turn-injection",
                               "message-injection",
                               "call-injection",
                               "exec-injection",
                               "",
                               ""};

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-sequence",
                     4'999,
                     "host",
                     "boot",
                     {},
                     source,
                     {},
                     {},
                     context});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-sequence",
                     5'000,
                     "host",
                     "boot",
                     agent,
                     source,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-target",
                     5'100,
                     "host",
                     "boot",
                     agent,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteAllocate,
                     "allocate-evidence",
                     5'200,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteWrite,
                     "write-evidence",
                     5'300,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::TransferExecution,
                     "execute-evidence",
                     5'400,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});

    assert(pipeline.findings().size() == 2);
    const auto& finding = pipeline.findings().back();
    assert(finding.rule_uid == "rule.agent.remote_injection_sequence");
    assert(finding.agent_context.tool_call_uid == "call-injection");
    assert(finding.evidence_strength == "ordered_complete_sequence");
    assert(finding.assessment == "injection_behavior_observed");
    assert(finding.evidence_event_uids.size() == 3);
    assert(finding.evidence_event_uids[0] == "allocate-evidence");
    assert(finding.evidence_event_uids[1] == "write-evidence");
    assert(finding.evidence_event_uids[2] == "execute-evidence");
}

void test_injection_events_from_different_executions_do_not_combine() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef source_a{130, 6'000, "source-a", "tool.exe"};
    const ProcessRef source_b{131, 6'010, "source-b", "tool.exe"};
    const ProcessRef target{230, 6'100, "target-key", "target.exe"};
    const AgentContext context_a{"session", "turn", "message-a", "call-a", "exec-a", "", ""};
    const AgentContext context_b{"session", "turn", "message-b", "call-b", "exec-b", "", ""};

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-a",
                     5'990,
                     "host",
                     "boot",
                     {},
                     source_a,
                     {},
                     {},
                     context_a});
    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind-b",
                     5'991,
                     "host",
                     "boot",
                     {},
                     source_b,
                     {},
                     {},
                     context_b});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-a",
                     6'000,
                     "host",
                     "boot",
                     agent,
                     source_a,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-b",
                     6'010,
                     "host",
                     "boot",
                     agent,
                     source_b,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-target",
                     6'100,
                     "host",
                     "boot",
                     agent,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteAllocate,
                     "allocate-a",
                     6'200,
                     "host",
                     "boot",
                     source_a,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteWrite,
                     "write-b",
                     6'300,
                     "host",
                     "boot",
                     source_b,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::TransferExecution,
                     "execute-b",
                     6'400,
                     "host",
                     "boot",
                     source_b,
                     target,
                     {},
                     {},
                     {}});

    assert(pipeline.findings().size() == 1);
    assert(pipeline.findings()[0].assessment == "injection_inconclusive");
    assert(pipeline.findings()[0].agent_context.tool_call_uid == "call-a");
}

void test_out_of_order_injection_events_do_not_form_sequence() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef source{140, 7'000, "source-key", "tool.exe"};
    const ProcessRef target{240, 7'100, "target-key", "target.exe"};
    const AgentContext context{"session", "turn", "message", "call-order", "exec-order", "", ""};

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind",
                     6'999,
                     "host",
                     "boot",
                     {},
                     source,
                     {},
                     {},
                     context});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-source",
                     7'000,
                     "host",
                     "boot",
                     agent,
                     source,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-target",
                     7'100,
                     "host",
                     "boot",
                     agent,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteWrite,
                     "write-first",
                     7'200,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteAllocate,
                     "allocate-second",
                     7'300,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::TransferExecution,
                     "execute-third",
                     7'400,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});

    assert(pipeline.findings().size() == 1);
    assert(pipeline.findings()[0].assessment == "injection_inconclusive");
}

void test_injection_events_outside_time_window_do_not_form_sequence() {
    Pipeline pipeline;
    const ProcessRef agent{10, 10, "agent-key", "agent.exe"};
    const ProcessRef source{150, 8'000, "source-key", "tool.exe"};
    const ProcessRef target{250, 8'100, "target-key", "target.exe"};
    const AgentContext context{"session", "turn", "message", "call-window", "exec-window", "", ""};

    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "bind",
                     7'999,
                     "host",
                     "boot",
                     {},
                     source,
                     {},
                     {},
                     context});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-source",
                     8'000,
                     "host",
                     "boot",
                     agent,
                     source,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "start-target",
                     8'100,
                     "host",
                     "boot",
                     agent,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteAllocate,
                     "allocate",
                     8'200,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::RemoteWrite,
                     "write-too-late",
                     128'201,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::TransferExecution,
                     "execute",
                     128'202,
                     "host",
                     "boot",
                     source,
                     target,
                     {},
                     {},
                     {}});

    assert(pipeline.findings().size() == 1);
    assert(pipeline.findings()[0].assessment == "injection_inconclusive");
}

void test_workbuddy_environment_maps_only_verified_context() {
    const EnvironmentMap environment{
        {"CODEBUDDY_SESSION_ID", "workbuddy-session"},
        {"CODEBUDDY_TOOL_CALL_ID", "workbuddy-call"},
        {"CODEBUDDY_CONVERSATION_REQUEST_ID", "workbuddy-request"},
    };

    const auto context = workbuddy_context_from_environment(environment);
    assert(context.session_uid == "workbuddy-session");
    assert(context.tool_call_uid == "workbuddy-call");
    assert(context.conversation_request_uid == "workbuddy-request");
    assert(context.turn_uid.empty());
    assert(context.message_uid.empty());
    assert(context.context_status == "partial_missing_turn_and_message");
}

void test_workbuddy_environment_requires_session_and_tool_call() {
    bool rejected = false;
    try {
        (void)workbuddy_context_from_environment(
            EnvironmentMap{{"CODEBUDDY_SESSION_ID", "session-only"}});
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    assert(rejected);
}

void test_sandbox_run_response_creates_exact_execution_binding() {
    SandboxExecutionCorrelator correlator;
    const EnvironmentMap environment{
        {"CODEBUDDY_SESSION_ID", "sandbox-session"},
        {"CODEBUDDY_TOOL_CALL_ID", "sandbox-call"},
        {"CODEBUDDY_CONVERSATION_REQUEST_ID", "sandbox-request"},
    };
    correlator.observe_request({
        "ts-msg-7",
        "sandbox-session",
        environment,
        "host",
        "boot",
        20'000,
    });

    const ProcessRef process{901, 20'010, "sandbox-process-key", "powershell.exe"};
    const auto binding = correlator.observe_response({
        "ts-msg-7",
        "sandbox-session",
        true,
        process,
        20'020,
    });

    assert(binding.has_value());
    assert(binding->kind == RawEventKind::ExecutionBinding);
    assert(binding->agent_context.session_uid == "sandbox-session");
    assert(binding->agent_context.tool_call_uid == "sandbox-call");
    assert(binding->agent_context.conversation_request_uid == "sandbox-request");
    assert(!binding->agent_context.execution_uid.empty());
    assert(binding->object_process.pid == 901);
    assert(correlator.health().bindings_created == 1);
    assert(correlator.health().pending_requests == 0);

    Pipeline pipeline;
    pipeline.ingest(*binding);
    pipeline.ingest({RawEventKind::RemoteAllocate,
                     "sandbox-allocate",
                     20'030,
                     "host",
                     "boot",
                     process,
                     ProcessRef{902, 20'000, "sandbox-target", "target.exe"},
                     {},
                     {},
                     {}});
    assert(pipeline.findings().size() == 1);
    assert(pipeline.findings()[0].agent_context.tool_call_uid == "sandbox-call");
}

void test_sandbox_sync_response_without_pid_remains_unobservable() {
    SandboxExecutionCorrelator correlator;
    const EnvironmentMap environment{
        {"CODEBUDDY_SESSION_ID", "sandbox-session"},
        {"CODEBUDDY_TOOL_CALL_ID", "sandbox-call-sync"},
    };
    correlator.observe_request({
        "ts-msg-sync",
        "sandbox-session",
        environment,
        "host",
        "boot",
        21'000,
    });
    const auto binding = correlator.observe_response({
        "ts-msg-sync",
        "sandbox-session",
        true,
        {},
        21'010,
    });

    assert(!binding.has_value());
    assert(correlator.health().unobservable_processes == 1);
    assert(correlator.health().pending_requests == 0);
}

void test_sandbox_response_must_match_request_session() {
    SandboxExecutionCorrelator correlator;
    const EnvironmentMap environment{
        {"CODEBUDDY_SESSION_ID", "sandbox-session"},
        {"CODEBUDDY_TOOL_CALL_ID", "sandbox-call-session"},
    };
    correlator.observe_request({
        "ts-msg-session",
        "sandbox-session",
        environment,
        "host",
        "boot",
        22'000,
    });
    const auto mismatched = correlator.observe_response({
        "ts-msg-session",
        "other-session",
        true,
        ProcessRef{903, 22'010, {}, "tool.exe"},
        22'020,
    });
    assert(!mismatched.has_value());
    assert(correlator.health().session_mismatches == 1);
    assert(correlator.health().pending_requests == 1);

    const auto matched = correlator.observe_response({
        "ts-msg-session",
        "sandbox-session",
        true,
        ProcessRef{903, 22'010, {}, "tool.exe"},
        22'030,
    });
    assert(matched.has_value());
}

void test_sandbox_ipc_parser_extracts_only_attribution_fields() {
    const auto request = parse_sandbox_ipc_message(R"json({
        "data": {
            "displayCommand": "secret command text",
            "args": ["secret-one", {"nested": true}],
            "env": {
                "SECRET_TOKEN": "must-not-be-retained",
                "CODEBUDDY_TOOL_CALL_ID": "ipc-call",
                "CODEBUDDY_SESSION_ID": "ipc-session",
                "CODEBUDDY_CONVERSATION_REQUEST_ID": "ipc-request"
            },
            "pid": 0
        },
        "command": "RunExecutable",
        "messageId": "ts-msg-ipc",
        "sessionId": "ipc-session"
    })json");

    assert(request.has_value());
    assert(request->kind == SandboxIpcMessageKind::RunExecutableRequest);
    assert(request->session_uid == "ipc-session");
    assert(request->message_id == "ts-msg-ipc");
    assert(request->agent_environment.size() == 3);
    assert(!request->agent_environment.contains("SECRET_TOKEN"));
    assert(request->agent_environment.at("CODEBUDDY_TOOL_CALL_ID") == "ipc-call");

    const auto response = parse_sandbox_ipc_message(R"json({
        "sessionId": "ipc-session",
        "messageId": "ts-msg-ipc",
        "command": "RunExecutable",
        "data": {"processId": "sandbox-process-9", "pid": 904},
        "success": true
    })json");
    assert(response.has_value());
    assert(response->kind == SandboxIpcMessageKind::RunExecutableResponse);
    assert(response->success);
    assert(response->pid == 904);
    assert(response->process_id == "sandbox-process-9");
}

void test_sandbox_ipc_parser_does_not_match_text_inside_payload() {
    const auto ignored = parse_sandbox_ipc_message(R"json({
        "sessionId": "ipc-session",
        "messageId": "ts-msg-ping",
        "command": "Ping",
        "data": {"displayCommand": "{\"command\":\"RunExecutable\"}"}
    })json");
    assert(!ignored.has_value());

    const auto failed = parse_sandbox_ipc_message(R"json({
        "sessionId": "ipc-session",
        "messageId": "ts-msg-failed",
        "command": "RunExecutable",
        "data": null,
        "success": false,
        "error": "denied"
    })json");
    assert(failed.has_value());
    assert(failed->kind == SandboxIpcMessageKind::RunExecutableResponse);
    assert(!failed->success);
    assert(failed->pid == 0);
}

void test_sandbox_ipc_parser_rejects_duplicate_and_malformed_fields() {
    bool duplicate_rejected = false;
    try {
        (void)parse_sandbox_ipc_message(R"json({
            "sessionId": "one",
            "sessionId": "two",
            "messageId": "ts-msg",
            "command": "RunExecutable",
            "data": {}
        })json");
    } catch (const std::invalid_argument&) {
        duplicate_rejected = true;
    }
    assert(duplicate_rejected);

    bool malformed_pid_rejected = false;
    try {
        (void)parse_sandbox_ipc_message(R"json({
            "sessionId": "one",
            "messageId": "ts-msg",
            "command": "RunExecutable",
            "data": {"pid": 01},
            "success": true
        })json");
    } catch (const std::invalid_argument&) {
        malformed_pid_rejected = true;
    }
    assert(malformed_pid_rejected);
}

void test_sandbox_cli_config_rewrites_only_top_level_ipc_address() {
    using agent_edr::rewrite_sandbox_cli_ipc_address;
    const auto rewritten = rewrite_sandbox_cli_ipc_address(
        R"json({"extraPath":["C:\\tools"],"nested":{"ipcAddress":"decoy"},
                 "ipcAddress":"WorkBuddy_front","enabled":false})json",
        "WorkBuddy_backend_42");
    assert(rewritten.original_ipc_address == "WorkBuddy_front");
    assert(rewritten.rewritten_json.find("\"ipcAddress\":\"decoy\"") != std::string::npos);
    assert(rewritten.rewritten_json.find("\"ipcAddress\":\"WorkBuddy_backend_42\"") !=
           std::string::npos);

    bool duplicate_rejected = false;
    try {
        (void)rewrite_sandbox_cli_ipc_address(
            R"json({"ipcAddress":"one","ipcAddress":"two"})json", "backend");
    } catch (const std::invalid_argument&) {
        duplicate_rejected = true;
    }
    assert(duplicate_rejected);

    bool unsafe_rejected = false;
    try {
        (void)rewrite_sandbox_cli_ipc_address(R"json({"ipcAddress":"one"})json",
                                              "..\\pipe\\other");
    } catch (const std::invalid_argument&) {
        unsafe_rejected = true;
    }
    assert(unsafe_rejected);
}

void test_duplicate_event_uid_is_ingested_once() {
    Pipeline pipeline;
    const AgentContext context{
        "session-dedup", "turn-dedup", "message-dedup", "call-dedup", "exec-dedup", "", ""};
    const ProcessRef process{91, 9'100, "process-key-dedup", "tool.exe"};
    const RawEvent binding{RawEventKind::ExecutionBinding,
                           "event-dedup",
                           9'100,
                           "host",
                           "boot",
                           {},
                           process,
                           {},
                           {},
                           context};

    pipeline.ingest(binding);
    pipeline.ingest(binding);

    assert(pipeline.events().size() == 1);
    assert(pipeline.graph().edges.size() == 1);
}

void test_capability_states_have_stable_names() {
    using agent_edr::CapabilityState;
    assert(agent_edr::capability_state_name(CapabilityState::Disabled) == "disabled");
    assert(agent_edr::capability_state_name(CapabilityState::Planned) == "planned");
    assert(agent_edr::capability_state_name(CapabilityState::Available) == "available");
    assert(agent_edr::capability_state_name(CapabilityState::Blocked) == "blocked");
}

int main() {
    test_context_inherits_to_child();
    test_pid_reuse_does_not_merge_context();
    test_concurrent_same_image_does_not_cross_link();
    test_process_start_before_binding_is_reconciled();
    test_injection_events_before_binding_are_replayed_with_context();
    test_late_root_binding_propagates_to_already_observed_child();
    test_ten_interleaved_tool_calls_do_not_cross_link();
    test_process_stop_prevents_pid_reuse_inheritance();
    test_remote_allocate_is_not_reported_as_completed_injection();
    test_ordered_remote_injection_sequence_is_attributed_to_tool_call();
    test_injection_events_from_different_executions_do_not_combine();
    test_out_of_order_injection_events_do_not_form_sequence();
    test_injection_events_outside_time_window_do_not_form_sequence();
    test_workbuddy_environment_maps_only_verified_context();
    test_workbuddy_environment_requires_session_and_tool_call();
    test_sandbox_run_response_creates_exact_execution_binding();
    test_sandbox_sync_response_without_pid_remains_unobservable();
    test_sandbox_response_must_match_request_session();
    test_sandbox_ipc_parser_extracts_only_attribution_fields();
    test_sandbox_ipc_parser_does_not_match_text_inside_payload();
    test_sandbox_ipc_parser_rejects_duplicate_and_malformed_fields();
    test_sandbox_cli_config_rewrites_only_top_level_ipc_address();
    test_duplicate_event_uid_is_ingested_once();
    test_capability_states_have_stable_names();

    std::cout << "pipeline_test passed\n";
    return 0;
}
