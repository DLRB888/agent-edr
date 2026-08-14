#include <iostream>
#include <string_view>

#include "agent_edr/core/pipeline.hpp"

namespace {

using agent_edr::AgentContext;
using agent_edr::Pipeline;
using agent_edr::ProcessRef;
using agent_edr::RawEvent;
using agent_edr::RawEventKind;

void ingest_process_context(Pipeline& pipeline, const AgentContext& context,
                            const ProcessRef& agent, const ProcessRef& source,
                            const ProcessRef& target, std::string_view suffix,
                            std::uint64_t base_time) {
    const auto text = std::string(suffix);
    pipeline.ingest({RawEventKind::ExecutionBinding,
                     "binding-" + text,
                     base_time - 1,
                     "host-demo",
                     "boot-demo",
                     {},
                     source,
                     {},
                     {},
                     context});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "source-start-" + text,
                     base_time,
                     "host-demo",
                     "boot-demo",
                     agent,
                     source,
                     {},
                     {},
                     {}});
    pipeline.ingest({RawEventKind::ProcessStart,
                     "target-start-" + text,
                     base_time + 10,
                     "host-demo",
                     "boot-demo",
                     agent,
                     target,
                     {},
                     {},
                     {}});
}

void print_findings(std::string_view title, const Pipeline& pipeline) {
    std::cout << "\n" << title << '\n';
    for (const auto& finding : pipeline.findings()) {
        std::cout << "rule=" << finding.rule_uid << '\n'
                  << "assessment=" << finding.assessment << '\n'
                  << "evidence_strength=" << finding.evidence_strength << '\n'
                  << "tool_call_uid=" << finding.agent_context.tool_call_uid << '\n'
                  << "evidence_count=" << finding.evidence_event_uids.size() << "\n\n";
    }
}

}  // namespace

int main() {
    const ProcessRef agent{10, 100, "agent-key", "workbuddy.exe"};

    Pipeline allocation_only;
    const AgentContext partial_context{
        "session-demo", "turn-demo", "message-partial", "call-partial", "exec-partial", "", ""};
    const ProcessRef partial_source{100, 1'000, "source-partial", "tool.exe"};
    const ProcessRef partial_target{200, 1'010, "target-partial", "target.exe"};
    ingest_process_context(allocation_only, partial_context, agent, partial_source, partial_target,
                           "partial", 1'000);
    allocation_only.ingest({RawEventKind::RemoteAllocate,
                            "evidence-allocate-only",
                            1'100,
                            "host-demo",
                            "boot-demo",
                            partial_source,
                            partial_target,
                            {},
                            {},
                            {}});

    Pipeline complete_sequence;
    const AgentContext complete_context{
        "session-demo", "turn-demo", "message-complete", "call-complete", "exec-complete", "", ""};
    const ProcessRef complete_source{101, 2'000, "source-complete", "tool.exe"};
    const ProcessRef complete_target{201, 2'010, "target-complete", "target.exe"};
    ingest_process_context(complete_sequence, complete_context, agent, complete_source,
                           complete_target, "complete", 2'000);
    complete_sequence.ingest({RawEventKind::RemoteAllocate,
                              "evidence-allocate",
                              2'100,
                              "host-demo",
                              "boot-demo",
                              complete_source,
                              complete_target,
                              {},
                              {},
                              {}});
    complete_sequence.ingest({RawEventKind::RemoteWrite,
                              "evidence-write",
                              2'200,
                              "host-demo",
                              "boot-demo",
                              complete_source,
                              complete_target,
                              {},
                              {},
                              {}});
    complete_sequence.ingest({RawEventKind::TransferExecution,
                              "evidence-execute",
                              2'300,
                              "host-demo",
                              "boot-demo",
                              complete_source,
                              complete_target,
                              {},
                              {},
                              {}});

    print_findings("Scenario A: allocation evidence only", allocation_only);
    print_findings("Scenario B: ordered allocate/write/execute evidence", complete_sequence);
    std::cout
        << "The complete sequence proves observed injection behavior, not malicious intent.\n";
    return 0;
}
