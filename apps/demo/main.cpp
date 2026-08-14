#include <iostream>
#include <vector>

#include "agent_edr/core/pipeline.hpp"

using agent_edr::AgentContext;
using agent_edr::Pipeline;
using agent_edr::ProcessRef;
using agent_edr::RawEvent;
using agent_edr::RawEventKind;

namespace {

std::vector<RawEvent> demo_events() {
    const AgentContext context{"session-01", "turn-08", "message-15", "call-23", "exec-72", "", ""};
    const ProcessRef agent{1000, 100, "agent-key", "agent.exe"};
    const ProcessRef shell{2000, 200, "shell-key", "powershell.exe"};
    const ProcessRef child{2100, 300, "child-key", "setup.exe"};

    return {
        {RawEventKind::ExecutionBinding,
         "binding-1",
         190,
         "host-01",
         "boot-01",
         {},
         shell,
         {},
         {},
         context},
        {RawEventKind::ProcessStart,
         "process-1",
         200,
         "host-01",
         "boot-01",
         agent,
         shell,
         {},
         {},
         {}},
        {RawEventKind::ProcessStart,
         "process-2",
         300,
         "host-01",
         "boot-01",
         shell,
         child,
         {},
         {},
         {}},
        {RawEventKind::FileWrite,
         "file-1",
         350,
         "host-01",
         "boot-01",
         child,
         {},
         "C:\\Temp\\payload.exe",
         "volume-3:file-91",
         {}},
        {RawEventKind::DnsQuery,
         "dns-1",
         360,
         "host-01",
         "boot-01",
         child,
         {},
         "example.test",
         "example.test",
         {}},
        {RawEventKind::NetworkConnect,
         "network-1",
         370,
         "host-01",
         "boot-01",
         child,
         {},
         "203.0.113.10:443",
         "tcp-flow-1",
         {}},
        {RawEventKind::ServiceCreate,
         "service-1",
         380,
         "host-01",
         "boot-01",
         child,
         {},
         "DemoUpdateService",
         "DemoUpdateService",
         {}},
    };
}

}  // namespace

int main() {
    Pipeline pipeline;
    for (const auto& event : demo_events()) {
        pipeline.ingest(event);
    }

    std::cout << "OCSF events: " << pipeline.events().size() << '\n';
    std::cout << "Graph nodes: " << pipeline.graph().nodes.size() << '\n';
    std::cout << "Graph edges: " << pipeline.graph().edges.size() << "\n\n";

    for (const auto& edge : pipeline.graph().edges) {
        const auto& source = pipeline.graph().nodes.at(edge.source_uid);
        const auto& target = pipeline.graph().nodes.at(edge.target_uid);
        std::cout << source.type << ':' << source.name << " --" << edge.relation << "--> "
                  << target.type << ':' << target.name << " [" << edge.correlation_confidence
                  << "]\n";
    }

    std::cout << "\nFindings: " << pipeline.findings().size() << '\n';
    for (const auto& finding : pipeline.findings()) {
        std::cout << finding.severity << " | " << finding.rule_uid
                  << " | session=" << finding.agent_context.session_uid
                  << " | tool_call=" << finding.agent_context.tool_call_uid << '\n';
    }
}
