#include "agent_edr/core/detection_engine.hpp"

#include <algorithm>
#include <cctype>
#include <string>

#include "agent_edr/core/uid.hpp"

namespace agent_edr {
namespace {

constexpr std::uint64_t kInjectionSequenceWindowMs = 120'000;

bool ends_with_exe(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return value.ends_with(".exe");
}

std::string injection_sequence_key(const OcsfEvent& event) {
    return event.agent_context.execution_uid + '|' + event.subject.uid + '|' + event.object.uid;
}

bool is_within_window(std::uint64_t first, std::uint64_t second) {
    return second >= first && second - first <= kInjectionSequenceWindowMs;
}

Finding make_finding(const OcsfEvent& event, std::string rule_uid, std::string title,
                     std::string severity, std::vector<std::string> evidence,
                     std::string evidence_strength, std::string assessment) {
    std::string material = rule_uid;
    for (const auto& event_uid : evidence) {
        material += '|';
        material += event_uid;
    }
    return Finding{
        stable_uid("finding", material),
        std::move(rule_uid),
        std::move(title),
        std::move(severity),
        event.subject.uid,
        std::move(evidence),
        event.agent_context,
        std::move(evidence_strength),
        std::move(assessment),
    };
}

}  // namespace

std::vector<Finding> DetectionEngine::evaluate(const OcsfEvent& event) {
    if (!event.operation_succeeded) {
        return {};
    }
    if (event.relation == "Write" && ends_with_exe(event.object.name) &&
        !event.agent_context.empty()) {
        return {make_finding(event, "rule.agent.tool_writes_executable",
                             "Agent tool execution wrote an executable file", "high",
                             {event.event_uid}, "single_event", "suspicious_behavior")};
    }

    if (event.agent_context.empty() || event.agent_context.execution_uid.empty()) {
        return {};
    }

    const auto key = injection_sequence_key(event);
    if (event.relation == "RemoteAllocate") {
        injection_sequences_[key] = InjectionSequence{
            event.time_ms,
            0,
            event.event_uid,
            {},
        };
        return {make_finding(event, "rule.agent.remote_memory_allocate",
                             "Agent tool process allocated memory in another process", "medium",
                             {event.event_uid}, "allocation_only", "injection_inconclusive")};
    }

    const auto sequence = injection_sequences_.find(key);
    if (sequence == injection_sequences_.end()) {
        return {};
    }

    if (event.relation == "RemoteWrite") {
        if (!is_within_window(sequence->second.allocate_time_ms, event.time_ms)) {
            injection_sequences_.erase(sequence);
            return {};
        }
        sequence->second.write_time_ms = event.time_ms;
        sequence->second.write_event_uid = event.event_uid;
        return {};
    }

    if (event.relation != "TransferExecution" || sequence->second.write_time_ms == 0) {
        return {};
    }
    if (!is_within_window(sequence->second.write_time_ms, event.time_ms) ||
        !is_within_window(sequence->second.allocate_time_ms, event.time_ms)) {
        injection_sequences_.erase(sequence);
        return {};
    }

    auto finding = make_finding(
        event, "rule.agent.remote_injection_sequence",
        "Agent tool process completed a remote injection behavior sequence", "high",
        {sequence->second.allocate_event_uid, sequence->second.write_event_uid, event.event_uid},
        "ordered_complete_sequence", "injection_behavior_observed");
    injection_sequences_.erase(sequence);
    return {std::move(finding)};
}

}  // namespace agent_edr
