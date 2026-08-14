#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace agent_edr {

enum class RawEventKind {
    ExecutionBinding,
    ProcessStart,
    ProcessStop,
    RemoteAllocate,
    RemoteWrite,
    TransferExecution,
    FileWrite,
    NetworkConnect,
    DnsQuery,
    ServiceCreate,
};

// Identifies the exact ETW schema that produced a raw event. Event IDs alone
// are not stable enough because Windows providers can change fields by version.
struct RawSourceCoordinates {
    std::string provider_guid;
    std::uint16_t event_id{};
    std::uint8_t version{};
    std::uint16_t task{};
    std::uint8_t opcode{};
};

struct ProcessRef {
    std::uint32_t pid{};
    std::uint64_t start_time_ms{};
    std::string process_key;
    std::string image;
};

struct AgentContext {
    std::string session_uid;
    std::string turn_uid;
    std::string message_uid;
    std::string tool_call_uid;
    std::string execution_uid;
    std::string correlation_method;
    std::string correlation_confidence;
    std::string conversation_request_uid;
    std::string context_status;

    [[nodiscard]] bool empty() const { return tool_call_uid.empty(); }
};

struct RawEvent {
    RawEventKind kind{};
    std::string event_uid;
    std::uint64_t time_ms{};
    std::string device_uid;
    std::string boot_uid;
    ProcessRef actor_process;
    ProcessRef object_process;
    std::string object_name;
    std::string object_uid_hint;
    AgentContext agent_context;
    RawSourceCoordinates source;
    bool operation_succeeded{true};
    std::uint32_t operation_status{};
};

struct EntityRef {
    std::string uid;
    std::string type;
    std::string name;
    std::uint32_t pid{};
};

struct OcsfEvent {
    std::string schema_version{"1.9.0"};
    std::string event_uid;
    std::uint64_t time_ms{};
    std::uint32_t class_uid{};
    std::string class_name;
    std::uint32_t activity_id{};
    std::string activity_name;
    std::uint32_t type_uid{};
    EntityRef subject;
    std::string relation;
    EntityRef object;
    AgentContext agent_context;
    std::string raw_source;
    bool operation_succeeded{true};
    std::uint32_t operation_status{};
};

struct Finding {
    std::string finding_uid;
    std::string rule_uid;
    std::string title;
    std::string severity;
    std::string anchor_entity_uid;
    std::vector<std::string> evidence_event_uids;
    AgentContext agent_context;
    std::string evidence_strength;
    std::string assessment;
};

}  // namespace agent_edr
