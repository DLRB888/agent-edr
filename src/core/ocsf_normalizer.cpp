#include "agent_edr/core/ocsf_normalizer.hpp"

#include <sstream>
#include <stdexcept>

#include "agent_edr/core/uid.hpp"

namespace agent_edr {
namespace {

void set_type(OcsfEvent& event, std::uint32_t class_uid, std::string class_name,
              std::uint32_t activity_id, std::string activity_name, std::string relation) {
    event.class_uid = class_uid;
    event.class_name = std::move(class_name);
    event.activity_id = activity_id;
    event.activity_name = std::move(activity_name);
    event.type_uid = class_uid * 100U + activity_id;
    event.relation = std::move(relation);
}

EntityRef external_entity(const RawEvent& raw, std::string type) {
    const auto material = raw.device_uid + '|' + type + '|' +
                          (raw.object_uid_hint.empty() ? raw.object_name : raw.object_uid_hint);
    return EntityRef{
        stable_uid(type, material),
        std::move(type),
        raw.object_name,
        0,
    };
}

}  // namespace

OcsfEvent OcsfNormalizer::normalize(const RawEvent& raw) const {
    OcsfEvent event;
    event.event_uid = raw.event_uid;
    event.time_ms = raw.time_ms;
    event.operation_succeeded = raw.operation_succeeded;
    event.operation_status = raw.operation_status;
    if (raw.source.provider_guid.empty()) {
        event.raw_source = "synthetic";
    } else {
        std::ostringstream source;
        source << raw.source.provider_guid << "/event=" << raw.source.event_id
               << "/version=" << static_cast<unsigned int>(raw.source.version)
               << "/task=" << raw.source.task
               << "/opcode=" << static_cast<unsigned int>(raw.source.opcode);
        event.raw_source = source.str();
    }

    switch (raw.kind) {
        case RawEventKind::ExecutionBinding:
            set_type(event, 9901, "EADR Agent Execution", 1, "Execute", "Executes");
            event.subject = EntityRef{
                raw.agent_context.tool_call_uid,
                "tool_call",
                raw.agent_context.tool_call_uid,
                0,
            };
            event.object = resolver_.resolve_process(raw, raw.object_process);
            event.agent_context = resolver_.context_for_process(raw, raw.object_process);
            break;

        case RawEventKind::ProcessStart:
            set_type(event, 1007, "Process Activity", 1, "Launch", "ProcessCreate");
            event.subject = resolver_.resolve_process(raw, raw.actor_process);
            event.object = resolver_.resolve_process(raw, raw.object_process);
            event.agent_context = resolver_.context_for_process(raw, raw.object_process);
            break;

        case RawEventKind::ProcessStop:
            set_type(event, 1007, "Process Activity", 2, "Terminate", "ProcessStop");
            event.subject = resolver_.resolve_process(raw, raw.object_process);
            event.object = event.subject;
            event.agent_context = raw.agent_context;
            break;

        case RawEventKind::RemoteAllocate:
            set_type(event, 9903, "EADR Process Memory Activity", 1, "Allocate", "RemoteAllocate");
            event.subject = resolver_.resolve_process(raw, raw.actor_process);
            event.object = resolver_.resolve_process(raw, raw.object_process);
            event.agent_context = resolver_.context_for_process(raw, raw.actor_process);
            break;

        case RawEventKind::RemoteWrite:
            set_type(event, 9903, "EADR Process Memory Activity", 2,
                     raw.operation_succeeded ? "Write" : "Write Attempt",
                     raw.operation_succeeded ? "RemoteWrite" : "RemoteWriteAttempt");
            event.subject = resolver_.resolve_process(raw, raw.actor_process);
            event.object = resolver_.resolve_process(raw, raw.object_process);
            event.agent_context = resolver_.context_for_process(raw, raw.actor_process);
            break;

        case RawEventKind::TransferExecution:
            set_type(event, 9903, "EADR Process Memory Activity", 3, "Execute",
                     "TransferExecution");
            event.subject = resolver_.resolve_process(raw, raw.actor_process);
            event.object = resolver_.resolve_process(raw, raw.object_process);
            event.agent_context = resolver_.context_for_process(raw, raw.actor_process);
            break;

        case RawEventKind::FileWrite:
            set_type(event, 1001, "File System Activity", 3, "Update", "Write");
            event.subject = resolver_.resolve_process(raw, raw.actor_process);
            event.object = external_entity(raw, "file");
            event.agent_context = resolver_.context_for_process(raw, raw.actor_process);
            break;

        case RawEventKind::NetworkConnect:
            set_type(event, 4001, "Network Activity", 1, "Open", "Connect");
            event.subject = resolver_.resolve_process(raw, raw.actor_process);
            event.object = external_entity(raw, "network_endpoint");
            event.agent_context = resolver_.context_for_process(raw, raw.actor_process);
            break;

        case RawEventKind::DnsQuery:
            set_type(event, 4003, "DNS Activity", 1, "Query", "DnsQuery");
            event.subject = resolver_.resolve_process(raw, raw.actor_process);
            event.object = external_entity(raw, "domain");
            event.agent_context = resolver_.context_for_process(raw, raw.actor_process);
            break;

        case RawEventKind::ServiceCreate:
            set_type(event, 9902, "EADR Windows Service Activity", 1, "Create", "CreateService");
            event.subject = resolver_.resolve_process(raw, raw.actor_process);
            event.object = external_entity(raw, "windows_service");
            event.agent_context = resolver_.context_for_process(raw, raw.actor_process);
            break;
    }

    return event;
}

}  // namespace agent_edr
