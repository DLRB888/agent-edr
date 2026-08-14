#include "agent_edr/core/graph_builder.hpp"

#include "agent_edr/core/uid.hpp"

namespace agent_edr {

void GraphBuilder::ingest(const OcsfEvent& event) {
    graph_.nodes.insert_or_assign(event.subject.uid, event.subject);
    graph_.nodes.insert_or_assign(event.object.uid, event.object);

    const auto material =
        event.subject.uid + '|' + event.relation + '|' + event.object.uid + '|' + event.event_uid;
    graph_.edges.push_back(GraphEdge{
        stable_uid("edge", material),
        event.subject.uid,
        event.relation,
        event.object.uid,
        event.event_uid,
        event.time_ms,
        event.agent_context.correlation_method,
        event.agent_context.correlation_confidence,
    });
}

}  // namespace agent_edr
