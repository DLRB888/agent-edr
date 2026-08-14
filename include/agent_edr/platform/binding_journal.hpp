#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "agent_edr/domain/events.hpp"

namespace agent_edr {

// The journal is the durable cross-process handoff between a short-lived tool
// proxy and the privileged ETW sensor. Only Binding records become RawEvents;
// status records remain audit metadata.
[[nodiscard]] std::string serialize_execution_binding(const RawEvent& binding);
[[nodiscard]] std::string serialize_execution_status(std::uint64_t time_ms,
                                                     std::string_view execution_uid,
                                                     std::string_view status,
                                                     std::string_view detail);
[[nodiscard]] std::optional<RawEvent> parse_execution_binding(std::string_view record);

struct BindingJournalHealth {
    bool running{};
    std::uint64_t records_read{};
    std::uint64_t bindings_emitted{};
    std::uint64_t parse_failures{};
    std::uint64_t callback_failures{};
    std::uint32_t last_error{};
    std::string status;
};

struct BindingJournalWatcherConfig {
    std::filesystem::path path;
    // Replaying is useful after sensor restart. Live smoke tests start at the
    // current end so old executions cannot affect a new assertion.
    bool replay_existing{true};
    std::filesystem::path acknowledgement_directory;
};

class BindingJournalWatcher {
   public:
    using EventCallback = std::function<void(const RawEvent&)>;

    explicit BindingJournalWatcher(BindingJournalWatcherConfig config);
    ~BindingJournalWatcher();

    BindingJournalWatcher(const BindingJournalWatcher&) = delete;
    BindingJournalWatcher& operator=(const BindingJournalWatcher&) = delete;

    void start(EventCallback callback);
    void stop();
    [[nodiscard]] BindingJournalHealth health() const;

   private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace agent_edr
