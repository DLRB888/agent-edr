#include "agent_edr/platform/threat_intelligence_collector.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iterator>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "agent_edr/core/uid.hpp"

#define NOMINMAX
#include <Windows.h>
#include <evntrace.h>
#include <tdh.h>
#include <winevt.h>

namespace agent_edr {
namespace {

constexpr GUID kThreatIntelligenceProvider = {
    0xf4e1897c,
    0xbb5d,
    0x5668,
    {0xf1, 0xd8, 0x04, 0x0f, 0x4d, 0x8d, 0xd3, 0x44},
};

constexpr ULONGLONG kRemoteAllocateKeyword = 0x0000'0000'0000'0004ULL;
constexpr ULONGLONG kRemoteQueueApcKeyword = 0x0000'0000'0000'1000ULL;
constexpr ULONGLONG kRemoteSetThreadContextKeyword = 0x0000'0000'0000'4000ULL;
constexpr ULONGLONG kRemoteWriteKeyword = 0x0000'0000'0008'0000ULL;
constexpr ULONGLONG kSelectedKeywords = kRemoteAllocateKeyword | kRemoteQueueApcKeyword |
                                        kRemoteSetThreadContextKeyword | kRemoteWriteKeyword;
constexpr std::uint64_t kWindowsToUnixEpoch100ns = 116'444'736'000'000'000ULL;
constexpr wchar_t kThreatIntelligenceChannel[] =
    L"Microsoft-Windows-Threat-Intelligence/Analytic";

constexpr std::array<const wchar_t*, 7> kEventValuePaths{
    L"Event/EventData/Data[@Name='CallingProcessId']",
    L"Event/EventData/Data[@Name='CallingProcessCreateTime']",
    L"Event/EventData/Data[@Name='CallingProcessStartKey']",
    L"Event/EventData/Data[@Name='TargetProcessId']",
    L"Event/EventData/Data[@Name='TargetProcessCreateTime']",
    L"Event/EventData/Data[@Name='TargetProcessStartKey']",
    L"Event/EventData/Data[@Name='OperationStatus']",
};
constexpr std::array<const wchar_t*, 5> kSystemValuePaths{
    L"Event/System/EventID",
    L"Event/System/Version",
    L"Event/System/Task",
    L"Event/System/Opcode",
    L"Event/System/TimeCreated/@SystemTime",
};

struct DecodedProperty {
    USHORT input_type{};
    std::vector<std::byte> bytes;
};

std::uint64_t windows_time_to_unix_ms(std::uint64_t windows_time) {
    if (windows_time <= kWindowsToUnixEpoch100ns) {
        return 0;
    }
    return (windows_time - kWindowsToUnixEpoch100ns) / 10'000ULL;
}

std::wstring metadata_string(const TRACE_EVENT_INFO& information, ULONG offset,
                             std::size_t buffer_size) {
    if (offset == 0 || offset >= buffer_size) {
        return {};
    }
    const auto* base = reinterpret_cast<const std::byte*>(&information);
    const auto* value = reinterpret_cast<const wchar_t*>(base + offset);
    const auto available = (buffer_size - offset) / sizeof(wchar_t);
    std::size_t length = 0;
    while (length < available && value[length] != L'\0') {
        ++length;
    }
    return length < available ? std::wstring(value, length) : std::wstring{};
}

std::optional<DecodedProperty> read_property(const EVENT_RECORD& record,
                                             const TRACE_EVENT_INFO& information,
                                             std::size_t information_size,
                                             std::wstring_view requested_name) {
    for (ULONG index = 0; index < information.TopLevelPropertyCount; ++index) {
        const auto& property = information.EventPropertyInfoArray[index];
        if ((property.Flags & PropertyStruct) != 0) {
            continue;
        }
        const auto name = metadata_string(information, property.NameOffset, information_size);
        if (name != requested_name) {
            continue;
        }

        PROPERTY_DATA_DESCRIPTOR descriptor{};
        descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name.c_str());
        descriptor.ArrayIndex = ULONG_MAX;
        ULONG size = 0;
        auto status = TdhGetPropertySize(const_cast<EVENT_RECORD*>(&record), 0, nullptr, 1,
                                         &descriptor, &size);
        if (status != ERROR_SUCCESS || size == 0) {
            return std::nullopt;
        }

        DecodedProperty result;
        result.input_type = property.nonStructType.InType;
        result.bytes.resize(size);
        status = TdhGetProperty(const_cast<EVENT_RECORD*>(&record), 0, nullptr, 1, &descriptor,
                                size, reinterpret_cast<BYTE*>(result.bytes.data()));
        return status == ERROR_SUCCESS ? std::optional<DecodedProperty>(std::move(result))
                                       : std::nullopt;
    }
    return std::nullopt;
}

std::optional<std::uint64_t> unsigned_value(const DecodedProperty& property) {
    if (property.bytes.size() >= sizeof(std::uint64_t) &&
        (property.input_type == TDH_INTYPE_UINT64 || property.input_type == TDH_INTYPE_HEXINT64 ||
         property.input_type == TDH_INTYPE_FILETIME || property.input_type == TDH_INTYPE_POINTER)) {
        std::uint64_t value = 0;
        std::memcpy(&value, property.bytes.data(), sizeof(value));
        return value;
    }
    if (property.bytes.size() >= sizeof(std::uint32_t)) {
        std::uint32_t value = 0;
        std::memcpy(&value, property.bytes.data(), sizeof(value));
        return value;
    }
    return std::nullopt;
}

std::optional<std::uint64_t> read_unsigned(const EVENT_RECORD& record,
                                           const TRACE_EVENT_INFO& information,
                                           std::size_t information_size, std::wstring_view name) {
    const auto property = read_property(record, information, information_size, name);
    return property ? unsigned_value(*property) : std::nullopt;
}

std::string hexadecimal(std::uint64_t value) {
    std::ostringstream output;
    output << std::hex << value;
    return output.str();
}

std::string guid_string(const GUID& guid) {
    std::ostringstream output;
    output << '{' << std::hex << std::setfill('0') << std::setw(8) << guid.Data1 << '-'
           << std::setw(4) << guid.Data2 << '-' << std::setw(4) << guid.Data3 << '-' << std::setw(2)
           << static_cast<unsigned int>(guid.Data4[0]) << std::setw(2)
           << static_cast<unsigned int>(guid.Data4[1]) << '-';
    for (std::size_t index = 2; index < std::size(guid.Data4); ++index) {
        output << std::setw(2) << static_cast<unsigned int>(guid.Data4[index]);
    }
    output << '}';
    return output.str();
}

std::optional<RawEventKind> event_kind(ULONGLONG keyword) {
    if ((keyword & kRemoteAllocateKeyword) != 0) {
        return RawEventKind::RemoteAllocate;
    }
    if ((keyword & kRemoteWriteKeyword) != 0) {
        return RawEventKind::RemoteWrite;
    }
    if ((keyword & (kRemoteQueueApcKeyword | kRemoteSetThreadContextKeyword)) != 0) {
        return RawEventKind::TransferExecution;
    }
    return std::nullopt;
}

std::optional<RawEventKind> event_kind(std::uint16_t event_id) {
    switch (event_id) {
        case 1:
            return RawEventKind::RemoteAllocate;
        case 14:
            return RawEventKind::RemoteWrite;
        case 4:
        case 5:
            return RawEventKind::TransferExecution;
        default:
            return std::nullopt;
    }
}

std::optional<std::uint64_t> variant_unsigned(const EVT_VARIANT& value) {
    switch (value.Type & EVT_VARIANT_TYPE_MASK) {
        case EvtVarTypeByte:
            return value.ByteVal;
        case EvtVarTypeUInt16:
            return value.UInt16Val;
        case EvtVarTypeUInt32:
        case EvtVarTypeHexInt32:
            return value.UInt32Val;
        case EvtVarTypeUInt64:
        case EvtVarTypeHexInt64:
        case EvtVarTypeFileTime:
            return value.UInt64Val;
        default:
            return std::nullopt;
    }
}

std::vector<std::byte> render_event_values(EVT_HANDLE context, EVT_HANDLE event) {
    DWORD size = 0;
    DWORD count = 0;
    if (EvtRender(context, event, EvtRenderEventValues, 0, nullptr, &size, &count) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0) {
        throw std::runtime_error("EvtRender(size) failed for Threat Intelligence");
    }
    std::vector<std::byte> buffer(size);
    if (!EvtRender(context, event, EvtRenderEventValues, size, buffer.data(), &size, &count)) {
        throw std::runtime_error("EvtRender(data) failed for Threat Intelligence");
    }
    return buffer;
}

std::runtime_error windows_failure(std::string_view operation, DWORD error) {
    return std::runtime_error(std::string(operation) + " with Windows error " +
                              std::to_string(error));
}

bool channel_enabled(EVT_HANDLE configuration) {
    EVT_VARIANT value{};
    DWORD used = 0;
    if (!EvtGetChannelConfigProperty(configuration, EvtChannelConfigEnabled, 0, sizeof(value),
                                     &value, &used)) {
        const auto error = GetLastError();
        throw windows_failure("EvtGetChannelConfigProperty failed for Threat Intelligence",
                              error);
    }
    return value.BooleanVal != FALSE;
}

void set_channel_enabled(EVT_HANDLE configuration, bool enabled) {
    EVT_VARIANT value{};
    value.Type = EvtVarTypeBoolean;
    value.BooleanVal = enabled ? TRUE : FALSE;
    if (!EvtSetChannelConfigProperty(configuration, EvtChannelConfigEnabled, 0, &value)) {
        const auto error = GetLastError();
        throw windows_failure("EvtSetChannelConfigProperty failed for Threat Intelligence",
                              error);
    }
    if (!EvtSaveChannelConfig(configuration, 0)) {
        const auto error = GetLastError();
        throw windows_failure("EvtSaveChannelConfig failed for Threat Intelligence", error);
    }
}

}  // namespace

class ThreatIntelligenceCollector::Impl {
   public:
    explicit Impl(EtwCollectorConfig config) : config_(std::move(config)) {
        if (config_.device_uid.empty() || config_.boot_uid.empty()) {
            throw std::invalid_argument(
                "Threat Intelligence collector requires device and boot UIDs");
        }
    }

    ~Impl() { stop(); }

    void start(EventCallback callback, HealthCallback health_callback) {
        if (!callback) {
            throw std::invalid_argument("Threat Intelligence collector requires an event callback");
        }
        {
            std::scoped_lock lock(mutex_);
            if (health_.running) {
                throw std::logic_error("Threat Intelligence collector is already running");
            }
            callback_ = std::move(callback);
            health_callback_ = std::move(health_callback);
            health_ = {};
            direct_enable_without_extended_property_ = false;
            health_.status = "starting";
        }

        session_name_ = L"AgentEdrThreatIntel-" + std::to_wstring(GetCurrentProcessId());
        reset_properties();
        auto status = StartTraceW(&session_handle_, session_name_.c_str(), properties());
        if (status != ERROR_SUCCESS) {
            fail_start(status, "StartTraceW failed for Threat Intelligence");
        }

        ENABLE_TRACE_PARAMETERS parameters{};
        parameters.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        parameters.EnableProperty = EVENT_ENABLE_PROPERTY_PROCESS_START_KEY;
        status = EnableTraceEx2(session_handle_, &kThreatIntelligenceProvider,
                                EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION,
                                kSelectedKeywords, 0, 0, &parameters);
        if (status == ERROR_ACCESS_DENIED) {
            status = EnableTraceEx2(session_handle_, &kThreatIntelligenceProvider,
                                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                    TRACE_LEVEL_INFORMATION, kSelectedKeywords, 0, 0, nullptr);
            direct_enable_without_extended_property_ = status == ERROR_SUCCESS;
        }
        if (status != ERROR_SUCCESS) {
            ControlTraceW(session_handle_, session_name_.c_str(), properties(),
                          EVENT_TRACE_CONTROL_STOP);
            session_handle_ = 0;
            if (status == ERROR_ACCESS_DENIED) {
                start_event_log_fallback();
                return;
            }
            fail_start(status, "EnableTraceEx2 failed for Threat Intelligence");
        }

        EVENT_TRACE_LOGFILEW trace{};
        trace.LoggerName = session_name_.data();
        trace.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        trace.EventRecordCallback = &Impl::event_record_callback;
        trace.Context = this;
        trace_handle_ = OpenTraceW(&trace);
        if (trace_handle_ == INVALID_PROCESSTRACE_HANDLE) {
            const auto error = GetLastError();
            stop_session();
            fail_start(error, "OpenTraceW failed for Threat Intelligence");
        }

        {
            std::scoped_lock lock(mutex_);
            health_.running = true;
            health_.status = direct_enable_without_extended_property_
                                 ? "running_without_extended_process_key"
                                 : "running";
        }
        publish_health();
        worker_ = std::thread([this] {
            const auto status = ProcessTrace(&trace_handle_, 1, nullptr, nullptr);
            if (status != ERROR_SUCCESS && status != ERROR_CANCELLED) {
                std::scoped_lock lock(mutex_);
                health_.last_error = status;
                health_.status = "process_trace_failed";
            }
            publish_health();
        });
    }

    void stop() {
        const auto had_event_log_fallback = event_log_capture_active_;
        stop_event_log_fallback(true);
        bool stopped_fallback_only = false;
        {
            std::scoped_lock lock(mutex_);
            if (session_handle_ == 0 && !worker_.joinable()) {
                if (had_event_log_fallback) {
                    health_.running = false;
                    if (health_.status == "running_event_log_capture_delayed") {
                        health_.status = health_.events_received == 0
                                             ? "stopped_event_log_capture_no_provider_events"
                                             : "stopped_event_log_capture_replayed";
                    }
                }
                stopped_fallback_only = true;
            }
        }
        if (stopped_fallback_only) {
            publish_health();
            return;
        }
        query_loss_counters();
        stop_session();
        if (worker_.joinable()) {
            worker_.join();
        }
        if (trace_handle_ != INVALID_PROCESSTRACE_HANDLE) {
            CloseTrace(trace_handle_);
            trace_handle_ = INVALID_PROCESSTRACE_HANDLE;
        }
        {
            std::scoped_lock lock(mutex_);
            health_.running = false;
            if (health_.status == "running") {
                health_.status = "stopped";
            } else if (health_.status == "running_without_extended_process_key") {
                health_.status = "stopped_without_extended_process_key";
            } else if (health_.status == "running_event_log_capture_delayed") {
                health_.status = "stopped_event_log_capture_replayed";
            }
        }
        publish_health();
    }

    [[nodiscard]] EtwCollectorHealth health() const {
        std::scoped_lock lock(mutex_);
        return health_;
    }

   private:
    static void WINAPI event_record_callback(EVENT_RECORD* record) {
        if (record != nullptr && record->UserContext != nullptr) {
            static_cast<Impl*>(record->UserContext)->on_event(*record);
        }
    }

    void on_event(const EVENT_RECORD& record) noexcept {
        try {
            if (record.EventHeader.ProviderId != kThreatIntelligenceProvider) {
                return;
            }
            const auto kind = event_kind(record.EventHeader.EventDescriptor.Keyword);
            if (!kind) {
                return;
            }
            {
                std::scoped_lock lock(mutex_);
                ++health_.events_received;
            }

            ULONG information_size = 0;
            auto status = TdhGetEventInformation(const_cast<EVENT_RECORD*>(&record), 0, nullptr,
                                                 nullptr, &information_size);
            if (status != ERROR_INSUFFICIENT_BUFFER || information_size == 0) {
                record_parse_failure(status);
                return;
            }
            std::vector<std::byte> information_buffer(information_size);
            auto* information = reinterpret_cast<TRACE_EVENT_INFO*>(information_buffer.data());
            status = TdhGetEventInformation(const_cast<EVENT_RECORD*>(&record), 0, nullptr,
                                            information, &information_size);
            if (status != ERROR_SUCCESS) {
                record_parse_failure(status);
                return;
            }

            const auto calling_pid =
                read_unsigned(record, *information, information_size, L"CallingProcessId");
            const auto target_pid =
                read_unsigned(record, *information, information_size, L"TargetProcessId");
            const auto calling_time =
                read_unsigned(record, *information, information_size, L"CallingProcessCreateTime");
            const auto target_time =
                read_unsigned(record, *information, information_size, L"TargetProcessCreateTime");
            const auto calling_key =
                read_unsigned(record, *information, information_size, L"CallingProcessStartKey");
            const auto target_key =
                read_unsigned(record, *information, information_size, L"TargetProcessStartKey");
            if (!calling_pid || !target_pid || *calling_pid > UINT32_MAX ||
                *target_pid > UINT32_MAX || (!calling_key && !calling_time) ||
                (!target_key && !target_time)) {
                record_parse_failure(ERROR_INVALID_DATA);
                return;
            }

            ProcessRef source{
                static_cast<std::uint32_t>(*calling_pid),
                calling_time ? windows_time_to_unix_ms(*calling_time) : 0,
                calling_key ? hexadecimal(*calling_key) : std::string{},
                {},
            };
            ProcessRef target{
                static_cast<std::uint32_t>(*target_pid),
                target_time ? windows_time_to_unix_ms(*target_time) : 0,
                target_key ? hexadecimal(*target_key) : std::string{},
                {},
            };

            const auto operation_status =
                read_unsigned(record, *information, information_size, L"OperationStatus")
                    .value_or(0);
            const auto event_time =
                static_cast<std::uint64_t>(record.EventHeader.TimeStamp.QuadPart >
                                                   static_cast<LONGLONG>(kWindowsToUnixEpoch100ns)
                                               ? (record.EventHeader.TimeStamp.QuadPart -
                                                  static_cast<LONGLONG>(kWindowsToUnixEpoch100ns)) /
                                                     10'000
                                               : 0);
            const auto coordinate =
                guid_string(record.EventHeader.ProviderId) + '|' +
                std::to_string(record.EventHeader.EventDescriptor.Id) + '|' +
                std::to_string(record.EventHeader.EventDescriptor.Version) + '|' +
                std::to_string(record.EventHeader.EventDescriptor.Task) + '|' +
                std::to_string(record.EventHeader.EventDescriptor.Opcode) + '|' +
                std::to_string(event_time) + '|' + std::to_string(*calling_pid) + '|' +
                std::to_string(*target_pid) + '|' + std::to_string(event_counter_.fetch_add(1));

            callback_(RawEvent{
                *kind,
                stable_uid("event", coordinate),
                event_time,
                config_.device_uid,
                config_.boot_uid,
                source,
                target,
                {},
                {},
                {},
                RawSourceCoordinates{
                    guid_string(record.EventHeader.ProviderId),
                    record.EventHeader.EventDescriptor.Id,
                    record.EventHeader.EventDescriptor.Version,
                    record.EventHeader.EventDescriptor.Task,
                    record.EventHeader.EventDescriptor.Opcode,
                },
                operation_status == 0,
                static_cast<std::uint32_t>(operation_status),
            });
        } catch (...) {
            record_parse_failure(ERROR_INVALID_DATA);
        }
    }

    void on_event_log_event(EVT_HANDLE event) noexcept {
        try {
            const auto values_buffer = render_event_values(render_context_, event);
            const auto* values = reinterpret_cast<const EVT_VARIANT*>(values_buffer.data());
            const auto event_id = variant_unsigned(values[0]);
            const auto version = variant_unsigned(values[1]).value_or(0);
            const auto task = variant_unsigned(values[2]).value_or(0);
            const auto opcode = variant_unsigned(values[3]).value_or(0);
            const auto event_time = variant_unsigned(values[4]);
            const auto kind = event_id && *event_id <= UINT16_MAX
                                  ? event_kind(static_cast<std::uint16_t>(*event_id))
                                  : std::nullopt;
            if (!kind) {
                return;
            }
            {
                std::scoped_lock lock(mutex_);
                ++health_.events_received;
            }
            if (!event_time) {
                record_parse_failure(ERROR_INVALID_DATA);
                return;
            }

            const auto calling_pid = variant_unsigned(values[5]);
            const auto calling_time = variant_unsigned(values[6]);
            const auto calling_key = variant_unsigned(values[7]);
            const auto target_pid = variant_unsigned(values[8]);
            const auto target_time = variant_unsigned(values[9]);
            const auto target_key = variant_unsigned(values[10]);
            const auto operation_status = variant_unsigned(values[11]).value_or(0);
            if (!calling_pid || !target_pid || *calling_pid > UINT32_MAX ||
                *target_pid > UINT32_MAX || (!calling_key && !calling_time) ||
                (!target_key && !target_time)) {
                record_parse_failure(ERROR_INVALID_DATA);
                return;
            }

            const ProcessRef source{
                static_cast<std::uint32_t>(*calling_pid),
                calling_time ? windows_time_to_unix_ms(*calling_time) : 0,
                calling_key ? hexadecimal(*calling_key) : std::string{},
                {},
            };
            const ProcessRef target{
                static_cast<std::uint32_t>(*target_pid),
                target_time ? windows_time_to_unix_ms(*target_time) : 0,
                target_key ? hexadecimal(*target_key) : std::string{},
                {},
            };
            const auto unix_time = windows_time_to_unix_ms(*event_time);
            const auto coordinate =
                guid_string(kThreatIntelligenceProvider) + '|' + std::to_string(*event_id) + '|' +
                std::to_string(version) + '|' + std::to_string(task) + '|' +
                std::to_string(opcode) + '|' + std::to_string(unix_time) + '|' +
                std::to_string(*calling_pid) + '|' + std::to_string(*target_pid) + '|' +
                std::to_string(event_counter_.fetch_add(1));
            callback_(RawEvent{
                *kind,
                stable_uid("event", coordinate),
                unix_time,
                config_.device_uid,
                config_.boot_uid,
                source,
                target,
                {},
                {},
                {},
                RawSourceCoordinates{
                    guid_string(kThreatIntelligenceProvider),
                    static_cast<std::uint16_t>(*event_id),
                    static_cast<std::uint8_t>(version),
                    static_cast<std::uint16_t>(task),
                    static_cast<std::uint8_t>(opcode),
                },
                operation_status == 0,
                static_cast<std::uint32_t>(operation_status),
            });
        } catch (...) {
            record_parse_failure(ERROR_INVALID_DATA);
        }
    }

    void start_event_log_fallback() {
        channel_configuration_ = EvtOpenChannelConfig(nullptr, kThreatIntelligenceChannel, 0);
        if (channel_configuration_ == nullptr) {
            fail_start(GetLastError(), "EvtOpenChannelConfig failed for Threat Intelligence");
        }
        try {
            if (channel_enabled(channel_configuration_)) {
                throw windows_failure(
                    "Threat Intelligence Analytic channel was already enabled", ERROR_BUSY);
            }
            restore_channel_disabled_ = true;
            set_channel_enabled(channel_configuration_, true);

            std::array<const wchar_t*, kSystemValuePaths.size() + kEventValuePaths.size()> paths{};
            std::copy(kSystemValuePaths.begin(), kSystemValuePaths.end(), paths.begin());
            std::copy(kEventValuePaths.begin(), kEventValuePaths.end(),
                      paths.begin() + kSystemValuePaths.size());
            render_context_ = EvtCreateRenderContext(static_cast<DWORD>(paths.size()),
                                                     paths.data(), EvtRenderContextValues);
            if (render_context_ == nullptr) {
                const auto error = GetLastError();
                throw windows_failure("EvtCreateRenderContext failed for Threat Intelligence",
                                      error);
            }
            // Windows explicitly does not support EvtSubscribe for Analytic channels. Enabling
            // this channel starts its own ETW capture session. We replay the captured records in
            // forward order after disabling (and therefore flushing) it in stop(). This is a
            // delayed compatibility path for controlled validation, not a production real-time
            // substitute for the direct provider session above.
            event_log_capture_active_ = true;
        } catch (...) {
            stop_event_log_fallback(false);
            throw;
        }
        {
            std::scoped_lock lock(mutex_);
            health_.running = true;
            health_.last_error = 0;
            health_.status = "running_event_log_capture_delayed";
        }
        publish_health();
    }

    void stop_event_log_fallback(bool replay_capture) noexcept {
        const auto should_replay = replay_capture && event_log_capture_active_ &&
                                   restore_channel_disabled_ && render_context_ != nullptr;
        event_log_capture_active_ = false;
        if (channel_configuration_ != nullptr) {
            if (restore_channel_disabled_) {
                try {
                    set_channel_enabled(channel_configuration_, false);
                } catch (const std::exception&) {
                    std::scoped_lock lock(mutex_);
                    health_.last_error = ERROR_WRITE_FAULT;
                    health_.status = "event_log_channel_restore_failed";
                }
            }
        }

        if (should_replay) {
            auto* query = EvtQuery(nullptr, kThreatIntelligenceChannel, L"*",
                                   EvtQueryChannelPath | EvtQueryForwardDirection);
            if (query == nullptr) {
                const auto error = GetLastError();
                std::scoped_lock lock(mutex_);
                health_.last_error = error;
                health_.status = "event_log_capture_query_failed";
            } else {
                std::array<EVT_HANDLE, 64> events{};
                for (;;) {
                    DWORD returned = 0;
                    if (!EvtNext(query, static_cast<DWORD>(events.size()), events.data(), 0, 0,
                                 &returned)) {
                        const auto error = GetLastError();
                        if (error != ERROR_NO_MORE_ITEMS) {
                            std::scoped_lock lock(mutex_);
                            health_.last_error = error;
                            health_.status = "event_log_capture_read_failed";
                        }
                        break;
                    }
                    for (DWORD index = 0; index < returned; ++index) {
                        on_event_log_event(events[index]);
                        EvtClose(events[index]);
                        events[index] = nullptr;
                    }
                }
                EvtClose(query);
            }
        }

        if (render_context_ != nullptr) {
            EvtClose(render_context_);
            render_context_ = nullptr;
        }
        if (channel_configuration_ != nullptr) {
            EvtClose(channel_configuration_);
            channel_configuration_ = nullptr;
        }
        restore_channel_disabled_ = false;
    }

    void record_parse_failure(ULONG error) noexcept {
        {
            std::scoped_lock lock(mutex_);
            ++health_.parse_failures;
            health_.last_error = error;
            health_.status = "parse_failure";
        }
        publish_health();
    }

    void query_loss_counters() {
        if (session_handle_ == 0) {
            return;
        }
        reset_properties();
        if (ControlTraceW(session_handle_, session_name_.c_str(), properties(),
                          EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS) {
            std::scoped_lock lock(mutex_);
            health_.events_lost = properties()->EventsLost;
            health_.buffers_lost = properties()->LogBuffersLost + properties()->RealTimeBuffersLost;
        }
    }

    void stop_session() noexcept {
        if (session_handle_ == 0) {
            return;
        }
        EnableTraceEx2(session_handle_, &kThreatIntelligenceProvider,
                       EVENT_CONTROL_CODE_DISABLE_PROVIDER, TRACE_LEVEL_NONE, 0, 0, 0, nullptr);
        reset_properties();
        ControlTraceW(session_handle_, session_name_.c_str(), properties(),
                      EVENT_TRACE_CONTROL_STOP);
        session_handle_ = 0;
    }

    [[noreturn]] void fail_start(ULONG error, std::string_view operation) {
        {
            std::scoped_lock lock(mutex_);
            health_.last_error = error;
            health_.status = std::string(operation);
        }
        publish_health();
        throw std::runtime_error(std::string(operation) + " with Windows error " +
                                 std::to_string(error));
    }

    void publish_health() const noexcept {
        HealthCallback callback;
        EtwCollectorHealth snapshot;
        {
            std::scoped_lock lock(mutex_);
            callback = health_callback_;
            snapshot = health_;
        }
        if (callback) {
            try {
                callback(snapshot);
            } catch (...) {
                // Health reporting must not terminate the ETW consumer thread.
            }
        }
    }

    EVENT_TRACE_PROPERTIES* properties() {
        return reinterpret_cast<EVENT_TRACE_PROPERTIES*>(properties_buffer_.data());
    }

    void reset_properties() {
        const auto name_bytes = (session_name_.size() + 1) * sizeof(wchar_t);
        properties_buffer_.assign(sizeof(EVENT_TRACE_PROPERTIES) + name_bytes, std::byte{});
        auto* value = properties();
        value->Wnode.BufferSize = static_cast<ULONG>(properties_buffer_.size());
        value->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        value->Wnode.ClientContext = 2;
        value->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        value->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        auto* destination =
            reinterpret_cast<wchar_t*>(properties_buffer_.data() + value->LoggerNameOffset);
        std::copy(session_name_.begin(), session_name_.end(), destination);
        destination[session_name_.size()] = L'\0';
    }

    EtwCollectorConfig config_;
    EventCallback callback_;
    HealthCallback health_callback_;
    mutable std::mutex mutex_;
    EtwCollectorHealth health_;
    std::wstring session_name_;
    std::vector<std::byte> properties_buffer_;
    TRACEHANDLE session_handle_{};
    TRACEHANDLE trace_handle_{INVALID_PROCESSTRACE_HANDLE};
    std::thread worker_;
    std::atomic<std::uint64_t> event_counter_{};
    EVT_HANDLE channel_configuration_{};
    EVT_HANDLE render_context_{};
    bool event_log_capture_active_{};
    bool restore_channel_disabled_{};
    bool direct_enable_without_extended_property_{};
};

ThreatIntelligenceCollector::ThreatIntelligenceCollector(EtwCollectorConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}

ThreatIntelligenceCollector::~ThreatIntelligenceCollector() = default;

void ThreatIntelligenceCollector::start(EventCallback callback, HealthCallback health_callback) {
    impl_->start(std::move(callback), std::move(health_callback));
}

void ThreatIntelligenceCollector::stop() { impl_->stop(); }

EtwCollectorHealth ThreatIntelligenceCollector::health() const { return impl_->health(); }

}  // namespace agent_edr
