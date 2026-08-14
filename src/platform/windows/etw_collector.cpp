#include "agent_edr/platform/etw_collector.hpp"

#include "agent_edr/core/uid.hpp"

#define NOMINMAX
#include <Windows.h>
#include <evntrace.h>
#include <tdh.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <iomanip>
#include <iterator>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace agent_edr {
namespace {

// Microsoft-Windows-Kernel-Process. Only the Process keyword is enabled in M1.
constexpr GUID kKernelProcessProvider = {
    0x22fb2cd6,
    0x0e7b,
    0x422b,
    {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16},
};
constexpr ULONGLONG kProcessKeyword = 0x10ULL;
constexpr std::uint64_t kWindowsToUnixEpoch100ns = 116'444'736'000'000'000ULL;

struct DecodedProperty {
    USHORT input_type{};
    std::vector<std::byte> bytes;
};

std::uint64_t event_time_ms(const EVENT_RECORD& record) {
    const auto value = static_cast<std::uint64_t>(record.EventHeader.TimeStamp.QuadPart);
    if (value <= kWindowsToUnixEpoch100ns) {
        return 0;
    }
    return (value - kWindowsToUnixEpoch100ns) / 10'000ULL;
}

std::wstring offset_string(const TRACE_EVENT_INFO& info, ULONG offset) {
    if (offset == 0) {
        return {};
    }
    const auto* base = reinterpret_cast<const std::byte*>(&info);
    return reinterpret_cast<const wchar_t*>(base + offset);
}

std::wstring lowercase(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(), [](wchar_t character) {
        return static_cast<wchar_t>(std::towlower(character));
    });
    return value;
}

bool contains_case_insensitive(std::wstring_view value, std::wstring_view needle) {
    return lowercase(std::wstring(value)).find(lowercase(std::wstring(needle))) !=
           std::wstring::npos;
}

std::string utf8_from_wide(std::wstring_view value) {
    if (value.empty()) {
        return {};
    }
    const auto required = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        return {};
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(),
                        required, nullptr, nullptr);
    return result;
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

std::optional<DecodedProperty> read_property(const EVENT_RECORD& record,
                                             const TRACE_EVENT_INFO& info,
                                             std::wstring_view requested_name) {
    for (ULONG index = 0; index < info.TopLevelPropertyCount; ++index) {
        const auto& property = info.EventPropertyInfoArray[index];
        if ((property.Flags & PropertyStruct) != 0) {
            continue;
        }
        const auto name = offset_string(info, property.NameOffset);
        if (lowercase(name) != lowercase(std::wstring(requested_name))) {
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
        if (status != ERROR_SUCCESS) {
            return std::nullopt;
        }
        return result;
    }
    return std::nullopt;
}

std::optional<DecodedProperty> read_first_property(const EVENT_RECORD& record,
                                                   const TRACE_EVENT_INFO& info,
                                                   std::initializer_list<std::wstring_view> names) {
    for (const auto name : names) {
        if (auto value = read_property(record, info, name)) {
            return value;
        }
    }
    return std::nullopt;
}

std::optional<std::uint64_t> unsigned_value(const DecodedProperty& property) {
    if (property.bytes.size() >= sizeof(std::uint64_t) &&
        (property.input_type == TDH_INTYPE_UINT64 || property.input_type == TDH_INTYPE_HEXINT64 ||
         property.input_type == TDH_INTYPE_FILETIME)) {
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

std::string string_value(const DecodedProperty& property) {
    if (property.input_type == TDH_INTYPE_UNICODESTRING &&
        property.bytes.size() >= sizeof(wchar_t)) {
        const auto* data = reinterpret_cast<const wchar_t*>(property.bytes.data());
        const auto count = property.bytes.size() / sizeof(wchar_t);
        const auto length = std::find(data, data + count, L'\0') - data;
        return utf8_from_wide(std::wstring_view(data, static_cast<std::size_t>(length)));
    }
    if (property.input_type == TDH_INTYPE_ANSISTRING && !property.bytes.empty()) {
        const auto* data = reinterpret_cast<const char*>(property.bytes.data());
        const auto end = std::find(data, data + property.bytes.size(), '\0');
        return std::string(data, end);
    }
    return {};
}

std::string hexadecimal(std::uint64_t value) {
    std::ostringstream output;
    output << std::hex << value;
    return output.str();
}

}  // namespace

class EtwCollector::Impl {
   public:
    explicit Impl(EtwCollectorConfig config) : config_(std::move(config)) {
        if (config_.device_uid.empty() || config_.boot_uid.empty()) {
            throw std::invalid_argument("ETW collector requires device and boot UIDs");
        }
    }

    ~Impl() { stop(); }

    void start(EventCallback callback, HealthCallback health_callback) {
        if (!callback) {
            throw std::invalid_argument("ETW collector requires an event callback");
        }
        {
            std::scoped_lock lock(mutex_);
            if (health_.running) {
                throw std::logic_error("ETW collector is already running");
            }
            callback_ = std::move(callback);
            health_callback_ = std::move(health_callback);
            health_ = {};
            health_.status = "starting";
        }

        session_name_ = L"AgentEdrProcess-" + std::to_wstring(GetCurrentProcessId());
        reset_properties();

        auto status = StartTraceW(&session_handle_, session_name_.c_str(), properties());
        if (status != ERROR_SUCCESS) {
            fail_start(status, "StartTraceW failed");
        }

        status = EnableTraceEx2(session_handle_, &kKernelProcessProvider,
                                EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                                kProcessKeyword, 0, 0, nullptr);
        if (status != ERROR_SUCCESS) {
            ControlTraceW(session_handle_, session_name_.c_str(), properties(),
                          EVENT_TRACE_CONTROL_STOP);
            session_handle_ = 0;
            fail_start(status, "EnableTraceEx2 failed");
        }

        EVENT_TRACE_LOGFILEW trace{};
        trace.LoggerName = session_name_.data();
        trace.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        trace.EventRecordCallback = &Impl::event_record_callback;
        trace.Context = this;
        trace_handle_ = OpenTraceW(&trace);
        if (trace_handle_ == INVALID_PROCESSTRACE_HANDLE) {
            const auto error = GetLastError();
            EnableTraceEx2(session_handle_, &kKernelProcessProvider,
                           EVENT_CONTROL_CODE_DISABLE_PROVIDER, TRACE_LEVEL_NONE, 0, 0, 0, nullptr);
            ControlTraceW(session_handle_, session_name_.c_str(), properties(),
                          EVENT_TRACE_CONTROL_STOP);
            session_handle_ = 0;
            fail_start(error, "OpenTraceW failed");
        }

        {
            std::scoped_lock lock(mutex_);
            health_.running = true;
            health_.status = "running";
        }
        publish_health();

        worker_ = std::thread([this] {
            const auto status = ProcessTrace(&trace_handle_, 1, nullptr, nullptr);
            {
                std::scoped_lock lock(mutex_);
                if (status != ERROR_SUCCESS && status != ERROR_CANCELLED) {
                    health_.last_error = status;
                    health_.status = "process_trace_failed";
                }
            }
            publish_health();
        });
    }

    void stop() {
        TRACEHANDLE session = 0;
        {
            std::scoped_lock lock(mutex_);
            session = session_handle_;
            if (session == 0 && !worker_.joinable()) {
                return;
            }
        }

        if (session != 0) {
            reset_properties();
            const auto query_status = ControlTraceW(session, session_name_.c_str(), properties(),
                                                    EVENT_TRACE_CONTROL_QUERY);
            if (query_status == ERROR_SUCCESS) {
                std::scoped_lock lock(mutex_);
                health_.events_lost = properties()->EventsLost;
                health_.buffers_lost =
                    properties()->LogBuffersLost + properties()->RealTimeBuffersLost;
            }
            EnableTraceEx2(session, &kKernelProcessProvider, EVENT_CONTROL_CODE_DISABLE_PROVIDER,
                           TRACE_LEVEL_NONE, 0, 0, 0, nullptr);
            reset_properties();
            ControlTraceW(session, session_name_.c_str(), properties(), EVENT_TRACE_CONTROL_STOP);
        }

        if (worker_.joinable()) {
            worker_.join();
        }
        if (trace_handle_ != INVALID_PROCESSTRACE_HANDLE) {
            CloseTrace(trace_handle_);
            trace_handle_ = INVALID_PROCESSTRACE_HANDLE;
        }

        {
            std::scoped_lock lock(mutex_);
            session_handle_ = 0;
            health_.running = false;
            if (health_.status == "running") {
                health_.status = "stopped";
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
        if (record == nullptr || record->UserContext == nullptr) {
            return;
        }
        auto* collector = static_cast<Impl*>(record->UserContext);
        collector->on_event(*record);
    }

    void on_event(const EVENT_RECORD& record) noexcept {
        {
            std::scoped_lock lock(mutex_);
            ++health_.events_received;
        }

        try {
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

            const auto event_name = offset_string(*information, information->EventNameOffset);
            const auto opcode_name = offset_string(*information, information->OpcodeNameOffset);
            const auto opcode = record.EventHeader.EventDescriptor.Opcode;
            const bool is_start = contains_case_insensitive(event_name, L"start") ||
                                  contains_case_insensitive(opcode_name, L"start") ||
                                  opcode == EVENT_TRACE_TYPE_START;
            const bool is_stop = contains_case_insensitive(event_name, L"stop") ||
                                 contains_case_insensitive(event_name, L"end") ||
                                 contains_case_insensitive(opcode_name, L"stop") ||
                                 opcode == EVENT_TRACE_TYPE_END;
            if (!is_start && !is_stop) {
                return;
            }

            const auto pid_property =
                read_first_property(record, *information, {L"ProcessID", L"ProcessId", L"PID"});
            if (!pid_property) {
                record_parse_failure(ERROR_NOT_FOUND);
                return;
            }
            const auto pid_value = unsigned_value(*pid_property);
            if (!pid_value || *pid_value == 0 || *pid_value > UINT32_MAX) {
                record_parse_failure(ERROR_INVALID_DATA);
                return;
            }
            const auto pid = static_cast<std::uint32_t>(*pid_value);

            ProcessRef process;
            process.pid = pid;
            process.start_time_ms = event_time_ms(record);
            if (const auto key = read_first_property(
                    record, *information,
                    {L"ProcessStartKey", L"ProcessKey", L"ProcessSequenceNumber"})) {
                if (const auto value = unsigned_value(*key)) {
                    process.process_key = hexadecimal(*value);
                }
            }
            if (const auto image = read_first_property(
                    record, *information, {L"ImageName", L"ImageFileName", L"ProcessName"})) {
                process.image = string_value(*image);
            }

            ProcessRef parent;
            if (const auto parent_property = read_first_property(
                    record, *information, {L"ParentProcessID", L"ParentProcessId", L"ParentId"})) {
                if (const auto value = unsigned_value(*parent_property);
                    value && *value <= UINT32_MAX) {
                    parent.pid = static_cast<std::uint32_t>(*value);
                }
            }

            {
                std::scoped_lock lock(mutex_);
                if (is_stop) {
                    if (const auto active = active_processes_.find(pid);
                        active != active_processes_.end()) {
                        if (process.process_key.empty()) {
                            process.process_key = active->second.process_key;
                        }
                        process.start_time_ms = active->second.start_time_ms;
                        if (process.image.empty()) {
                            process.image = active->second.image;
                        }
                        active_processes_.erase(active);
                    }
                } else {
                    if (parent.pid != 0) {
                        if (const auto active_parent = active_processes_.find(parent.pid);
                            active_parent != active_processes_.end()) {
                            parent = active_parent->second;
                        }
                    }
                    active_processes_[pid] = process;
                }
            }

            const auto timestamp = event_time_ms(record);
            const auto coordinate = guid_string(record.EventHeader.ProviderId) + '|' +
                                    std::to_string(record.EventHeader.EventDescriptor.Id) + '|' +
                                    std::to_string(record.EventHeader.EventDescriptor.Version) +
                                    '|' + std::to_string(record.EventHeader.EventDescriptor.Task) +
                                    '|' + std::to_string(opcode) + '|' + std::to_string(timestamp) +
                                    '|' + std::to_string(pid) + '|' +
                                    std::to_string(event_counter_.fetch_add(1));
            RawEvent event{
                is_stop ? RawEventKind::ProcessStop : RawEventKind::ProcessStart,
                stable_uid("event", coordinate),
                timestamp,
                config_.device_uid,
                config_.boot_uid,
                parent,
                process,
                {},
                {},
                {},
                RawSourceCoordinates{
                    guid_string(record.EventHeader.ProviderId),
                    record.EventHeader.EventDescriptor.Id,
                    record.EventHeader.EventDescriptor.Version,
                    record.EventHeader.EventDescriptor.Task,
                    opcode,
                },
            };
            callback_(event);
        } catch (...) {
            record_parse_failure(ERROR_INVALID_DATA);
        }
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
                // Monitoring callbacks cannot terminate the ETW consumer thread.
            }
        }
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

    EVENT_TRACE_PROPERTIES* properties() {
        return reinterpret_cast<EVENT_TRACE_PROPERTIES*>(properties_buffer_.data());
    }

    void reset_properties() {
        const auto name_bytes = (session_name_.size() + 1) * sizeof(wchar_t);
        properties_buffer_.assign(sizeof(EVENT_TRACE_PROPERTIES) + name_bytes, std::byte{});
        auto* value = properties();
        value->Wnode.BufferSize = static_cast<ULONG>(properties_buffer_.size());
        value->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        value->Wnode.ClientContext = 2;  // System time; comparable with GetProcessTimes.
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
    std::unordered_map<std::uint32_t, ProcessRef> active_processes_;
    std::atomic<std::uint64_t> event_counter_{};
};

EtwCollector::EtwCollector(EtwCollectorConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}

EtwCollector::~EtwCollector() = default;

void EtwCollector::start(EventCallback callback, HealthCallback health_callback) {
    impl_->start(std::move(callback), std::move(health_callback));
}

void EtwCollector::stop() { impl_->stop(); }

EtwCollectorHealth EtwCollector::health() const { return impl_->health(); }

}  // namespace agent_edr
