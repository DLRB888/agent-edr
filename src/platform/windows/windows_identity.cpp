#include "agent_edr/platform/windows_identity.hpp"

#define NOMINMAX
#include <Windows.h>

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace agent_edr {
namespace {

std::string utf8_from_wide(std::wstring_view value);

std::string environment_value(std::wstring_view name) {
    const auto required = GetEnvironmentVariableW(std::wstring(name).c_str(), nullptr, 0);
    if (required == 0) {
        return {};
    }
    std::wstring value(required, L'\0');
    const auto written =
        GetEnvironmentVariableW(std::wstring(name).c_str(), value.data(), required);
    if (written == 0 || written >= required) {
        throw std::runtime_error("failed to read an Agent EDR identity environment variable");
    }
    value.resize(written);
    return utf8_from_wide(value);
}

std::string utf8_from_wide(std::wstring_view value) {
    if (value.empty()) {
        return {};
    }
    const auto required = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        throw std::runtime_error("failed to encode the Windows computer name as UTF-8");
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(),
                        required, nullptr, nullptr);
    return result;
}

}  // namespace

std::string windows_device_uid() {
    if (const auto configured = environment_value(L"AGENT_EDR_DEVICE_UID"); !configured.empty()) {
        return configured;
    }
    wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD size = static_cast<DWORD>(std::size(name));
    if (!GetComputerNameW(name, &size)) {
        throw std::runtime_error("GetComputerNameW failed with Windows error " +
                                 std::to_string(GetLastError()));
    }
    return "host-" + utf8_from_wide(std::wstring_view(name, size));
}

std::string windows_boot_uid() {
    if (const auto configured = environment_value(L"AGENT_EDR_BOOT_UID"); !configured.empty()) {
        return configured;
    }
    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
    const auto boot_epoch_ms = now_ms - static_cast<std::int64_t>(GetTickCount64());

    // Clock reads can differ by a few milliseconds between processes. A boot
    // epoch rounded to a minute is stable while still changing after reboot.
    return "boot-minute-" + std::to_string(boot_epoch_ms / 60'000);
}

}  // namespace agent_edr
