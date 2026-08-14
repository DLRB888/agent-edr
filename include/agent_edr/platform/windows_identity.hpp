#pragma once

#include <string>

namespace agent_edr {

// All local processes must derive the same host and boot identity. Otherwise
// a Binding and an ETW event could describe one PID yet hash to different
// process UIDs.
[[nodiscard]] std::string windows_device_uid();
[[nodiscard]] std::string windows_boot_uid();

}  // namespace agent_edr
