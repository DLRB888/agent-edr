#pragma once

#include <string>
#include <string_view>

#include "agent_edr/domain/events.hpp"

namespace agent_edr {

[[nodiscard]] std::string stable_uid(std::string_view type, std::string_view material);
[[nodiscard]] std::string process_instance_key(std::string_view device_uid,
                                               std::string_view boot_uid,
                                               const ProcessRef& process);
[[nodiscard]] std::string process_uid(std::string_view device_uid, std::string_view boot_uid,
                                      const ProcessRef& process);

}  // namespace agent_edr
