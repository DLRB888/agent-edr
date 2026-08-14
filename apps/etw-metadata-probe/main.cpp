#define NOMINMAX
#include <Windows.h>
#include <objbase.h>
#include <tdh.h>

#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::wstring_view kThreatIntelligenceProvider = L"{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}";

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
    if (length == available) {
        return L"<invalid-offset>";
    }
    return std::wstring(value, length);
}

std::wstring guid_text(const GUID& guid) {
    wchar_t buffer[39]{};
    const auto length = StringFromGUID2(guid, buffer, static_cast<int>(std::size(buffer)));
    return length > 0 ? std::wstring(buffer, static_cast<std::size_t>(length - 1))
                      : L"<invalid-guid>";
}

int print_provider_metadata(GUID provider) {
    ULONG event_list_size = 0;
    auto status = TdhEnumerateManifestProviderEvents(&provider, nullptr, &event_list_size);
    if (status != ERROR_INSUFFICIENT_BUFFER || event_list_size == 0) {
        std::wcerr << L"TdhEnumerateManifestProviderEvents(size) failed: " << status << L'\n';
        return 3;
    }

    std::vector<std::byte> event_list_buffer(event_list_size);
    auto* event_list = reinterpret_cast<PROVIDER_EVENT_INFO*>(event_list_buffer.data());
    status = TdhEnumerateManifestProviderEvents(&provider, event_list, &event_list_size);
    if (status != ERROR_SUCCESS) {
        std::wcerr << L"TdhEnumerateManifestProviderEvents(data) failed: " << status << L'\n';
        return 4;
    }

    std::wcout << L"provider=" << guid_text(provider) << L'\n' << L"event_count="
               << event_list->NumberOfEvents << L"\n\n";

    for (ULONG index = 0; index < event_list->NumberOfEvents; ++index) {
        auto descriptor = event_list->EventDescriptorsArray[index];
        ULONG information_size = 0;
        status = TdhGetManifestEventInformation(&provider, &descriptor, nullptr, &information_size);
        if (status != ERROR_INSUFFICIENT_BUFFER || information_size == 0) {
            std::wcout << L"event=" << descriptor.Id << L" version="
                       << static_cast<unsigned int>(descriptor.Version) << L" metadata_error="
                       << status << L'\n';
            continue;
        }

        std::vector<std::byte> information_buffer(information_size);
        auto* information = reinterpret_cast<TRACE_EVENT_INFO*>(information_buffer.data());
        status =
            TdhGetManifestEventInformation(&provider, &descriptor, information, &information_size);
        if (status != ERROR_SUCCESS) {
            std::wcout << L"event=" << descriptor.Id << L" version="
                       << static_cast<unsigned int>(descriptor.Version) << L" metadata_error="
                       << status << L'\n';
            continue;
        }

        std::wcout << L"event=" << descriptor.Id << L" version="
                   << static_cast<unsigned int>(descriptor.Version) << L" task=" << descriptor.Task
                   << L" opcode=" << static_cast<unsigned int>(descriptor.Opcode) << L" level="
                   << static_cast<unsigned int>(descriptor.Level) << L" keyword=0x" << std::hex
                   << descriptor.Keyword << std::dec << L" name="
                   << metadata_string(*information, information->EventNameOffset,
                                      information_buffer.size())
                   << L'\n';

        for (ULONG property_index = 0; property_index < information->TopLevelPropertyCount;
             ++property_index) {
            const auto& property = information->EventPropertyInfoArray[property_index];
            std::wcout << L"  property="
                       << metadata_string(*information, property.NameOffset,
                                          information_buffer.size());
            if ((property.Flags & PropertyStruct) != 0) {
                std::wcout << L" kind=struct members=" << property.structType.NumOfStructMembers;
            } else {
                std::wcout << L" in_type=" << property.nonStructType.InType << L" out_type="
                           << property.nonStructType.OutType;
            }
            std::wcout << L'\n';
        }
        std::wcout << L'\n';
    }
    return 0;
}

}  // namespace

int wmain(int argument_count, wchar_t* arguments[]) {
    const std::wstring_view provider_text =
        argument_count == 2 ? std::wstring_view(arguments[1]) : kThreatIntelligenceProvider;
    if (argument_count > 2) {
        std::wcerr << L"usage: agent-edr-etw-metadata-probe [{provider-guid}]\n";
        return 2;
    }

    GUID provider{};
    const std::wstring mutable_provider(provider_text);
    if (FAILED(CLSIDFromString(mutable_provider.c_str(), &provider))) {
        std::wcerr << L"invalid provider GUID: " << provider_text << L'\n';
        return 2;
    }
    return print_provider_metadata(provider);
}
