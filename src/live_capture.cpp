
#include "netguard/live_capture.hpp"

#include <chrono>
#include <memory>
#include <stdexcept>
#include <thread>

#ifdef NETGUARD_HAS_PCAP

#if __has_include(<pcap/pcap.h>)
#include <pcap/pcap.h>
#else
#include <pcap.h>
#endif

#endif

namespace netguard {

bool LiveCapture::available() {
#ifdef NETGUARD_HAS_PCAP
    return true;
#else
    return false;
#endif
}

std::vector<NetworkInterface> LiveCapture::interfaces() {

#ifdef NETGUARD_HAS_PCAP

    char errorBuffer[PCAP_ERRBUF_SIZE]{};

    pcap_if_t* rawDevices = nullptr;

    if (pcap_findalldevs(
        &rawDevices,
        errorBuffer
    ) != 0) {
        throw std::runtime_error(errorBuffer);
    }

    std::unique_ptr<
        pcap_if_t,
        decltype(&pcap_freealldevs)
    > devices(rawDevices, pcap_freealldevs);

    std::vector<NetworkInterface> results;

    for (auto* device = devices.get();
         device != nullptr;
         device = device->next) {

        results.push_back({
            device->name ? device->name : "",
            device->description
                ? device->description
                : "Network Interface"
        });
    }

    return results;

#else

    throw std::runtime_error(
        "Live capture support is not enabled."
    );

#endif
}

std::size_t LiveCapture::capture(
    const std::string& interfaceName,
    std::uint32_t durationSeconds,
    const std::filesystem::path& outputPath
) {

#ifdef NETGUARD_HAS_PCAP

    if (durationSeconds == 0 ||
        durationSeconds > 3600) {
        throw std::invalid_argument(
            "Capture duration must be 1 to 3600 seconds."
        );
    }

    if (std::filesystem::exists(outputPath)) {
        throw std::runtime_error(
            "Capture output file already exists."
        );
    }

    char errorBuffer[PCAP_ERRBUF_SIZE]{};

    std::unique_ptr<
        pcap_t,
        decltype(&pcap_close)
    > handle(
        pcap_open_live(
            interfaceName.c_str(),
            128,
            0,
            100,
            errorBuffer
        ),
        pcap_close
    );

    if (!handle) {
        throw std::runtime_error(errorBuffer);
    }

    if (pcap_datalink(handle.get()) != DLT_EN10MB) {
        throw std::runtime_error(
            "Only Ethernet interfaces are supported."
        );
    }

    if (pcap_setnonblock(
        handle.get(),
        1,
        errorBuffer
    ) != 0) {
        throw std::runtime_error(errorBuffer);
    }

    std::unique_ptr<
        pcap_dumper_t,
        decltype(&pcap_dump_close)
    > dumper(
        pcap_dump_open(
            handle.get(),
            outputPath.string().c_str()
        ),
        pcap_dump_close
    );

    if (!dumper) {
        throw std::runtime_error(
            pcap_geterr(handle.get())
        );
    }

    const auto deadline =
        std::chrono::steady_clock::now() +
        std::chrono::seconds(durationSeconds);

    constexpr std::size_t maximumPackets = 1000000;

    std::size_t capturedPackets = 0;

    while (
        std::chrono::steady_clock::now() < deadline &&
        capturedPackets < maximumPackets
    ) {

        pcap_pkthdr* header = nullptr;

        const unsigned char* packet = nullptr;

        int result = pcap_next_ex(
            handle.get(),
            &header,
            &packet
        );

        if (result == 0) {
            std::this_thread::sleep_for(
                std::chrono::milliseconds(10)
            );

            continue;
        }

        if (result == -2) {
            break;
        }

        if (result == -1) {
            throw std::runtime_error(
                pcap_geterr(handle.get())
            );
        }

        if (!header || !packet ||
            header->caplen < 34) {
            continue;
        }

        std::size_t offset = 14;

        unsigned int etherType =
            (packet[12] << 8) | packet[13];

        // Support VLAN-tagged Ethernet frames.
        while (etherType == 0x8100 ||
               etherType == 0x88a8) {

            if (header->caplen < offset + 4) {
                break;
            }

            etherType =
                (packet[offset + 2] << 8) |
                 packet[offset + 3];

            offset += 4;
        }

        // Store only valid IPv4 header metadata.
        if (etherType != 0x0800 ||
            header->caplen < offset + 20) {
            continue;
        }

        const auto* ip = packet + offset;

        const unsigned int ipHeaderLength =
            (ip[0] & 0x0f) * 4;

        if ((ip[0] >> 4) != 4 ||
            ipHeaderLength < 20 ||
            header->caplen < offset + ipHeaderLength) {
            continue;
        }

        pcap_pkthdr metadataHeader = *header;

        metadataHeader.caplen =
            static_cast<bpf_u_int32>(
                offset + ipHeaderLength
            );

        // Do not retain transport/application payloads.
        pcap_dump(
            reinterpret_cast<unsigned char*>(dumper.get()),
            &metadataHeader,
            packet
        );

        ++capturedPackets;
    }

    if (pcap_dump_flush(dumper.get()) != 0) {
        throw std::runtime_error(
            "Capture file write failed."
        );
    }

    return capturedPackets;

#else

    static_cast<void>(interfaceName);
    static_cast<void>(durationSeconds);
    static_cast<void>(outputPath);

    throw std::runtime_error(
        "Live capture support is not enabled."
    );

#endif
}

} // namespace netguard
