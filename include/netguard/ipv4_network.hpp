
#pragma once

#include <cstdint>
#include <string_view>
#include <charconv>
#include <stdexcept>
#include <system_error>

namespace netguard {

class Ipv4Network {
public:
    explicit Ipv4Network(std::string_view address) {

        const auto slash = address.find('/');

        const auto ip = parseIp(address.substr(0, slash));

        unsigned int prefix = 32;

        if (slash != std::string_view::npos) {

            auto text = address.substr(slash + 1);

            auto [end, error] = std::from_chars(
                text.data(),
                text.data() + text.size(),
                prefix
            );

            if (error != std::errc{} ||
                end != text.data() + text.size() ||
                prefix > 32) {
                throw std::invalid_argument(
                    "Invalid IPv4 prefix."
                );
            }
        }

        mask_ = prefix == 0
            ? 0u
            : 0xffffffffu << (32 - prefix);

        network_ = ip & mask_;
    }

    [[nodiscard]]
    bool contains(std::string_view address) const {
        return (parseIp(address) & mask_) == network_;
    }

private:
    std::uint32_t network_{0};
    std::uint32_t mask_{0};

    static std::uint32_t parseIp(std::string_view address) {

        std::uint32_t result = 0;

        for (int i = 0; i < 4; ++i) {

            auto separator = address.find('.');

            if ((i < 3 &&
                 separator == std::string_view::npos) ||
                (i == 3 &&
                 separator != std::string_view::npos)) {
                throw std::invalid_argument(
                    "Invalid IPv4 address."
                );
            }

            auto part = address.substr(0, separator);

            unsigned int octet = 0;

            auto [end, error] = std::from_chars(
                part.data(),
                part.data() + part.size(),
                octet
            );

            if (error != std::errc{} ||
                end != part.data() + part.size() ||
                octet > 255) {
                throw std::invalid_argument(
                    "Invalid IPv4 address."
                );
            }

            result = (result << 8) | octet;

            if (i < 3) {
                address.remove_prefix(separator + 1);
            }
        }

        return result;
    }
};

} // namespace netguard
