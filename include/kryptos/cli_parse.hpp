#pragma once
// Strict CLI integer parsing. Rejects empty strings, signs, junk suffixes,
// and values that do not fit in the destination type.

#include <charconv>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace kryptos {

[[nodiscard]] inline bool parse_u64_strict(std::string_view text, uint64_t& out) noexcept {
    if (text.empty()) return false;
    uint64_t value = 0;
    const auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (err != std::errc{} || end != text.data() + text.size()) return false;
    out = value;
    return true;
}

[[nodiscard]] inline bool parse_u32_strict(std::string_view text, uint32_t& out) noexcept {
    uint64_t value = 0;
    if (!parse_u64_strict(text, value) || value > UINT32_MAX) return false;
    out = static_cast<uint32_t>(value);
    return true;
}

[[nodiscard]] inline bool parse_port_strict(std::string_view text, uint16_t& out) noexcept {
    uint64_t value = 0;
    if (!parse_u64_strict(text, value) || value > 65535) return false;
    out = static_cast<uint16_t>(value);
    return true;
}

} // namespace kryptos
