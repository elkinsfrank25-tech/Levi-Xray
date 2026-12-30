#pragma once

#include <string_view>

#include <pl/Config.hpp>

namespace levi_xray {

struct ModConfig {
    int version = 1;
    bool enabled = true;
};

nlohmann::json makeDefaultConfigJson();
nlohmann::json makeConfigSchemaJson();

} // namespace levi_xray

template <> struct pl::config::Schema<levi_xray::ModConfig> {
    static constexpr std::string_view title = "Levi X-ray Config";
    static constexpr std::string_view description = "Settings for the Levi X-ray mod.";

    static constexpr FieldSchema field(std::string_view name) {
        if (name == "version")
            return {.title = "Version", .readOnly = true};
        if (name == "enabled")
            return {.title = "X-ray enabled", .description = "Master switch for the X-ray feature."};
        return {};
    }
};
