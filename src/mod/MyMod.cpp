#include "mod/MyMod.h"

#include <filesystem>

#include <pl/Mod.hpp>
#include <pl/ModMenu.hpp>

namespace levi_xray {

namespace {
constexpr auto kModuleId = "levi_xray";
constexpr auto kButtonId = "levi_xray_toggle";
}

LeviXrayMod &LeviXrayMod::instance() {
    static LeviXrayMod instance;
    return instance;
}

LeviXrayMod::LeviXrayMod() : mSelf(*ll::mod::NativeMod::current()) {}

bool LeviXrayMod::load() {
    auto &self = getSelf();
    self.getLogger().debug("Loading Levi X-ray...");

    std::error_code ec;
    std::filesystem::create_directories(self.getDataDir(), ec);
    if (ec) {
        self.getLogger().error("Failed to create data directory {}: {}", self.getDataDir().string(),
                               ec.message());
        return false;
    }

    std::filesystem::create_directories(self.getConfigDir(), ec);
    if (ec) {
        self.getLogger().error("Failed to create config directory {}: {}",
                               self.getConfigDir().string(), ec.message());
        return false;
    }

    mConfigFile.emplace();
    if (!mConfigFile->load()) {
        self.getLogger().warn("Failed to load Levi X-ray config");
        return false;
    }
    mConfig = mConfigFile->value();

    self.getLogger().info("Loaded {} from {}", self.getName(), self.getModDir().string());
    return true;
}

bool LeviXrayMod::enable() {
    auto &self = getSelf();
    self.getLogger().debug("Enabling Levi X-ray...");

    const bool moduleRegistered =
        pl::modmenu::ModuleBuilder(kModuleId, "Levi X-ray")
            .description("Levi X-ray controls")
            .modId(self.getId())
            .defaultEnabled(mConfig.enabled)
            .onToggle([this](std::string_view, bool enabled) {
                setEnabled(enabled);
                getSelf().getLogger().info("Levi X-ray module {}", enabled ? "enabled" : "disabled");
            })
            .registerModule();

    const bool buttonRegistered =
        pl::modmenu::ButtonBuilder(kButtonId, "Levi X-ray Toggle")
            .moduleId(kModuleId)
            .modId(self.getId())
            .label("X-RAY")
            .behavior(pl::modmenu::ButtonBehavior::Toggle)
            .defaultVisible(true)
            .onEvent([this](std::string_view, pl::modmenu::ButtonEvent event, float value) {
                if (event != pl::modmenu::ButtonEvent::StateChanged) {
                    return;
                }
                setEnabled(value > 0.5f);
                getSelf().getLogger().info("X-ray toggle changed to {}",
                                           mConfig.enabled ? "ON" : "OFF");
            })
            .registerButton();

    if (!moduleRegistered || !buttonRegistered) {
        self.getLogger().error("Failed to register Levi X-ray HUD controls (module={}, button={})",
                               moduleRegistered, buttonRegistered);
        if (moduleRegistered) {
            pl::modmenu::unregisterModule(kModuleId);
        }
        if (buttonRegistered) {
            pl::modmenu::unregisterButton(kButtonId);
        }
        return false;
    }

    self.getLogger().info("Levi X-ray HUD toggle registered");
    return true;
}

bool LeviXrayMod::disable() {
    getSelf().getLogger().debug("Disabling Levi X-ray...");
    saveConfig();
    pl::modmenu::unregisterButton(kButtonId);
    pl::modmenu::unregisterModule(kModuleId);
    return true;
}

bool LeviXrayMod::unload() {
    getSelf().getLogger().debug("Unloading Levi X-ray...");
    saveConfig();
    mConfigFile.reset();
    return true;
}

void LeviXrayMod::setEnabled(bool enabled) {
    mConfig.enabled = enabled;
    saveConfig();
}

void LeviXrayMod::saveConfig() {
    if (!mConfigFile)
        return;
    mConfigFile->value() = mConfig;
    if (!mConfigFile->save())
        getSelf().getLogger().warn("Failed to save Levi X-ray config");
}

} // namespace levi_xray
