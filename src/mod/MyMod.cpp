#include "mod/MyMod.h"

#include <filesystem>

#include <pl/Mod.hpp>

namespace levi_xray {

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
    self.getLogger().info("X-ray setting: {}", mConfig.enabled ? "enabled" : "disabled");
    return true;
}

bool LeviXrayMod::disable() {
    getSelf().getLogger().debug("Disabling Levi X-ray...");
    return true;
}

bool LeviXrayMod::unload() {
    getSelf().getLogger().debug("Unloading Levi X-ray...");
    mConfigFile.reset();
    return true;
}

} // namespace levi_xray
