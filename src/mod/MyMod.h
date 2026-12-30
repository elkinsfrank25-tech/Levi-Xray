#pragma once

#include <optional>

#include "mod/Config.h"

#include <pl/Mod.hpp>

namespace levi_xray {

class LeviXrayMod {
  public:
    static LeviXrayMod &instance();

    LeviXrayMod();

    [[nodiscard]] ll::mod::NativeMod &getSelf() const { return mSelf; }

    bool load();
    bool enable();
    bool disable();
    bool unload();

  private:
    void setEnabled(bool enabled);
    void saveConfig();
    ll::mod::NativeMod &mSelf;
    ModConfig mConfig;
    std::optional<pl::config::ConfigFile<ModConfig>> mConfigFile;
};

} // namespace levi_xray
