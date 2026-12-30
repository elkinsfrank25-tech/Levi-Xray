#include "mod/MyMod.h"

#include <array>
#include <cstdint>
#include <filesystem>
#include <link.h>
#include <string_view>

#include <pl/Mod.hpp>
#include <pl/ModMenu.hpp>
#include <pl/memory/Hook.hpp>

namespace levi_xray {

namespace {
constexpr auto kModuleId = "levi_xray";
constexpr auto kButtonId = "levi_xray_toggle";

// RVAs recovered from the user's libminecraftpe.so disassembly.
// These are build-specific addresses, not portable Minecraft symbols.
constexpr std::array<std::uintptr_t, 6> kFaceRvas{
    0x0A013154, // Down
    0x0A013BEC, // Up
    0x0A0144C4, // North
    0x0A014DEC, // South
    0x0A015704, // West
    0x0A016008, // East
};

std::uintptr_t gMinecraftLoadBias = 0;
std::array<pl::memory::FuncPtr, kFaceRvas.size()> gOriginalFaces{};
std::array<bool, kFaceRvas.size()> gFaceHooked{};

// Experimental suppression: intentionally does not call the original face
// tessellator. This hides every block face, including ores and chests.
void suppressBlockFace(void *, void *, void *, void *, void *) noexcept {}

int findMinecraftModule(dl_phdr_info *info, std::size_t, void *) {
    if (!info || !info->dlpi_name)
        return 0;

    const std::string_view path(info->dlpi_name);
    const auto slash = path.find_last_of('/');
    const auto basename = slash == std::string_view::npos ? path : path.substr(slash + 1);
    if (basename != "libminecraftpe.so")
        return 0;

    gMinecraftLoadBias = static_cast<std::uintptr_t>(info->dlpi_addr);
    return 1;
}

bool isExecutableAddress(std::uintptr_t address) {
    struct Search {
        std::uintptr_t address;
        bool found;
    } search{address, false};

    dl_iterate_phdr(
        [](dl_phdr_info *info, std::size_t, void *opaque) -> int {
            auto &s = *static_cast<Search *>(opaque);
            if (!info || !info->dlpi_name)
                return 0;
            const std::string_view path(info->dlpi_name);
            const auto slash = path.find_last_of('/');
            const auto basename = slash == std::string_view::npos ? path : path.substr(slash + 1);
            if (basename != "libminecraftpe.so")
                return 0;

            for (std::uint16_t i = 0; i < info->dlpi_phnum; ++i) {
                const auto &ph = info->dlpi_phdr[i];
                if (ph.p_type != PT_LOAD || (ph.p_flags & PF_X) == 0)
                    continue;
                const auto begin = static_cast<std::uintptr_t>(info->dlpi_addr) + ph.p_vaddr;
                const auto end = begin + ph.p_memsz;
                if (s.address >= begin && s.address < end) {
                    s.found = true;
                    return 1;
                }
            }
            return 0;
        },
        &search);
    return search.found;
}

bool installExperimentalFaceHooks(ll::mod::NativeMod &mod) {
#if !defined(__aarch64__)
    mod.getLogger().error("Experimental face hooks require ARM64; this ABI is unsupported.");
    return false;
#else
    if (gMinecraftLoadBias == 0)
        dl_iterate_phdr(findMinecraftModule, nullptr);

    if (gMinecraftLoadBias == 0) {
        mod.getLogger().error("Cannot find libminecraftpe.so; X-ray face hooks were not installed.");
        return false;
    }

    const auto detour = reinterpret_cast<pl::memory::FuncPtr>(&suppressBlockFace);
    bool allInstalled = true;

    for (std::size_t i = 0; i < kFaceRvas.size(); ++i) {
        if (gFaceHooked[i])
            continue;

        const auto targetAddress = gMinecraftLoadBias + kFaceRvas[i];
        if (!isExecutableAddress(targetAddress)) {
            mod.getLogger().error("Face hook {} target {:#x} is not in an executable segment.",
                                  i, targetAddress);
            allInstalled = false;
            continue;
        }

        auto *target = reinterpret_cast<pl::memory::FuncPtr>(targetAddress);
        const int result = pl::memory::hook(
            target, detour, &gOriginalFaces[i], pl::memory::HookPriority::Normal);
        if (result != 0) {
            mod.getLogger().error("Failed to install experimental face hook {} (code {}).", i, result);
            allInstalled = false;
            continue;
        }

        gFaceHooked[i] = true;
        mod.getLogger().warn("Experimental face hook {} installed at {:#x}. All block faces will be hidden.",
                             i, targetAddress);
    }

    if (!allInstalled) {
        for (std::size_t i = 0; i < kFaceRvas.size(); ++i) {
            if (!gFaceHooked[i])
                continue;
            pl::memory::unhook(
                reinterpret_cast<pl::memory::FuncPtr>(gMinecraftLoadBias + kFaceRvas[i]),
                detour);
            gFaceHooked[i] = false;
            gOriginalFaces[i] = nullptr;
        }
        return false;
    }

    mod.getLogger().warn("EXPERIMENTAL MODE: all six block-face tessellators are suppressed. "
                         "This is not selective ore/chest X-ray.");
    return true;
#endif
}

void removeExperimentalFaceHooks(ll::mod::NativeMod &mod) {
#if defined(__aarch64__)
    const auto detour = reinterpret_cast<pl::memory::FuncPtr>(&suppressBlockFace);
    for (std::size_t i = 0; i < kFaceRvas.size(); ++i) {
        if (!gFaceHooked[i])
            continue;
        const bool removed = pl::memory::unhook(
            reinterpret_cast<pl::memory::FuncPtr>(gMinecraftLoadBias + kFaceRvas[i]),
            detour);
        mod.getLogger().info("Face hook {} {}", i, removed ? "removed" : "could not be removed");
        gFaceHooked[i] = false;
        gOriginalFaces[i] = nullptr;
    }
#else
    (void)mod;
#endif
}
} // namespace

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
            .description("Experimental block-face suppression (not selective X-ray)")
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
                if (event != pl::modmenu::ButtonEvent::StateChanged)
                    return;
                setEnabled(value > 0.5f);
                getSelf().getLogger().info("X-ray toggle changed to {}",
                                           mConfig.enabled ? "ON" : "OFF");
            })
            .registerButton();

    if (!moduleRegistered || !buttonRegistered) {
        self.getLogger().error("Failed to register Levi X-ray HUD controls (module={}, button={})",
                               moduleRegistered, buttonRegistered);
        if (moduleRegistered)
            pl::modmenu::unregisterModule(kModuleId);
        if (buttonRegistered)
            pl::modmenu::unregisterButton(kButtonId);
        return false;
    }

    if (mConfig.enabled)
        installExperimentalFaceHooks(self);

    self.getLogger().info("Levi X-ray HUD toggle registered");
    return true;
}

bool LeviXrayMod::disable() {
    getSelf().getLogger().debug("Disabling Levi X-ray...");
    removeExperimentalFaceHooks(getSelf());
    saveConfig();
    pl::modmenu::unregisterButton(kButtonId);
    pl::modmenu::unregisterModule(kModuleId);
    return true;
}

bool LeviXrayMod::unload() {
    getSelf().getLogger().debug("Unloading Levi X-ray...");
    removeExperimentalFaceHooks(getSelf());
    saveConfig();
    mConfigFile.reset();
    return true;
}

void LeviXrayMod::setEnabled(bool enabled) {
    if (mConfig.enabled == enabled)
        return;

    mConfig.enabled = enabled;
    if (enabled)
        installExperimentalFaceHooks(getSelf());
    else
        removeExperimentalFaceHooks(getSelf());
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
