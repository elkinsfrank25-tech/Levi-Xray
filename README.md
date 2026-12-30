# Levi-Xray

Levi-Xray is an experimental native Android mod for Minecraft Bedrock loaded through
LeviLauncher / preloader-android.

## Current implementation

- Native mod entry point and LeviLauncher package.
- Persistent config-backed HUD/module toggle.
- ARM64-only experimental hooks for the six block-face tessellators identified in
  the reverse-engineered `libminecraftpe.so` build.
- Runtime lookup of `libminecraftpe.so` load bias and executable-segment checks
  before attempting hooks.
- Hook cleanup when the module is disabled or unloaded.

## Important: experimental behavior

The current hook detour suppresses **all six block-face tessellators**. It does not
classify blocks. That means ordinary terrain, ores, chests, and other blocks may all
be hidden. This is a proof-of-concept rendering intervention, **not a finished
selective X-ray implementation**.

The face addresses are build-specific RVAs recovered from one ARM64 Minecraft
binary. The project does not yet identify or validate a unique binary build ID.
Using the mod with another Minecraft version/build can cause rendering problems or
a crash. The hook checks that each address lies in an executable segment, but that
does not prove the address still refers to the intended function.

The toggle is enabled by default in the config. If the world becomes invisible or
the game behaves incorrectly, disable Levi-Xray from the mod menu or remove the
mod package before launching again.

## Build

GitHub Actions builds Android packages for `arm64-v8a` and `armeabi-v7a`. The
experimental face hooks are compiled only for ARM64; the 32-bit build logs that
the hooks are unsupported.

For a local PowerShell build with Android SDK/NDK installed:

```powershell
./scripts/package.ps1 -Abi arm64-v8a
```

Build both ABIs:

```powershell
./scripts/package.ps1 -Abi all
```

Import the resulting `.levipack` into LeviLauncher.

## Next engineering milestone

Replace blanket face suppression with a validated block identity/classification
path, then skip only ordinary block faces while preserving ore and chest geometry.
That requires confirming the block identity data and validating the hook against
the exact Minecraft binary used at runtime.
