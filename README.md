# AppleKeyStoreState

AppleKeyStore state and selector handling.

used with `aks=1`.

Key wrapping is software: the device key derives from the identity the board returns through `native_aks_device_id`, and the board must return one. This is not hardware data protection. Reference key operations stay unsupported.

On macOS builds (`XNU_TARGET_OS_OSX`), selectors `17`, `31`, and `35` return `kIOReturnNotFound` (`0xe00002f0`) for per-user bag handles (`< -3` except `AKSHandle.systemKeychain = -6`) while keeping the device state and configuration (`aks_get_configuration`, selector `31`, encoding `gp = 0` so `MKBDeviceGetGracePeriod` and Lock Screen settings succeed) on `-3..0` and `-6` (`DeviceHandle=6`, queried by `dasd` and `ProactiveSupport` for Class C unlock status), so `LocalAuthentication` verifies the login password through PAM/OpenDirectory without blocking Class C background tasks. Selectors `8` and `32` (`aks_lock_device`) latch a software screen-lock flag on device/system handles (`-3..0`, `-6`) without affecting key wrapping or state queries, so empty-passcode selector `9` (`MKBUnlockDevice(NULL, NULL)`) returns `kIOReturnNotPermitted` (`0xe00002e2`) and `loginwindow` shows the Lock Screen login UI on wake while non-empty passcode unlock clears the latch. Optional weak callbacks `native_aks_per_user_not_found`, `native_aks_soft_screen_lock`, and `native_aks_call_detail` allow board-level overrides and per-handle telemetry.

Build and interface details: [documentation](https://unixnu.com/reference/components). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).
