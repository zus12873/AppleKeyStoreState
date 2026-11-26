# AppleKeyStoreState

AppleKeyStore state and selector handling.

used with `aks=1`.

Key wrapping is software: the device key derives from the identity the board returns through `native_aks_device_id`, and the board must return one. This is not hardware data protection. Reference key operations and device lock stay unsupported.

On macOS builds (`XNU_TARGET_OS_OSX`), selectors `17` and `35` return `kIOReturnNotFound` (`0xe00002f0`) for per-user bag handles (`< -3`) while keeping the device state on `-3..0`, so `LocalAuthentication` verifies the login password through PAM/OpenDirectory. Optional weak callbacks `native_aks_per_user_not_found` and `native_aks_call_detail` allow board-level overrides and per-handle telemetry.

Build and interface details: [documentation](https://unixnu.com/reference/components). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).
