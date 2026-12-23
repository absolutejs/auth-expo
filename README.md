# @absolutejs/auth-expo

Expo native-runtime adapter for `@absolutejs/auth`.

AbsoluteJS provisions this package automatically for `mobile.engine: 'expo'` applications that depend on `@absolutejs/auth`. It connects the existing native OAuth client to Expo WebBrowser, Linking, SecureStore, and AppState while keeping access and refresh credentials outside embedded WebViews.

Application code continues to use `@absolutejs/auth/client`; it does not import this adapter directly.

The package is experimental while AbsoluteJS Expo support remains experimental.

## Failures and health

This adapter runs on the device and records no server health; sign-in
health is recorded by `@absolutejs/auth` on the server. Device failures
reach `@absolutejs/auth`'s mobile client instead of being hidden:
`storage.capability()` reports when Expo SecureStore isn't available, a
SecureStore read or write that fails rejects, and a sign-in the user closes
is a `MobileAuthError` with reason `aborted`. Waiting for the launch URL is
bounded, so a missing one resolves to null instead of hanging.
