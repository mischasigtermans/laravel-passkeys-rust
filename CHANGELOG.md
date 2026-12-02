# Changelog

All notable changes to this project are documented in this file.

## Unreleased

Passkey login for Laravel for Rust.

**Added**
- `PasskeysServiceProvider`, which adds the `passkeys` table, the routes and the config.
- `PasskeyUser`, which tells the package how to name and find your users.
- Login without a username: passkeys are made discoverable, so the device knows whose they are.
- `passkeys.js`, with `Passkeys.register()`, `Passkeys.login()` and `Passkeys.autofill()`.
- Routes to list and remove a user's own passkeys.
- `middleware()` for the routes that add and remove passkeys, and `without_routes()` to mount the handlers yourself.
- `PasskeyRegistered` and `PasskeyUsed` events.
- `PASSKEYS_*` config, checked when the application starts.
- Single-use challenges kept on the server and bound to the session and the user that asked, clone detection through the sign counter, and one message for every failed login.
