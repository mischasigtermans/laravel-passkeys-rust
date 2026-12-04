# Changelog

## [0.2.0] - 2026-12-04

**Changed**
- Requires laravel-rust 0.2.

## [0.1.0] - 2026-12-02

- Passkey login without a password or a username.
- `PasskeysServiceProvider` with the `passkeys` table, routes and `PASSKEYS_*` config.
- `PasskeyUser` to name and find your users.
- `passkeys.js` with `Passkeys.register()`, `Passkeys.login()` and `Passkeys.autofill()`.
- Routes to list and remove a user's own passkeys.
- `prefix()`, `middleware()` and `without_routes()` on the provider.
- `PasskeyRegistered` and `PasskeyUsed` events.
- Single-use challenges, bound to the session and, for registration, to the user.
- Sign counter checks, same-origin redirects and a 1023-byte cap on passkey IDs.
