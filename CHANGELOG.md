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
- Single-use challenges kept on the server and bound to the session they were given in. A registration challenge is also bound to the user who asked.
- Clone detection through the sign counter, and a login only counts if the passkey is unchanged since it was read.
- Logins from another site's frame are refused, and a login only redirects to a page on this site. Targets with control characters are refused, and the fragment is kept.
- Passkey IDs up to 1023 bytes, looked up by their SHA-256. Longer IDs are refused.
- A user's passkeys are found by `user_key`, the SHA-256 of their ID, so collations that ignore case or trailing spaces can't mix up two users. `Passkey::user_key_of()` gives the key for an ID.
- Every origin must be on the passkeys domain, and only `http` and `https` count as localhost.
- `passkeys.js` is served without session cookies, so caches can share it.
- One message for every failed login.
