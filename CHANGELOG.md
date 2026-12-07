# Changelog

## [0.4.0] - 2026-12-07

Ports three customizations of `laravel/passkeys` 0.3 that 0.3.0 left out: custom responses, a custom passkey model and authenticator selection. An app that uses none of them behaves as before, except that `Updated<Passkey>` and `Deleted<Passkey>` now fire.

**Added**
- Response closures, as PHP's response contracts: `login_response_using()`, `confirmation_response_using()`, `registration_response_using()` and `deleted_response_using()` on the provider. Each gets the request, the user and the passkey.
- A custom passkey model, as `Passkeys::usePasskeyModel()`: implement `PasskeyModel` for your `#[model]`, then use `PasskeyUser<YourModel>` and `PasskeysServiceProvider<User, YourModel>`. Its table, connection, route key and hooks apply.
- Authenticator selection, as overriding `GenerateRegistrationOptions::authenticatorSelection()`: `authenticator_selection()` on the provider takes an `AuthenticatorSelection` with the attachment, resident key and user verification. The default is PHP's.
- `AuthenticatorAttachment`, `ResidentKeyRequirement` and `UserVerificationPolicy` re-exported from `webauthn-rs`.

**Changed**
- `PasskeyUser`, `PasskeysServiceProvider`, the events, the actions and the handlers take the passkey model as a type parameter, `Passkey` by default. Code that names a handler or action with one type, such as `http::login::<User>`, now names both: `http::login::<User, Passkey>`.
- `DELETE /user/passkeys/{passkey}` finds the passkey by the model's route key, the `id` for `Passkey`.
- Verifying a passkey saves the model and deleting one deletes the model, as PHP's `save()` and `delete()`. The model's `updating` and `deleting` hooks run, and `Updated<Passkey>` and `Deleted<Passkey>` now fire. The save runs in a transaction that first claims the row as it was read, so on a SQLite database file a second login at the same moment waits instead of failing with a 500.

## [0.3.0] - 2026-12-07

The crate is now a port of `laravel/passkeys` 0.3, with its table, routes, JSON, events and messages. The official `@laravel/passkeys` client works unchanged, and PHP and Rust read each other's passkeys.

**Added**
- Passkey confirmation for sensitive actions: `GET /passkeys/confirm/options` and `POST /passkeys/confirm`.
- `RequirePassword` on the routes that add and remove passkeys, replaceable with `management_middleware()`.
- `authorize_login_using()`, `ignore_routes()` and `ignore_migrations()` on the provider.
- Authenticator names and icons from the AAGUID, as `laravel/passkeys` ships them.
- Public actions in `laravel_passkeys::actions`.
- `PasskeyVerified` and `PasskeyDeleted` events.

**Changed**
- Routes move to PHP's paths: `/passkeys/login/options`, `/passkeys/login`, `/user/passkeys/options`, `/user/passkeys` and `/user/passkeys/{passkey}`.
- The `passkeys` table has PHP's columns, and `user_id` is the user's `i64` key.
- `PasskeyUser` has PHP's defaults and needs no methods. The user handle is PHP's HMAC of the table and key.
- Config moves to PHP's settings: `PASSKEYS_RELYING_PARTY_ID`, `PASSKEYS_ALLOWED_ORIGINS`, `PASSKEYS_USER_HANDLE_SECRET`, `PASSKEYS_TIMEOUT` in milliseconds, `PASSKEYS_THROTTLE`, `PASSKEYS_REDIRECT`, `AUTH_PASSWORD_TIMEOUT` and `PASSKEYS_PASSWORD_CONFIRM_URL`.
- Challenges live in the session, as in PHP.
- `PasskeyUsed` is now `PasskeyVerified`, and every event carries the user and the passkey.

**Removed**
- `/passkeys/passkeys.js`: use `@laravel/passkeys`.
- `prefix()`, `middleware()` and `without_routes()`: use `ignore_routes()` and `management_middleware()`.
- Users keyed by strings, UUIDs or ULIDs.

**Upgrading from 0.2:** passkeys from 0.2 don't carry over. Drop the old `passkeys` table and its migration row before you migrate, and ask users to register their passkeys again.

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
