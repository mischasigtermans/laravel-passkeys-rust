# Laravel Passkeys for Rust

[![crates.io](https://img.shields.io/crates/v/laravel-passkeys-rust.svg?style=flat-square)](https://crates.io/crates/laravel-passkeys-rust)
[![docs.rs](https://img.shields.io/docsrs/laravel-passkeys-rust?style=flat-square)](https://docs.rs/laravel-passkeys-rust)

> **No longer maintained.** Use [laravel-passkey](https://github.com/rivervo/laravel-passkey) by rivervo, which ports the same package. One bug stays open here: the same passkey answer, sent twice at the same moment, can log in twice. Published versions stay on crates.io.

Laravel Passkeys for Rust is a port of [Laravel Passkeys](https://github.com/laravel/passkeys-server) (`laravel/passkeys` 0.3) to [Laravel for Rust](https://laravel.com/rust). Users register passkeys on their account, log in with them, and confirm sensitive actions with them. It uses the same `passkeys` table, routes, JSON, events and messages as the PHP package, so the official [`@laravel/passkeys`](https://www.npmjs.com/package/@laravel/passkeys) client works unchanged, and a PHP app and a Rust app on the same database read each other's passkeys.

Read more on [its project page](https://mischa.sigtermans.me/project/laravel-passkeys-rust).

## Installation

Requires Rust 1.99 and `laravel-rust` 0.2 with a database driver.

```sh
cargo add laravel-passkeys-rust
```

Implement `PasskeyUser` for your user model. Every method has the PHP trait's default, so the impl is empty. The model needs an `i64` key.

```rust,no_run
# use laravel::auth::{Authenticatable, RememberToken};
# use laravel::hash::PasswordHash;
# use laravel::model::model;
# use laravel::time::Timestamp;
# #[model]
# #[derive(Authenticatable)]
# pub struct User {
#     pub id: i64,
#     pub email: String,
#     #[serde(skip)]
#     pub password: PasswordHash,
#     #[serde(skip)]
#     pub remember_token: Option<RememberToken>,
#     pub created_at: Timestamp,
#     pub updated_at: Timestamp,
# }
use laravel::Application;
use laravel_passkeys::{PasskeyUser, PasskeysServiceProvider};

impl PasskeyUser for User {}

Application::configure().with_providers(|providers| {
    providers.add(PasskeysServiceProvider::<User>::new());
});
```

Then run `laravel migrate` to create the `passkeys` table.

## JavaScript client

Install the official client and use it as [its documentation](https://www.npmjs.com/package/@laravel/passkeys) shows, including its React, Vue and Svelte hooks:

```sh
npm install @laravel/passkeys
```

```js
import { Passkeys } from '@laravel/passkeys'

await Passkeys.register({ name: 'MacBook' })
await Passkeys.verify({ remember: true })
```

## Routes

| Method | Path | Middleware |
| --- | --- | --- |
| `GET` | `/passkeys/login/options` | guest, throttle |
| `POST` | `/passkeys/login` | guest, throttle |
| `GET` | `/passkeys/confirm/options` | auth, throttle |
| `POST` | `/passkeys/confirm` | auth, throttle |
| `GET` | `/user/passkeys` | auth |
| `GET` | `/user/passkeys/options` | auth, password confirmation, throttle |
| `POST` | `/user/passkeys` | auth, password confirmation, throttle |
| `DELETE` | `/user/passkeys/{passkey}` | auth, password confirmation |

`GET /user/passkeys` isn't in the PHP package. It lists the user's passkeys with their authenticator's name and icons, such as `Apple Passwords`.

The password confirmation is the `RequirePassword` middleware. It reads the `auth.password_confirmed_at` session key, as Laravel's `password.confirm` does, and `POST /passkeys/confirm` sets that key. A JSON request without a recent confirmation gets a `423`; a browser goes to `PASSKEYS_PASSWORD_CONFIRM_URL`.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PASSKEYS_RELYING_PARTY_ID` | The host of `APP_URL` | The domain passkeys are bound to. Changing it leaves every existing passkey unusable. |
| `PASSKEYS_ALLOWED_ORIGINS` | `APP_URL` | The origins allowed to use passkeys, separated by commas |
| `PASSKEYS_USER_HANDLE_SECRET` | `APP_KEY` | The secret each user's handle derives from |
| `PASSKEYS_TIMEOUT` | `60000` | Milliseconds a ceremony may take |
| `PASSKEYS_THROTTLE` | `6` | Requests a client may make to the routes a minute, as `throttle:6,1`. `0` turns it off. |
| `PASSKEYS_REDIRECT` | `/` | Where a login goes when the user wasn't on their way to another page |
| `AUTH_PASSWORD_TIMEOUT` | `10800` | Seconds a password confirmation lasts |
| `PASSKEYS_PASSWORD_CONFIRM_URL` | `/confirm-password` | Where `RequirePassword` sends a browser |

Set `PASSKEYS_USER_HANDLE_SECRET` before you rotate `APP_KEY`, or existing passkeys stop matching their users. With the same secret as a PHP app on the same database, the user handles match.

Every origin must be HTTPS or `localhost`, on the relying party's domain, or the app won't boot.

## Events

Each event carries the user, of your model's type, and the passkey:

- `PasskeyRegistered<User>` after a user registers a passkey.
- `PasskeyVerified<User>` after a passkey logs a user in or confirms them.
- `PasskeyDeleted<User>` after a user deletes a passkey.

## Customization

Refuse a login after the passkey checks out, as `Passkeys::authorizeLoginUsing()`. `Ok(false)` refuses it with "Unable to sign in with this account.":

```rust,no_run
# use laravel::auth::{Authenticatable, RememberToken};
# use laravel::hash::PasswordHash;
# use laravel::model::model;
# use laravel::time::Timestamp;
# #[model]
# #[derive(Authenticatable)]
# pub struct User {
#     pub id: i64,
#     pub email: String,
#     #[serde(skip)]
#     pub password: PasswordHash,
#     #[serde(skip)]
#     pub remember_token: Option<RememberToken>,
#     pub created_at: Timestamp,
#     pub updated_at: Timestamp,
# }
# impl laravel_passkeys::PasskeyUser for User {}
use laravel_passkeys::PasskeysServiceProvider;

PasskeysServiceProvider::<User>::new()
    .authorize_login_using(|_request, user, _passkey| Ok(!user.email.ends_with("@banned.test")));
```

### Responses

Replace the response after a login, confirmation, registration or deletion, as binding `PasskeyLoginResponse`, `PasskeyConfirmationResponse`, `PasskeyRegistrationResponse` or `PasskeyDeletedResponse`. Each closure gets the request, the user and the passkey, and runs once the user is logged in, the confirmation saved, or the passkey stored or deleted:

```rust,no_run
# use laravel::auth::{Authenticatable, RememberToken};
# use laravel::hash::PasswordHash;
# use laravel::model::model;
# use laravel::time::Timestamp;
# #[model]
# #[derive(Authenticatable)]
# pub struct User {
#     pub id: i64,
#     pub email: String,
#     #[serde(skip)]
#     pub password: PasswordHash,
#     #[serde(skip)]
#     pub remember_token: Option<RememberToken>,
#     pub created_at: Timestamp,
#     pub updated_at: Timestamp,
# }
# impl laravel_passkeys::PasskeyUser for User {}
use laravel::http::{IntoResponse, Json, Redirect};
use laravel_passkeys::PasskeysServiceProvider;
use serde_json::json;

PasskeysServiceProvider::<User>::new()
    .login_response_using(|_request, _user, _passkey| Ok(Json(json!({ "redirect": "/dashboard" })).into_response()))
    .confirmation_response_using(|_request, _user, _passkey| Ok(Redirect::to("/settings").into_response()))
    .registration_response_using(|_request, _user, passkey| Ok(Json(json!({ "id": passkey.id })).into_response()))
    .deleted_response_using(|_request, _user, _passkey| Ok(Redirect::to("/settings").into_response()));
```

### Authenticator selection

Choose the authenticators a registration asks for, as overriding `GenerateRegistrationOptions::authenticatorSelection()`. The default is PHP's: any authenticator, a discoverable credential and user verification required. This allows only built-in ones such as Touch ID and Windows Hello:

```rust,no_run
# use laravel::auth::{Authenticatable, RememberToken};
# use laravel::hash::PasswordHash;
# use laravel::model::model;
# use laravel::time::Timestamp;
# #[model]
# #[derive(Authenticatable)]
# pub struct User {
#     pub id: i64,
#     pub email: String,
#     #[serde(skip)]
#     pub password: PasswordHash,
#     #[serde(skip)]
#     pub remember_token: Option<RememberToken>,
#     pub created_at: Timestamp,
#     pub updated_at: Timestamp,
# }
# impl laravel_passkeys::PasskeyUser for User {}
use laravel_passkeys::{AuthenticatorAttachment, AuthenticatorSelection, PasskeysServiceProvider};

PasskeysServiceProvider::<User>::new().authenticator_selection(AuthenticatorSelection {
    authenticator_attachment: Some(AuthenticatorAttachment::Platform),
    ..AuthenticatorSelection::default()
});
```

`resident_key` takes `Required`, `Preferred` or `Discouraged`. `user_verification` takes `Required`, `Preferred` or `Discouraged_DO_NOT_USE`, as webauthn-rs names it. A passkey that isn't discoverable can confirm a signed-in user but may not log in without a username. Logins and confirmations always require user verification, as in PHP.

### Passkey model

Store passkeys in your own model, as `Passkeys::usePasskeyModel()` does, to add columns, hooks, another table or connection, or another route key. The model needs the `passkeys` columns, named in `PasskeyModel`, and goes in `PasskeyUser` and the provider:

```rust,no_run
# use laravel::auth::{Authenticatable, RememberToken};
# use laravel::hash::PasswordHash;
# use laravel::time::Timestamp;
# #[laravel::model::model]
# #[derive(Authenticatable)]
# pub struct User {
#     pub id: i64,
#     pub email: String,
#     #[serde(skip)]
#     pub password: PasswordHash,
#     #[serde(skip)]
#     pub remember_token: Option<RememberToken>,
#     pub created_at: Timestamp,
#     pub updated_at: Timestamp,
# }
use laravel::model::{Column, model};
use laravel_passkeys::{PasskeyModel, PasskeyUser, PasskeysServiceProvider};

#[model(table = "passkeys", route_key = "credential_id")]
pub struct TeamPasskey {
    pub id: i64,
    pub user_id: i64,
    pub team_id: Option<i64>,
    pub name: String,
    pub credential_id: String,
    #[serde(skip)]
    pub credential: serde_json::Value,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl PasskeyModel for TeamPasskey {
    const USER_ID: Column<Self, i64> = Self::user_id;
    const NAME: Column<Self, String> = Self::name;
    const CREDENTIAL_ID: Column<Self, String> = Self::credential_id;
    const CREDENTIAL: Column<Self, serde_json::Value> = Self::credential;
    const LAST_USED_AT: Column<Self, Option<Timestamp>> = Self::last_used_at;
    const CREATED_AT: Column<Self, Timestamp> = Self::created_at;
    const UPDATED_AT: Column<Self, Timestamp> = Self::updated_at;
}

impl PasskeyUser<TeamPasskey> for User {}

PasskeysServiceProvider::<User, TeamPasskey>::new();
```

The actions, events and closures then carry a `TeamPasskey`, and its hooks run when a passkey is registered, verified or deleted.

The package's migration only creates the `passkeys` columns. Add a migration of your own for the extra ones, such as `team_id` here. For another table, write its migration and call `ignore_migrations()`.

`DELETE /user/passkeys/{passkey}` finds the passkey by the model's route key. The `id` that `GET /user/passkeys` and the registration response return is the primary key, so with a route key such as `credential_id`, that `id` gives a 404: delete by the route key instead.

### More

The provider also has:

- `management_middleware()` to replace `RequirePassword` on the routes that add and remove passkeys. An empty `MiddlewareGroup` removes it.
- `ignore_routes()` to mount the handlers in `laravel_passkeys::http` yourself, such as `http::login::<User, Passkey>`, as `Passkeys::ignoreRoutes()`. The response closures still apply.
- `ignore_migrations()` when you create the table yourself.

The actions are public functions in `laravel_passkeys::actions`: `generate_registration_options`, `store_passkey`, `generate_verification_options`, `verify_passkey` and `delete_passkey`. Call them from your own handlers to confirm a user with a passkey before a sensitive action.

## Differences from PHP

- The user model's key is an `i64`, as the PHP migration's `foreignIdFor` makes it.
- Laravel for Rust has one session guard, so there's no `guard` setting.
- Actions are functions, not container-bound classes. Provider methods replace binding a response contract or an action subclass, and a type parameter replaces `Passkeys::usePasskeyModel()`.
- `PASSKEYS_THROTTLE` is a number of requests a minute instead of a middleware string.
- The app checks the allowed origins when it boots. PHP checks them at the first ceremony.
- The package refuses a login from a frame on another site, and only redirects a login to a page on one of the allowed origins.

## License

MIT
