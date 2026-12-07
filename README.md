# Laravel Passkeys for Rust

[![crates.io](https://img.shields.io/crates/v/laravel-passkeys-rust.svg?style=flat-square)](https://crates.io/crates/laravel-passkeys-rust)
[![docs.rs](https://img.shields.io/docsrs/laravel-passkeys-rust?style=flat-square)](https://docs.rs/laravel-passkeys-rust)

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

The provider also has:

- `management_middleware()` to replace `RequirePassword` on the routes that add and remove passkeys. An empty `MiddlewareGroup` removes it.
- `ignore_routes()` to mount the handlers in `laravel_passkeys::http` yourself, as `Passkeys::ignoreRoutes()`.
- `ignore_migrations()` when you create the table yourself.

The actions are public functions in `laravel_passkeys::actions`: `generate_registration_options`, `store_passkey`, `generate_verification_options`, `verify_passkey` and `delete_passkey`. Call them from your own handlers to confirm a user with a passkey before a sensitive action.

## Differences from PHP

- The user model's key is an `i64`, as the PHP migration's `foreignIdFor` makes it.
- Laravel for Rust has one session guard, so there's no `guard` setting.
- Actions are functions, not container-bound classes. There are no response contracts and no custom passkey model.
- `PASSKEYS_THROTTLE` is a number of requests a minute instead of a middleware string.
- The app checks the allowed origins when it boots. PHP checks them at the first ceremony.
- The package refuses a login from a frame on another site, and only redirects a login to a page on one of the allowed origins.

## License

MIT
