# Laravel Passkeys for Rust

[![crates.io](https://img.shields.io/crates/v/laravel-passkeys-rust.svg?style=flat-square)](https://crates.io/crates/laravel-passkeys-rust)
[![docs.rs](https://img.shields.io/docsrs/laravel-passkeys-rust?style=flat-square)](https://docs.rs/laravel-passkeys-rust)

Laravel Passkeys for Rust adds passkey login to a [Laravel for Rust](https://laravel.com/rust) app, without a password or a username. Users log in with Face ID, Touch ID, Windows Hello or their phone.

Try it live on [demo.sigtermans.me](https://demo.sigtermans.me/), and read more on [its project page](https://mischa.sigtermans.me/project/laravel-passkeys-rust).

## Installation

Requires Rust 1.99 and `laravel-rust` 0.1.4 with a database driver.

```sh
cargo add laravel-passkeys-rust
```

Tell the package how to find your users, and add the service provider:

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

impl PasskeyUser for User {
    fn passkey_name(&self) -> String {
        self.email.clone()
    }

    async fn find_for_passkey(id: i64) -> laravel::Result<Option<Self>> {
        User::find(id).await
    }
}

Application::configure().with_providers(|providers| {
    providers.add(PasskeysServiceProvider::<User>::new());
});
```

Then run `laravel migrate` to add the `passkeys` table, and include the script on your pages:

```html
<script src="/passkeys/passkeys.js"></script>
```

## Registering a passkey

On a page for a logged-in user, such as account settings:

```html
<button onclick="Passkeys.register('MacBook').catch((error) => alert(error.message))">Add a passkey</button>
```

## Logging in

On the login page:

```html
<button onclick="Passkeys.login({ remember: true }).catch((error) => alert(error.message))">Log in with a passkey</button>
```

To offer passkeys in the email field's autofill as well:

```html
<input type="email" name="email" autocomplete="username webauthn">
<script>Passkeys.autofill();</script>
```

After a login, the user goes to the page they tried to visit, or to `PASSKEYS_REDIRECT`.

## Listing and removing passkeys

`GET /passkeys` returns the logged-in user's passkeys as JSON. `DELETE /passkeys/{passkey}` removes one by its `id`.

When you delete a user, delete their passkeys too:

```rust,no_run
# async fn delete_user(user_id: i64) -> laravel::Result<()> {
use laravel_passkeys::Passkey;

Passkey::query()
    .filter(Passkey::user_key.eq(Passkey::user_key_of(&user_id)?))
    .delete()
    .await?;
# Ok(())
# }
```

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PASSKEYS_RP_ID` | The host of `APP_URL` | The domain passkeys belong to, such as `example.com` |
| `PASSKEYS_RP_NAME` | `APP_NAME` | The site name the passkey prompt shows |
| `PASSKEYS_ORIGINS` | `APP_URL` | The origins allowed to use passkeys, separated by commas |
| `PASSKEYS_TIMEOUT` | `300` | Seconds to wait for a passkey, from 30 to 600 |
| `PASSKEYS_REDIRECT` | `/` | Where a login goes without an intended page |

## Notes

- Set `PASSKEYS_RP_ID` before launch: changing it leaves every existing passkey unusable.
- Every origin must be HTTPS or `localhost`, on the passkeys domain, or the application won't start.
- Challenges live in the cache, so use a store every server can read, such as `database` or `redis`.
- The routes that add and remove passkeys only need a session: add a password confirmation with `middleware()`.
- Use `prefix()` to move the routes, or `without_routes()` to mount the public handlers yourself.
- `PasskeyRegistered` and `PasskeyUsed` are dispatched when a passkey is added or used.
- A login only redirects to a page on one of the configured origins.

## License

MIT
