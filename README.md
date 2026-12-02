# Laravel Passkeys for Rust

[![crates.io](https://img.shields.io/crates/v/laravel-passkeys-rust.svg?style=flat-square)](https://crates.io/crates/laravel-passkeys-rust)
[![docs.rs](https://img.shields.io/docsrs/laravel-passkeys-rust?style=flat-square)](https://docs.rs/laravel-passkeys-rust)

Passkey login for [Laravel for Rust](https://laravel.com/rust): no password, and no username. A user adds a passkey once, while logged in. From then on they log in with Face ID, Touch ID, Windows Hello or their phone. The device remembers whose passkey it is, so the login page needs no email field.

The package ships the table, the routes, the browser script and the checks. You add a button.

## Installation

Requires Rust 1.99 and `laravel-rust` 0.1.4 with a database driver.

```sh
cargo add laravel-passkeys-rust
```

The crate is imported as `laravel_passkeys`. Tell it how to find your users, and add the service provider:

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

Then run the migration, which adds a `passkeys` table:

```sh
laravel migrate
```

Challenges wait in the cache between the two requests of a login. Use a store every server can read, such as `database` or `redis`. The `memory` store only works while the application runs as a single process.

## Usage

Include the script on your pages. It talks to the package's routes and sends the CSRF token for you:

```html
<script src="/passkeys/passkeys.js"></script>
```

### Adding a passkey

On a page for a logged-in user, such as account settings:

```html
<button onclick="Passkeys.register('MacBook').catch((error) => alert(error.message))">Add a passkey</button>
```

The browser asks the user to confirm with their face, finger or PIN, and the passkey is saved. A device that already holds one of the user's passkeys won't make a second one. The package keeps the first 100 characters of the name. Escape it when you show it, as with any input.

### Logging in

On the login page, a button opens the passkey prompt:

```html
<button onclick="Passkeys.login({ remember: true }).catch((error) => alert(error.message))">Log in with a passkey</button>
```

To offer passkeys in the email field's autofill as well, mark the field and start the wait when the page loads:

```html
<input type="email" name="email" autocomplete="username webauthn">
<script>Passkeys.autofill();</script>
```

After a login, the user goes to the page they tried to visit before the login page. When there's none, or it isn't a page on this site, they go to `PASSKEYS_REDIRECT`, and when that isn't one either, to `/`. A page on this site is HTTP or HTTPS on a configured origin, with no tab, newline or other control character. A relative one is read against the first origin, and the path, query and fragment are kept. The script checks the target again before it leaves the page.

### Listing and removing passkeys

`GET /passkeys` gives the logged-in user's passkeys as JSON, with their name, when they were added and when they were last used. `DELETE /passkeys/{passkey}` removes one by its `id`. A user can only see and remove their own.

When you delete a user, delete their passkeys with them:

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

### Routes

The routes go under `/passkeys`. Pass another path with `PasskeysServiceProvider::<User>::new().prefix("/auth/passkeys")`. The script runs without middleware, so it sets no cookies and a shared cache can keep it. The other routes go in the `web` group.

| Route | Who | What |
| --- | --- | --- |
| `GET /passkeys/passkeys.js` | anyone | The browser script |
| `POST /passkeys/login/options` | anyone | A login challenge |
| `POST /passkeys/login` | anyone | Logs in with a passkey |
| `POST /passkeys/register/options` | users | A challenge for a new passkey |
| `POST /passkeys` | users | Saves a new passkey |
| `GET /passkeys` | users | The user's passkeys |
| `DELETE /passkeys/{passkey}` | users | Removes one of the user's passkeys |

The routes for users only need a logged-in session. So anyone who holds that session, such as someone who stole the cookie, can add a passkey of their own and keep the account. Require a recent password confirmation or another reauthentication on these routes with `middleware()`.

Here the password confirmation page stores who confirmed and when, in the session. The middleware lets through only the same user, with a confirmation from the last 15 minutes:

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
# impl laravel_passkeys::PasskeyUser for User {
#     fn passkey_name(&self) -> String { self.email.clone() }
#     async fn find_for_passkey(id: i64) -> laravel::Result<Option<Self>> { User::find(id).await }
# }
use laravel::auth::Authenticated;
use laravel::http::{Next, Request, Response, middleware};
use laravel_passkeys::PasskeysServiceProvider;

#[middleware]
pub async fn password_confirmed(
    Authenticated(user): Authenticated<User>,
    request: Request,
    next: Next,
) -> laravel::Result<Response> {
    // Your confirmation page stores `(user.id, laravel::now().timestamp().as_second())` here.
    let confirmed = request.session()?.get::<(i64, i64)>("auth.password_confirmed");
    let now = laravel::now().timestamp().as_second();
    // The same user, 0 to 900 seconds ago. A time in the future doesn't count.
    let recent = confirmed.is_some_and(|(id, at)| {
        id == user.id && now.checked_sub(at).is_some_and(|age| (0..=900).contains(&age))
    });
    laravel::abort_unless(recent, 423)?;

    Ok(next.run(request).await)
}

PasskeysServiceProvider::<User>::new().middleware(password_confirmed);
```

The middleware is opt-in: without it, the routes still work for any logged-in session.

Think about the first passkey too. A user who signed up without a password, say with a magic link, has no password to confirm. Ask them for another proof, such as a code sent to their email, before they add it.

To mount the routes yourself, use `without_routes()`. It keeps the table and the config, and the handlers are public: `laravel_passkeys::login::<User>`, `register::<User>` and the rest.

### Events

`PasskeyRegistered` is dispatched when a user adds a passkey, for example to email them about it. `PasskeyUsed` is dispatched when a passkey logs someone in.

## Configuration

Set any of these in `.env`:

| Variable | Default | Means |
| --- | --- | --- |
| `PASSKEYS_RP_ID` | The host of the first origin | The domain passkeys belong to, such as `example.com` |
| `PASSKEYS_RP_NAME` | `APP_NAME` | The site name the passkey prompt shows |
| `PASSKEYS_ORIGINS` | `APP_URL` | The origins allowed to use passkeys, separated by commas |
| `PASSKEYS_TIMEOUT` | `300` | Seconds to wait for a passkey, from 30 to 600 |
| `PASSKEYS_REDIRECT` | `/` | Where a login goes without an intended page |

A passkey made for `example.com` works on `example.com` and its subdomains only. Set `PASSKEYS_RP_ID` before your first user adds a passkey: changing it later leaves every existing passkey unusable.

Browsers only offer passkeys over HTTPS or on `localhost`. The application won't start with an origin that is neither HTTPS nor `http://localhost` (or a `.localhost` subdomain). It won't start either when an origin's host isn't the domain or one of its subdomains, wherever that origin is in the list.

The table finds a user's passkeys by `user_key`, the SHA-256 of their ID, not by `user_id`. So `abc`, `ABC` and `abc ` are different users on every database, even where a collation ignores case or trailing spaces.

## Security

- Every login and every new passkey needs user verification, with a face, a finger or a PIN.
- A challenge lives on the server, in the cache, for one answer only, and only in the session that asked for it. The same answer sent twice, even at the same moment, logs in once. A session keeps its last five challenges open, so a login page in two tabs works. An older challenge is removed from the cache when a sixth one opens. This isn't a hard cap: two requests sent at once with the same cookies can each keep a list of five.
- A challenge to add a passkey belongs to the user who asked for it. A login challenge belongs to no user, since the login page doesn't know who's logging in. The passkey's answer says whose it is.
- A login only counts if the passkey is still saved as it was read. A login is refused when the passkey was removed, or its saved state changed, while the login was being checked. Two logins with two different challenges can both succeed with a passkey that keeps no sign counter, which is how such passkeys work.
- A login from a page on another site that embeds this one in a frame is refused.
- A passkey whose sign counter goes backwards looks copied, and is refused.
- Every failed login gets the same message, so a failure says nothing about which passkeys or users exist.
- The device stores a random handle for the user, never their ID or email. A user's later passkeys reuse the handle of their first. Two first passkeys added at the same moment can get different handles, and both still work.
- Passkey IDs up to the 1023 bytes WebAuthn allows fit, and longer ones are refused. The table looks a passkey up by the SHA-256 of its ID.
- Each login route, and the route that starts adding a passkey, allows 30 requests a minute per client.
- The routes that add and remove passkeys only need a logged-in session, unless you add reauthentication with `middleware()`.
- The private key never leaves the user's device. The table holds the public key.

## Testing

```sh
cargo test --features laravel/database-sqlite
```

`tests/passkeys.rs` registers and logs in with a passkey made in software, through the routes an app gets. It checks a replayed answer, a copied passkey, another site's origin, a login from another site's frame, an unknown passkey, a handle that isn't the owner's, the same answer sent twice at once, a passkey removed during its login, an answer from another session, two challenges open at once, a closed challenge leaving the cache, a passkey with a 1023-byte ID and one with a 1024-byte ID, user IDs that differ only by a trailing space, a passkey added twice, to another account or without being stored on the device, removing passkeys, redirects to other sites, the script's caching, middleware on the routes and the config limits.

## Credits

- [Mischa Sigtermans](https://github.com/mischasigtermans)

## License

MIT
