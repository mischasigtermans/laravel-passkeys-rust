//! A port of [Laravel Passkeys](https://github.com/laravel/passkeys-server) to
//! [Laravel for Rust](https://laravel.com/rust): passkey login, confirmation and management with
//! the same `passkeys` table, routes, JSON and events as `laravel/passkeys`, so the official
//! [`@laravel/passkeys`](https://www.npmjs.com/package/@laravel/passkeys) client works unchanged.
//!
//! ```no_run
//! # use laravel::auth::{Authenticatable, RememberToken};
//! # use laravel::hash::PasswordHash;
//! # use laravel::model::model;
//! # use laravel::time::Timestamp;
//! # #[model]
//! # #[derive(Authenticatable)]
//! # pub struct User {
//! #     pub id: i64,
//! #     pub email: String,
//! #     #[serde(skip)]
//! #     pub password: PasswordHash,
//! #     #[serde(skip)]
//! #     pub remember_token: Option<RememberToken>,
//! #     pub created_at: Timestamp,
//! #     pub updated_at: Timestamp,
//! # }
//! use laravel_passkeys::{PasskeyUser, PasskeysServiceProvider};
//!
//! impl PasskeyUser for User {}
//!
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(PasskeysServiceProvider::<User>::new());
//! });
//! ```

pub mod actions;
mod events;
pub mod http;
mod middleware;
mod model;
mod user;
mod webauthn;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use std::marker::PhantomData;
use std::sync::Arc;

use laravel::auth::{Authenticate, RedirectIfAuthenticated};
use laravel::config::{Config, Env, Section};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::Throttle;
use laravel::http::{MiddlewareGroup, Request};
use url::Url;

pub use crate::events::{PasskeyDeleted, PasskeyRegistered, PasskeyVerified};
pub use crate::middleware::RequirePassword;
pub use crate::model::{Aaguids, Passkey, PasskeyView};
pub use crate::user::PasskeyUser;
pub use crate::webauthn::{RegistrationOptions, VerificationOptions};

/// The settings of `config/passkeys.php`, with the same defaults.
#[derive(Clone, Debug, PartialEq, Eq, Section)]
pub struct PasskeysConfig {
    /// The domain passkeys are bound to, such as `example.com`. `None` uses the host of `APP_URL`.
    /// Changing it leaves every existing passkey unusable.
    #[env("PASSKEYS_RELYING_PARTY_ID")]
    pub relying_party_id: Option<String>,
    /// The origins allowed to complete WebAuthn ceremonies. Empty uses `APP_URL`.
    #[env("PASSKEYS_ALLOWED_ORIGINS", separator = ",")]
    pub allowed_origins: Vec<String>,
    /// The secret each user's WebAuthn user handle derives from. `None` uses `APP_KEY`. Set it
    /// before you rotate `APP_KEY`, or existing passkeys stop matching their users.
    #[env("PASSKEYS_USER_HANDLE_SECRET")]
    pub user_handle_secret: Option<String>,
    /// How long a ceremony may take, in milliseconds.
    #[env("PASSKEYS_TIMEOUT", default = 60_000)]
    pub timeout: u64,
    /// How many requests a client may make to the routes a minute, as `throttle:6,1`. `0` turns
    /// the limit off.
    #[env("PASSKEYS_THROTTLE", default = 6)]
    pub throttle: u32,
    /// Where a login goes when the user wasn't on their way to another page.
    #[env("PASSKEYS_REDIRECT", default = "/")]
    pub redirect: String,
    /// How long a password confirmation lasts, in seconds, as Laravel's `auth.password_timeout`.
    #[env("AUTH_PASSWORD_TIMEOUT", default = 10_800)]
    pub password_timeout: u64,
    /// Where [`RequirePassword`] sends a browser to confirm its password, as Laravel's
    /// `password.confirm` route.
    #[env("PASSKEYS_PASSWORD_CONFIRM_URL", default = "/confirm-password")]
    pub password_confirm_url: String,
}

impl PasskeysConfig {
    /// The relying party ID: the configured one, or the host of `app_url`.
    #[must_use]
    pub fn relying_party_id(&self, app_url: &str) -> String {
        self.relying_party_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .or_else(|| Url::parse(app_url).ok()?.host_str().map(str::to_owned))
            .unwrap_or_default()
    }

    /// The allowed origins, checked: each must be HTTPS or `localhost`, on the relying party's
    /// domain.
    ///
    /// # Errors
    ///
    /// Fails when the timeout is zero, an origin isn't a URL, isn't HTTPS or `localhost`, or isn't
    /// on the domain.
    pub fn origins(&self, app_url: &str) -> Result<Vec<Url>, laravel::Error> {
        if self.timeout == 0 {
            return Err(misconfigured("Passkey timeout must be a positive integer."));
        }

        let configured: Vec<&str> = self
            .allowed_origins
            .iter()
            .map(|origin| origin.trim())
            .filter(|origin| !origin.is_empty())
            .collect();
        let origins = if configured.is_empty() {
            vec![app_url]
        } else {
            configured
        };
        let rp_id = self.relying_party_id(app_url);
        if rp_id.is_empty() {
            return Err(misconfigured(
                "APP_URL has no host to use as the passkey relying party ID.",
            ));
        }

        origins
            .into_iter()
            .map(|origin| {
                let url = Url::parse(origin).map_err(|_| misconfigured(format!("`{origin}` isn't a URL.")))?;
                let local = url
                    .host_str()
                    .is_some_and(|host| host == "localhost" || host.ends_with(".localhost"));
                if !(url.scheme() == "https" || url.scheme() == "http" && local) {
                    return Err(misconfigured(format!(
                        "`{origin}` must be HTTPS or localhost: browsers only offer passkeys there."
                    )));
                }
                let on_domain = url.domain().is_some_and(|host| {
                    host == rp_id
                        || host
                            .strip_suffix(rp_id.as_str())
                            .is_some_and(|rest| rest.ends_with('.'))
                });
                if !on_domain {
                    return Err(misconfigured(format!("`{origin}` isn't on the domain `{rp_id}`.")));
                }
                Ok(url)
            })
            .collect()
    }
}

fn misconfigured(message: impl Into<String>) -> laravel::Error {
    laravel::Error::new(
        laravel::http::StatusCode::INTERNAL_SERVER_ERROR,
        std::io::Error::other(message.into()),
    )
}

pub(crate) fn config() -> PasskeysConfig {
    laravel::config().section::<PasskeysConfig>().clone()
}

type AuthorizeLoginFn<U> = dyn Fn(&Request, &U, &Passkey) -> laravel::Result<bool> + Send + Sync;

pub(crate) struct AuthorizeLogin<U>(Option<Arc<AuthorizeLoginFn<U>>>);

/// Registers the `passkeys` table, the routes and the config for the user model `U`.
///
/// | Method | Path | Middleware |
/// | --- | --- | --- |
/// | `GET` | `/passkeys/login/options` | guest, throttle |
/// | `POST` | `/passkeys/login` | guest, throttle |
/// | `GET` | `/passkeys/confirm/options` | auth, throttle |
/// | `POST` | `/passkeys/confirm` | auth, throttle |
/// | `GET` | `/user/passkeys` | auth |
/// | `GET` | `/user/passkeys/options` | auth, password confirmation, throttle |
/// | `POST` | `/user/passkeys` | auth, password confirmation, throttle |
/// | `DELETE` | `/user/passkeys/{passkey}` | auth, password confirmation |
pub struct PasskeysServiceProvider<U> {
    management_middleware: MiddlewareGroup,
    routes: bool,
    migrations: bool,
    authorize_login: Option<Arc<AuthorizeLoginFn<U>>>,
    user: PhantomData<fn() -> U>,
}

impl<U> std::fmt::Debug for PasskeysServiceProvider<U> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasskeysServiceProvider")
            .field("routes", &self.routes)
            .field("migrations", &self.migrations)
            .field("authorize_login", &self.authorize_login.is_some())
            .finish_non_exhaustive()
    }
}

impl<U> Default for PasskeysServiceProvider<U> {
    fn default() -> Self {
        Self {
            management_middleware: MiddlewareGroup::new().with(RequirePassword),
            routes: true,
            migrations: true,
            authorize_login: None,
            user: PhantomData,
        }
    }
}

impl<U> PasskeysServiceProvider<U> {
    /// The provider, with every route and the migration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the middleware of the routes that add and remove passkeys, [`RequirePassword`] by
    /// default, as `passkeys.management_middleware`. An empty group removes it.
    #[must_use]
    pub fn management_middleware(mut self, middleware: MiddlewareGroup) -> Self {
        self.management_middleware = middleware;
        self
    }

    /// Registers no routes, so you can mount the handlers in [`http`] yourself, as
    /// `Passkeys::ignoreRoutes()`.
    #[must_use]
    pub fn ignore_routes(mut self) -> Self {
        self.routes = false;
        self
    }

    /// Skips the migration, for an application that creates the `passkeys` table itself.
    #[must_use]
    pub fn ignore_migrations(mut self) -> Self {
        self.migrations = false;
        self
    }

    /// Decides whether a user whose passkey checked out may log in, as
    /// `Passkeys::authorizeLoginUsing()`. `Ok(false)` refuses the login with "Unable to sign in
    /// with this account."
    #[must_use]
    pub fn authorize_login_using(
        mut self,
        authorize: impl Fn(&Request, &U, &Passkey) -> laravel::Result<bool> + Send + Sync + 'static,
    ) -> Self {
        self.authorize_login = Some(Arc::new(authorize));
        self
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");

impl<U: PasskeyUser> ServiceProvider for PasskeysServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(AuthorizeLogin(self.authorize_login.clone()));

        if self.migrations {
            app.migrations().add(migrations());
        }

        if !self.routes {
            return;
        }

        let max = app.config().section::<PasskeysConfig>().throttle;
        let throttle = if max == 0 {
            MiddlewareGroup::new()
        } else {
            MiddlewareGroup::new().with(Throttle::per_minute(max).bucket("passkeys"))
        };
        let management = self.management_middleware.clone();
        app.routing().web(move |route| {
            route
                .get("/passkeys/login/options", http::login_options::<U>)
                .middleware(RedirectIfAuthenticated)
                .middleware(throttle.clone());
            route
                .post("/passkeys/login", http::login::<U>)
                .middleware(RedirectIfAuthenticated)
                .middleware(throttle.clone());

            route.middleware(Authenticate).group(|route| {
                route
                    .get("/passkeys/confirm/options", http::confirm_options::<U>)
                    .middleware(throttle.clone());
                route
                    .post("/passkeys/confirm", http::confirm::<U>)
                    .middleware(throttle.clone());
                route.get("/user/passkeys", http::index::<U>);
                route
                    .get("/user/passkeys/options", http::registration_options::<U>)
                    .middleware(management.clone())
                    .middleware(throttle.clone());
                route
                    .post("/user/passkeys", http::store::<U>)
                    .middleware(management.clone())
                    .middleware(throttle.clone());
                route
                    .delete("/user/passkeys/{passkey}", http::destroy::<U>)
                    .middleware(management.clone());
            });
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        config.section::<PasskeysConfig>().origins(&config.app.url)?;

        Ok(())
    }
}
