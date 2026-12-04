//! Passkey login for [Laravel for Rust](https://laravel.com/rust), without a password or a username.
//!
//! Add the provider for your user model, run `migrate`, and include `/passkeys/passkeys.js`:
//!
//! ```no_run
//! # #[derive(Clone)] pub struct User { pub id: i64, pub email: String }
//! # impl laravel::auth::Authenticatable for User {
//! #     type Id = i64;
//! #     fn auth_id(&self) -> i64 { self.id }
//! #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
//! #     fn remember_token(&self) -> Option<&str> { None }
//! # }
//! use laravel_passkeys::{PasskeyUser, PasskeysServiceProvider};
//!
//! impl PasskeyUser for User {
//!     fn passkey_name(&self) -> String {
//!         self.email.clone()
//!     }
//!
//!     async fn find_for_passkey(id: i64) -> laravel::Result<Option<Self>> {
//!         # let _ = id; Ok(None)
//!         // User::find(id).await
//!     }
//! }
//!
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(PasskeysServiceProvider::<User>::new());
//! });
//! ```

mod ceremony;
mod model;
mod routes;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use std::future::Future;
use std::marker::PhantomData;
use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::config::{Config, Env, Section};
use laravel::container::{Container, Registrar};
use laravel::event::Event;
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::Throttle;
use laravel::http::{IntoMiddleware, MiddlewareGroup};
use webauthn_rs::prelude::Url;
use webauthn_rs::{Webauthn, WebauthnBuilder};

pub use crate::model::Passkey;
pub use crate::routes::{PasskeyView, destroy, index, login, login_options, register, register_options, script};

/// The user model that passkeys belong to.
pub trait PasskeyUser: Authenticatable {
    /// The name the passkey is saved under, such as the user's email address.
    fn passkey_name(&self) -> String;

    /// The name the passkey manager shows. Defaults to [`passkey_name`](Self::passkey_name).
    fn passkey_display_name(&self) -> String {
        self.passkey_name()
    }

    /// Loads the user with this ID, usually `User::find(id).await`.
    fn find_for_passkey(id: Self::Id) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;
}

/// The passkeys config, read from `PASSKEYS_*` variables.
#[derive(Clone, Debug, PartialEq, Eq, Section)]
pub struct PasskeysConfig {
    /// The domain passkeys belong to, such as `example.com`. `None` uses the host of `APP_URL`.
    /// Changing it leaves every existing passkey unusable.
    #[env("PASSKEYS_RP_ID")]
    pub rp_id: Option<String>,
    /// The site name the passkey prompt shows. `None` uses `APP_NAME`.
    #[env("PASSKEYS_RP_NAME")]
    pub rp_name: Option<String>,
    /// The origins allowed to use passkeys. Empty uses `APP_URL`.
    #[env("PASSKEYS_ORIGINS", separator = ",")]
    pub origins: Vec<String>,
    /// Seconds to wait for a passkey, from 30 to 600.
    #[env("PASSKEYS_TIMEOUT", default = 300)]
    pub timeout: u64,
    /// Where a login without an intended URL goes.
    #[env("PASSKEYS_REDIRECT", default = "/")]
    pub redirect: String,
}

impl PasskeysConfig {
    /// The relying party this config describes, with `APP_URL` and `APP_NAME` filling the gaps.
    ///
    /// # Errors
    ///
    /// Fails when the timeout is outside 30 to 600 seconds, or an origin isn't HTTPS or
    /// `http://localhost`, or isn't on the domain.
    pub fn webauthn(&self, app_url: &str, app_name: &str) -> Result<Webauthn, Error> {
        if !(30..=600).contains(&self.timeout) {
            return Err(Error::InvalidConfig(
                "PASSKEYS_TIMEOUT must be 30 to 600 seconds".into(),
            ));
        }

        let origins = self.origins(app_url)?;
        let rp_id = match &self.rp_id {
            Some(rp_id) => rp_id.trim(),
            None => origins[0]
                .host_str()
                .ok_or_else(|| Error::InvalidConfig("APP_URL has no host to use as PASSKEYS_RP_ID".into()))?,
        };

        for origin in &origins {
            let local = origin
                .host_str()
                .is_some_and(|host| host == "localhost" || host.ends_with(".localhost"));
            if !(origin.scheme() == "https" || origin.scheme() == "http" && local) {
                return Err(Error::InvalidConfig(format!(
                    "`{origin}` must be HTTPS or localhost: browsers only offer passkeys there"
                )));
            }
            let on_domain = origin
                .domain()
                .is_some_and(|host| host == rp_id || host.strip_suffix(rp_id).is_some_and(|rest| rest.ends_with('.')));
            if !on_domain {
                return Err(Error::InvalidConfig(format!(
                    "`{origin}` isn't on the domain `{rp_id}`"
                )));
            }
        }

        let rp_name = self.rp_name.as_deref().unwrap_or(app_name);
        let mut builder = WebauthnBuilder::new(rp_id, &origins[0])
            .map_err(|_| Error::InvalidConfig(format!("`{}` isn't on the domain `{rp_id}`", origins[0])))?
            .rp_name(if rp_name.is_empty() { rp_id } else { rp_name })
            .timeout(Duration::from_secs(self.timeout));
        for origin in &origins[1..] {
            builder = builder.append_allowed_origin(origin);
        }

        builder
            .build()
            .map_err(|_| Error::InvalidConfig(format!("the domain `{rp_id}` isn't valid")))
    }

    fn origins(&self, app_url: &str) -> Result<Vec<Url>, Error> {
        let origins = if self.origins.is_empty() {
            &vec![app_url.to_string()]
        } else {
            &self.origins
        };

        origins
            .iter()
            .map(|origin| {
                Url::parse(origin.trim()).map_err(|_| Error::InvalidConfig(format!("`{origin}` isn't a URL")))
            })
            .collect()
    }
}

/// Why passkeys can't start.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The config can't make passkeys work, with the reason.
    #[error("the passkeys config is invalid: {0}")]
    InvalidConfig(String),
}

/// Dispatched after a user adds a passkey.
#[derive(Clone, Debug, Event)]
pub struct PasskeyRegistered {
    /// The new passkey's row ID.
    pub passkey_id: i64,
    /// The user's ID, as the `passkeys` table stores it.
    pub user_id: String,
}

/// Dispatched after a passkey logs a user in.
#[derive(Clone, Debug, Event)]
pub struct PasskeyUsed {
    /// The passkey's row ID.
    pub passkey_id: i64,
    /// The user's ID, as the `passkeys` table stores it.
    pub user_id: String,
}

/// Registers the passkeys routes, migration and config for the user model `U`.
///
/// The routes go under `/passkeys`, or the [`prefix`](Self::prefix) you give:
///
/// | Route | Who | What |
/// | --- | --- | --- |
/// | `GET /passkeys/passkeys.js` | anyone | the browser script |
/// | `POST /passkeys/login/options` | anyone | a login challenge |
/// | `POST /passkeys/login` | anyone | logs in with a passkey |
/// | `POST /passkeys/register/options` | users | a challenge for a new passkey |
/// | `POST /passkeys` | users | saves a new passkey |
/// | `GET /passkeys` | users | the user's passkeys |
/// | `DELETE /passkeys/{passkey}` | users | removes one of the user's passkeys |
///
/// The routes for users only need a logged-in session. Require a recent password confirmation with
/// [`middleware`](Self::middleware).
pub struct PasskeysServiceProvider<U> {
    prefix: String,
    middleware: MiddlewareGroup,
    routes: bool,
    user: PhantomData<fn() -> U>,
}

impl<U> std::fmt::Debug for PasskeysServiceProvider<U> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasskeysServiceProvider")
            .field("prefix", &self.prefix)
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

impl<U> Default for PasskeysServiceProvider<U> {
    fn default() -> Self {
        Self {
            prefix: "/passkeys".into(),
            middleware: MiddlewareGroup::new(),
            routes: true,
            user: PhantomData,
        }
    }
}

impl<U> PasskeysServiceProvider<U> {
    /// The provider, with the routes under `/passkeys`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Puts the routes under another path, such as `/auth/passkeys`.
    #[must_use]
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = format!("/{}", prefix.into().trim_matches('/'));
        self
    }

    /// Runs `middleware` before the routes that add, list and remove a user's passkeys, such as a
    /// password confirmation, so a stolen session can't add a passkey of its own.
    #[must_use]
    pub fn middleware(mut self, middleware: impl IntoMiddleware) -> Self {
        self.middleware = self.middleware.with(middleware);
        self
    }

    /// Registers only the table and the config, for an application that mounts the handlers itself.
    #[must_use]
    pub fn without_routes(mut self) -> Self {
        self.routes = false;
        self
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");

impl<U: PasskeyUser> ServiceProvider for PasskeysServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());

        if !self.routes {
            return;
        }

        // Outside the `web` group, so the script sets no cookies and shared caches may keep it.
        let prefix = self.prefix.clone();
        app.routing().routes(move |route| {
            route.prefix(&prefix).group(|route| {
                route.get("/passkeys.js", script);
            });
        });

        let prefix = self.prefix.clone();
        let middleware = self.middleware.clone();
        app.routing().web(move |route| {
            route.prefix(&prefix).group(|route| {
                route
                    .post("/login/options", login_options)
                    .middleware(Throttle::per_minute(30).bucket("passkeys.login-options"));
                route
                    .post("/login", login::<U>)
                    .middleware(Throttle::per_minute(30).bucket("passkeys.login"));
                route.middleware(middleware).group(|route| {
                    route
                        .post("/register/options", register_options::<U>)
                        .middleware(Throttle::per_minute(30).bucket("passkeys.register"));
                    route.post("/", register::<U>);
                    route.get("/", index::<U>);
                    route.delete("/{passkey}", destroy::<U>);
                });
            });
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        config
            .section::<PasskeysConfig>()
            .webauthn(&config.app.url, &config.app.name)?;

        Ok(())
    }
}

pub(crate) fn config() -> PasskeysConfig {
    laravel::config().section::<PasskeysConfig>().clone()
}

pub(crate) fn webauthn() -> laravel::Result<Webauthn> {
    let app = &laravel::config().app;

    Ok(config().webauthn(&app.url, &app.name)?)
}

pub(crate) fn origins() -> Vec<Url> {
    config().origins(&laravel::config().app.url).unwrap_or_default()
}
