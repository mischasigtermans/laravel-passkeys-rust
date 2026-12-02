//! Passkey login for [Laravel for Rust](https://laravel.com/rust): no password, and no username.
//!
//! A user adds a passkey once, while logged in, and from then on logs in with Face ID, Touch ID,
//! Windows Hello or a phone. The phone or password manager remembers who the passkey belongs to,
//! so the login page needs no email field.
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
use laravel::http::IntoMiddleware;
use laravel::http::MiddlewareGroup;
use laravel::http::middleware::Throttle;
use webauthn_rs::prelude::Url;
use webauthn_rs::{Webauthn, WebauthnBuilder};

pub use crate::model::Passkey;
pub use crate::routes::{PasskeyView, destroy, index, login, login_options, register, register_options, script};

/// The user model that passkeys belong to.
///
/// `passkey_name` is what the passkey manager lists the passkey under, such as an email address.
/// `find_for_passkey` loads the user a passkey logged in, usually `User::find(id).await`.
pub trait PasskeyUser: Authenticatable {
    /// The name the passkey is saved under, such as the user's email address.
    fn passkey_name(&self) -> String;

    /// The name the passkey manager shows, such as the user's full name. Defaults to
    /// [`passkey_name`](Self::passkey_name).
    fn passkey_display_name(&self) -> String {
        self.passkey_name()
    }

    /// Loads the user with this ID, or `None` when it no longer exists.
    fn find_for_passkey(id: Self::Id) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;
}

/// The passkeys config, read from `PASSKEYS_*` variables.
///
/// The relying party is the site passkeys belong to. A passkey made for `example.com` works on
/// `example.com` and its subdomains only, so set `PASSKEYS_RP_ID` before your first user adds one:
/// changing it later leaves every existing passkey unusable.
#[derive(Clone, Debug, PartialEq, Eq, Section)]
pub struct PasskeysConfig {
    /// The domain passkeys belong to, such as `example.com`. `None` uses the host of `APP_URL`.
    #[env("PASSKEYS_RP_ID")]
    pub rp_id: Option<String>,
    /// The site name the passkey prompt shows. `None` uses `APP_NAME`.
    #[env("PASSKEYS_RP_NAME")]
    pub rp_name: Option<String>,
    /// The origins allowed to use passkeys, such as `https://example.com`. Empty uses `APP_URL`.
    #[env("PASSKEYS_ORIGINS", separator = ",")]
    pub origins: Vec<String>,
    /// Seconds the browser and the server wait for a passkey, from 30 to 600.
    #[env("PASSKEYS_TIMEOUT", default = 300)]
    pub timeout: u64,
    /// Where a login without an intended URL goes.
    #[env("PASSKEYS_REDIRECT", default = "/")]
    pub redirect: String,
}

impl PasskeysConfig {
    /// The relying party this config describes, with the application's URL and name filling in
    /// what isn't set.
    ///
    /// # Errors
    ///
    /// Fails when the timeout is outside 30 to 600 seconds, the domain or an origin isn't valid,
    /// an origin isn't HTTPS or `http://localhost`, or an origin's host isn't the domain or one
    /// of its subdomains.
    pub fn webauthn(&self, app_url: &str, app_name: &str) -> Result<Webauthn, Error> {
        if !(30..=600).contains(&self.timeout) {
            return Err(Error::InvalidConfig(
                "PASSKEYS_TIMEOUT must be 30 to 600 seconds".into(),
            ));
        }

        let origins: Vec<Url> = if self.origins.is_empty() {
            vec![app_url.to_string()]
        } else {
            self.origins.clone()
        }
        .iter()
        .map(|origin| Url::parse(origin.trim()).map_err(|_| Error::InvalidConfig(format!("`{origin}` isn't a URL"))))
        .collect::<Result<_, _>>()?;
        let rp_id = match &self.rp_id {
            Some(rp_id) => rp_id.trim().to_string(),
            None => origins[0]
                .host_str()
                .ok_or_else(|| Error::InvalidConfig("APP_URL has no host to use as PASSKEYS_RP_ID".into()))?
                .to_string(),
        };

        for origin in &origins {
            let local = matches!(origin.host_str(), Some(host) if host == "localhost" || host.ends_with(".localhost"));
            if !(origin.scheme() == "https" || origin.scheme() == "http" && local) {
                return Err(Error::InvalidConfig(format!(
                    "`{origin}` must be HTTPS or localhost: browsers only offer passkeys there"
                )));
            }
            // The host must be the domain or one of its subdomains, so `notexample.com` isn't on
            // `example.com`.
            let on_domain = origin.domain().is_some_and(|host| {
                host == rp_id
                    || host
                        .strip_suffix(rp_id.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            });
            if !on_domain {
                return Err(Error::InvalidConfig(format!(
                    "`{origin}` isn't on the domain `{rp_id}`"
                )));
            }
        }

        let rp_name = self.rp_name.as_deref().unwrap_or(app_name);
        let mut builder = WebauthnBuilder::new(&rp_id, &origins[0])
            .map_err(|_| Error::InvalidConfig(format!("`{}` isn't on the domain `{rp_id}`", origins[0])))?
            .rp_name(if rp_name.is_empty() { &rp_id } else { rp_name })
            .timeout(Duration::from_secs(self.timeout));
        for origin in &origins[1..] {
            builder = builder.append_allowed_origin(origin);
        }

        builder
            .build()
            .map_err(|_| Error::InvalidConfig(format!("the domain `{rp_id}` isn't valid")))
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

/// Dispatched after a user adds a passkey, for example to email them about it.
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
/// The routes go under `/passkeys` or the [`prefix`](Self::prefix) you give. The script runs
/// without middleware, so it sets no cookies and caches can share it. The rest go in the `web`
/// group:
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
/// The routes for users only need a logged-in session, so anyone holding that session can add a
/// passkey and keep the account. Require a recently confirmed password, or another check, with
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

    /// Runs `middleware` before the routes that add, list and remove a user's passkeys. Call it
    /// again to add more.
    ///
    /// Use it to ask for a recently confirmed password or another reauthentication, so a stolen
    /// session can't add a passkey of its own.
    #[must_use]
    pub fn middleware(mut self, middleware: impl IntoMiddleware) -> Self {
        self.middleware = self.middleware.with(middleware);
        self
    }

    /// Registers no routes, only the table and the config, for an application that mounts the
    /// handlers itself.
    #[must_use]
    pub fn without_routes(mut self) -> Self {
        self.routes = false;
        self
    }
}

impl<U: PasskeyUser> ServiceProvider for PasskeysServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(laravel::db::migrations!("database/migrations"));

        if !self.routes {
            return;
        }

        // The script sets no session or CSRF cookie, so shared caches may keep it.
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

    /// Stops the application from starting with a config passkeys can't work with.
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        config
            .section::<PasskeysConfig>()
            .webauthn(&config.app.url, &config.app.name)?;

        Ok(())
    }
}

/// The relying party for the running application.
pub(crate) fn webauthn() -> laravel::Result<Webauthn> {
    let config = laravel::config();
    let passkeys = config
        .get::<PasskeysConfig>()
        .cloned()
        .unwrap_or_else(|| PasskeysConfig {
            rp_id: None,
            rp_name: None,
            origins: Vec::new(),
            timeout: 300,
            redirect: "/".into(),
        });

    Ok(passkeys.webauthn(&config.app.url, &config.app.name)?)
}

/// The passkeys config of the running application.
pub(crate) fn config() -> PasskeysConfig {
    laravel::config()
        .get::<PasskeysConfig>()
        .cloned()
        .unwrap_or_else(|| PasskeysConfig {
            rp_id: None,
            rp_name: None,
            origins: Vec::new(),
            timeout: 300,
            redirect: "/".into(),
        })
}
