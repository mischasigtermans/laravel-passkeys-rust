use std::collections::HashMap;
use std::sync::LazyLock;

use laravel::model::{Column, Model, model};
use laravel::routing::RouteModel;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The model passkeys are stored as, as `Passkeys::usePasskeyModel()` sets it: [`Passkey`], or
/// your own `#[model]` with its columns, for hooks, extra columns, another table or connection, or
/// another route key. Name it in [`PasskeyUser<P>`](crate::PasskeyUser) and
/// [`PasskeysServiceProvider<U, P>`](crate::PasskeysServiceProvider). The package's migration
/// only creates the `passkeys` columns, so add a migration for extra ones such as `team_id`.
///
/// ```no_run
/// use laravel::model::{Column, model};
/// use laravel::time::Timestamp;
/// use laravel_passkeys::PasskeyModel;
///
/// #[model(table = "passkeys")]
/// pub struct TeamPasskey {
///     pub id: i64,
///     pub user_id: i64,
///     pub team_id: Option<i64>,
///     pub name: String,
///     pub credential_id: String,
///     #[serde(skip)]
///     pub credential: serde_json::Value,
///     pub last_used_at: Option<Timestamp>,
///     pub created_at: Timestamp,
///     pub updated_at: Timestamp,
/// }
///
/// impl PasskeyModel for TeamPasskey {
///     const USER_ID: Column<Self, i64> = Self::user_id;
///     const NAME: Column<Self, String> = Self::name;
///     const CREDENTIAL_ID: Column<Self, String> = Self::credential_id;
///     const CREDENTIAL: Column<Self, serde_json::Value> = Self::credential;
///     const LAST_USED_AT: Column<Self, Option<Timestamp>> = Self::last_used_at;
///     const CREATED_AT: Column<Self, Timestamp> = Self::created_at;
///     const UPDATED_AT: Column<Self, Timestamp> = Self::updated_at;
/// }
/// ```
pub trait PasskeyModel: Model<Key = i64> + RouteModel {
    /// The owner's key.
    const USER_ID: Column<Self, i64>;
    /// The name the user gave it.
    const NAME: Column<Self, String>;
    /// The credential ID, base64url without padding.
    const CREDENTIAL_ID: Column<Self, String>;
    /// The WebAuthn credential record, in PHP's JSON form.
    const CREDENTIAL: Column<Self, Value>;
    /// When it last verified.
    const LAST_USED_AT: Column<Self, Option<Timestamp>>;
    /// When it was registered.
    const CREATED_AT: Column<Self, Timestamp>;
    /// When it last changed.
    const UPDATED_AT: Column<Self, Timestamp>;
}

impl PasskeyModel for Passkey {
    const USER_ID: Column<Self, i64> = Self::user_id;
    const NAME: Column<Self, String> = Self::name;
    const CREDENTIAL_ID: Column<Self, String> = Self::credential_id;
    const CREDENTIAL: Column<Self, Value> = Self::credential;
    const LAST_USED_AT: Column<Self, Option<Timestamp>> = Self::last_used_at;
    const CREATED_AT: Column<Self, Timestamp> = Self::created_at;
    const UPDATED_AT: Column<Self, Timestamp> = Self::updated_at;
}

/// A passkey a user registered: a row of PHP's `passkeys` table. The private key never leaves the
/// user's device.
#[model]
pub struct Passkey {
    /// The row ID.
    pub id: i64,
    /// The owner's key.
    pub user_id: i64,
    /// The name the user gave it, such as `MacBook`.
    pub name: String,
    /// The credential ID, base64url without padding.
    pub credential_id: String,
    /// The WebAuthn credential record, in PHP's JSON form.
    #[serde(skip)]
    pub credential: Value,
    /// When it last verified.
    pub last_used_at: Option<Timestamp>,
    /// When it was registered.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
}

impl Passkey {
    /// The authenticator that made it, such as `iCloud Keychain`, from its AAGUID.
    #[must_use]
    pub fn authenticator(&self) -> Option<&'static str> {
        Aaguids::label_for(self.aaguid()?)
    }

    /// The authenticator's icon for light backgrounds, as a `data:` URL.
    #[must_use]
    pub fn authenticator_icon_light(&self) -> Option<&'static str> {
        Aaguids::icon_for(self.aaguid()?, Theme::Light)
    }

    /// The authenticator's icon for dark backgrounds, as a `data:` URL.
    #[must_use]
    pub fn authenticator_icon_dark(&self) -> Option<&'static str> {
        Aaguids::icon_for(self.aaguid()?, Theme::Dark)
    }

    fn aaguid(&self) -> Option<&str> {
        aaguid(&self.credential)
    }
}

fn aaguid(credential: &Value) -> Option<&str> {
    credential
        .get("aaguid")
        .and_then(Value::as_str)
        .filter(|aaguid| *aaguid != Aaguids::UNKNOWN)
}

/// A passkey as `GET /user/passkeys` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PasskeyView {
    /// The row ID, for removing it.
    pub id: i64,
    /// The name the user gave it.
    pub name: String,
    /// The authenticator that made it, such as `iCloud Keychain`.
    pub authenticator: Option<&'static str>,
    /// The authenticator's icon for light backgrounds.
    pub authenticator_icon_light: Option<&'static str>,
    /// The authenticator's icon for dark backgrounds.
    pub authenticator_icon_dark: Option<&'static str>,
    /// When it last verified.
    pub last_used_at: Option<Timestamp>,
    /// When it was registered.
    pub created_at: Timestamp,
}

impl<P: PasskeyModel> From<&P> for PasskeyView {
    fn from(passkey: &P) -> Self {
        let aaguid = aaguid(P::CREDENTIAL.get(passkey));
        Self {
            id: *P::META.key.get(passkey),
            name: P::NAME.get(passkey).clone(),
            authenticator: aaguid.and_then(Aaguids::label_for),
            authenticator_icon_light: aaguid.and_then(|aaguid| Aaguids::icon_for(aaguid, Theme::Light)),
            authenticator_icon_dark: aaguid.and_then(|aaguid| Aaguids::icon_for(aaguid, Theme::Dark)),
            last_used_at: *P::LAST_USED_AT.get(passkey),
            created_at: *P::CREATED_AT.get(passkey),
        }
    }
}

/// The light or dark variant of an authenticator icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    /// For light backgrounds.
    Light,
    /// For dark backgrounds.
    Dark,
}

#[derive(Deserialize)]
struct Icons {
    light: String,
    dark: String,
}

static LABELS: LazyLock<HashMap<String, String>> =
    LazyLock::new(|| serde_json::from_str(include_str!("../resources/aaguids.json")).unwrap_or_default());
static ICONS: LazyLock<HashMap<String, Icons>> =
    LazyLock::new(|| serde_json::from_str(include_str!("../resources/aaguid-icons.json")).unwrap_or_default());

/// The authenticator names and icons `laravel/passkeys` ships, by AAGUID.
#[derive(Debug)]
pub struct Aaguids;

impl Aaguids {
    /// The AAGUID of an authenticator that doesn't say what it is.
    pub const UNKNOWN: &'static str = "00000000-0000-0000-0000-000000000000";

    /// The authenticator's name.
    #[must_use]
    pub fn label_for(aaguid: &str) -> Option<&'static str> {
        LABELS.get(aaguid).map(String::as_str)
    }

    /// The authenticator's icon, as a `data:` URL.
    #[must_use]
    pub fn icon_for(aaguid: &str, theme: Theme) -> Option<&'static str> {
        let icons = ICONS.get(aaguid)?;
        Some(match theme {
            Theme::Light => &icons.light,
            Theme::Dark => &icons.dark,
        })
    }
}
