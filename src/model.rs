use std::collections::HashMap;
use std::sync::LazyLock;

use laravel::model::model;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
        self.credential
            .get("aaguid")
            .and_then(Value::as_str)
            .filter(|aaguid| *aaguid != Aaguids::UNKNOWN)
    }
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

impl From<&Passkey> for PasskeyView {
    fn from(passkey: &Passkey) -> Self {
        Self {
            id: passkey.id,
            name: passkey.name.clone(),
            authenticator: passkey.authenticator(),
            authenticator_icon_light: passkey.authenticator_icon_light(),
            authenticator_icon_dark: passkey.authenticator_icon_dark(),
            last_used_at: passkey.last_used_at,
            created_at: passkey.created_at,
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
