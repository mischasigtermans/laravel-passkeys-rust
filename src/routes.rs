//! The handlers the provider registers. They're public so apps can link to them with `route!`
//! and mount them under routes of their own.

use laravel::auth::{Auth, Authenticated};
use laravel::http::{IntoResponse, Json, NoContent};
use laravel::model::create;
use laravel::routing::Params;
use laravel::session::Session;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey as Credential, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid,
};

use crate::model::{Passkey, id_text, owner_id, sha256_hex};
use crate::{PasskeyRegistered, PasskeyUsed, PasskeyUser, ceremony};

/// The one message every failed passkey login gets, so a failure says nothing about which
/// passkeys or users exist.
const LOGIN_FAILED: &str = "This passkey can't log you in.";

/// A passkey as the user's list shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PasskeyView {
    /// The row ID, for removing it.
    pub id: i64,
    /// The name the user gave it.
    pub name: String,
    /// When it was added.
    pub created_at: Timestamp,
    /// When it last logged the user in.
    pub last_used_at: Option<Timestamp>,
}

impl From<Passkey> for PasskeyView {
    fn from(passkey: Passkey) -> Self {
        Self {
            id: passkey.id,
            name: passkey.name,
            created_at: passkey.created_at,
            last_used_at: passkey.last_used_at,
        }
    }
}

/// What the browser sends to start a login.
#[laravel::input]
#[derive(Debug, Default)]
pub struct LoginOptions {
    /// Offer passkeys in the username field's autofill instead of a prompt.
    #[serde(default)]
    pub autofill: bool,
}

/// What the browser sends to log in.
#[laravel::input]
#[derive(Debug)]
pub struct Login {
    /// The passkey's answer, as `credential.toJSON()` gives it.
    pub credential: Value,
    /// Keep the user logged in after the browser closes.
    #[serde(default)]
    pub remember: bool,
}

/// What the browser sends to save a passkey.
#[laravel::input]
#[derive(Debug)]
pub struct Registration {
    /// The new passkey, as `credential.toJSON()` gives it.
    pub credential: Value,
    /// The name to list it under, such as `iPhone`.
    #[serde(default)]
    pub name: Option<String>,
}

/// The longest passkey ID WebAuthn allows, in bytes.
const MAX_CREDENTIAL_ID: usize = 1023;

#[derive(Serialize, Deserialize)]
struct PendingRegistration {
    state: PasskeyRegistration,
    handle: Uuid,
    user_key: String,
}

/// `GET /passkeys/passkeys.js`: the browser script with `Passkeys.login()` and
/// `Passkeys.register()`.
pub async fn script() -> impl IntoResponse {
    (
        [
            ("content-type", "text/javascript; charset=utf-8"),
            ("cache-control", "public, max-age=3600"),
        ],
        include_str!("../resources/passkeys.js"),
    )
}

/// `POST /passkeys/login/options`: a login challenge any passkey for this site can answer.
///
/// # Errors
///
/// Fails when the config is invalid or the cache can't store the challenge.
pub async fn login_options(session: Session, Json(options): Json<LoginOptions>) -> laravel::Result<Json<Value>> {
    let (challenge, state) = crate::webauthn()?.start_discoverable_authentication()?;
    let mut challenge = serde_json::to_value(challenge)?;
    ceremony::start(&session, "login", &challenge_of(&challenge)?, &state).await?;

    if !options.autofill {
        // A button opens the passkey prompt; only autofill waits in the username field.
        challenge.as_object_mut().map(|challenge| challenge.remove("mediation"));
    }

    Ok(Json(challenge))
}

/// `POST /passkeys/login`: checks the passkey's answer and logs its owner in.
///
/// # Errors
///
/// Fails with a 422 when the passkey can't log anyone in, whatever the reason.
pub async fn login<U: PasskeyUser>(
    auth: Auth<U>,
    session: Session,
    Json(input): Json<Login>,
) -> laravel::Result<Json<Value>> {
    let failed = || laravel::abort_with(422, LOGIN_FAILED);
    let Ok(answer) = serde_json::from_value::<PublicKeyCredential>(input.credential) else {
        return Err(failed());
    };
    let Some(state) =
        ceremony::finish::<DiscoverableAuthentication>(&session, "login", &answer.response.client_data_json).await?
    else {
        return Err(failed());
    };
    // A page on another site that embeds this one in a frame can't log in with it.
    if cross_origin(&answer.response.client_data_json) {
        return Err(failed());
    }
    let webauthn = crate::webauthn()?;
    let Ok((handle, credential_id)) = webauthn.identify_discoverable_authentication(&answer) else {
        return Err(failed());
    };
    let Some(passkey) = Passkey::query()
        .filter(Passkey::credential_hash.eq(sha256_hex(credential_id)))
        .first()
        .await?
    else {
        return Err(failed());
    };
    // The handle the authenticator holds must be the one this passkey was made for.
    if passkey.user_handle != handle.to_string() {
        return Err(failed());
    }
    let Ok(mut credential) = serde_json::from_str::<Credential>(&passkey.credential) else {
        return Err(failed());
    };
    // Checks the challenge, the origin, the signature, user verification and the sign counter,
    // which refuses a passkey that looks cloned.
    let Ok(result) = webauthn.finish_discoverable_authentication_v2(&answer, state, &credential) else {
        return Err(failed());
    };
    let Some(user) = owner_id::<U::Id>(&passkey) else {
        return Err(failed());
    };
    let Some(user) = U::find_for_passkey(user).await? else {
        return Err(failed());
    };

    let mut stored = passkey.credential.clone();
    if credential.update_credential(&result) == Some(true) {
        stored = serde_json::to_string(&credential)?;
    }
    // Only the row as it was read: a passkey removed since, or one another login moved on since,
    // logs nobody in. MySQL counts matched rows here, not changed ones.
    let updated = Passkey::query()
        .filter(Passkey::id.eq(passkey.id))
        .filter(Passkey::credential.eq(passkey.credential.clone()))
        .update()
        .credential(stored)
        .last_used_at(Some(laravel::now()))
        .await?;
    if updated != 1 {
        return Err(failed());
    }

    auth.login(&user).remember(input.remember).await?;
    PasskeyUsed {
        passkey_id: passkey.id,
        user_id: passkey.user_id.clone(),
    }
    .dispatch()
    .await?;

    let redirect = session
        .pull::<String>("url.intended")
        .and_then(|intended| local_path(&intended))
        .or_else(|| local_path(&crate::config().redirect))
        .unwrap_or_else(|| "/".into());
    Ok(Json(json!({ "redirect": redirect })))
}

/// `POST /passkeys/register/options`: a challenge for a new passkey for the logged-in user.
///
/// The passkey is made discoverable, so it can log in without a username, and a device that
/// already holds one of the user's passkeys is told not to make another.
///
/// # Errors
///
/// Fails when the config is invalid or the cache can't store the challenge.
pub async fn register_options<U: PasskeyUser>(
    Authenticated(user): Authenticated<U>,
    session: Session,
) -> laravel::Result<Json<Value>> {
    let existing = owned_by(&user).await?;
    let handle = match existing.first() {
        Some(passkey) => Uuid::parse_str(&passkey.user_handle)?,
        None => random_handle()?,
    };
    let excluded = existing
        .iter()
        .filter_map(|passkey| serde_json::from_str::<Credential>(&passkey.credential).ok())
        .map(|credential| credential.cred_id().clone())
        .collect();

    let (challenge, state) = crate::webauthn()?.start_passkey_registration(
        handle,
        &user.passkey_name(),
        &user.passkey_display_name(),
        Some(excluded),
    )?;
    let mut challenge = serde_json::to_value(challenge)?;
    let pending = PendingRegistration {
        state,
        handle,
        user_key: Passkey::user_key_of(&user.auth_id())?,
    };
    ceremony::start(&session, "register", &challenge_of(&challenge)?, &pending).await?;

    if let Some(selection) = challenge
        .pointer_mut("/publicKey/authenticatorSelection")
        .and_then(Value::as_object_mut)
    {
        selection.insert("residentKey".into(), "required".into());
        selection.insert("requireResidentKey".into(), true.into());
    }

    Ok(Json(challenge))
}

/// `POST /passkeys`: saves the new passkey the browser made for the logged-in user.
///
/// # Errors
///
/// Fails with a 422 when there's no challenge to answer, the answer doesn't check out, or the
/// passkey is already saved.
pub async fn register<U: PasskeyUser>(
    Authenticated(user): Authenticated<U>,
    session: Session,
    Json(input): Json<Registration>,
) -> laravel::Result<Json<PasskeyView>> {
    let failed = || laravel::abort_with(422, "This passkey couldn't be added. Please try again.");
    let Ok(answer) = serde_json::from_value::<RegisterPublicKeyCredential>(input.credential) else {
        return Err(failed());
    };
    let Some(pending) =
        ceremony::finish::<PendingRegistration>(&session, "register", &answer.response.client_data_json).await?
    else {
        return Err(failed());
    };
    // The challenge was made for the user who asked for it, not whoever holds the session now.
    let user_key = Passkey::user_key_of(&user.auth_id())?;
    if pending.user_key != user_key {
        return Err(failed());
    }
    // A passkey the device didn't store can't log in without a username, so it's no use here.
    if answer.extensions.cred_props.as_ref().and_then(|props| props.rk) == Some(false) {
        return Err(failed());
    }
    let Ok(credential) = crate::webauthn()?.finish_passkey_registration(&answer, &pending.state) else {
        return Err(failed());
    };

    // WebAuthn caps passkey IDs at 1023 bytes; webauthn-rs lets longer ones through.
    if credential.cred_id().len() > MAX_CREDENTIAL_ID {
        return Err(failed());
    }
    let hash = sha256_hex(credential.cred_id());
    if Passkey::query()
        .filter(Passkey::credential_hash.eq(hash.clone()))
        .exists()
        .await?
    {
        return Err(failed());
    }

    let name = input
        .name
        .map(|name| name.trim().chars().take(100).collect::<String>())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "Passkey".into());
    let user_id = id_text(&user.auth_id())?;
    let passkey = create!(Passkey {
        user_key,
        user_id: user_id.clone(),
        user_handle: pending.handle.to_string(),
        credential_hash: hash,
        name,
        credential: serde_json::to_string(&credential)?,
        last_used_at: None::<Timestamp>,
    })
    .await?;

    PasskeyRegistered {
        passkey_id: passkey.id,
        user_id,
    }
    .dispatch()
    .await?;

    Ok(Json(passkey.into()))
}

/// `GET /passkeys`: the logged-in user's passkeys, oldest first.
///
/// # Errors
///
/// Fails when the database does.
pub async fn index<U: PasskeyUser>(Authenticated(user): Authenticated<U>) -> laravel::Result<Json<Vec<PasskeyView>>> {
    Ok(Json(
        owned_by(&user).await?.into_iter().map(PasskeyView::from).collect(),
    ))
}

/// `DELETE /passkeys/{passkey}`: removes one of the logged-in user's passkeys.
///
/// # Errors
///
/// Fails with a 404 when the user has no passkey with this ID.
pub async fn destroy<U: PasskeyUser>(
    Authenticated(user): Authenticated<U>,
    Params(id): Params<i64>,
) -> laravel::Result<NoContent> {
    let deleted = Passkey::query()
        .filter(Passkey::id.eq(id))
        .filter(Passkey::user_key.eq(Passkey::user_key_of(&user.auth_id())?))
        .delete()
        .await?;
    laravel::abort_if(deleted == 0, 404)?;

    Ok(NoContent)
}

async fn owned_by<U: PasskeyUser>(user: &U) -> laravel::Result<Vec<Passkey>> {
    Passkey::query()
        .filter(Passkey::user_key.eq(Passkey::user_key_of(&user.auth_id())?))
        .order_by(Passkey::id)
        .get()
        .await
}

/// The base64url challenge in options made for the browser.
fn challenge_of(options: &Value) -> laravel::Result<String> {
    options
        .pointer("/publicKey/challenge")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| laravel::abort_with(500, "the passkey options have no challenge"))
}

/// A random user handle: a passkey only carries this, never the user's ID or email.
fn random_handle() -> laravel::Result<Uuid> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)?;
    Ok(Uuid::from_bytes(bytes))
}

/// Whether the browser says the passkey was used in a frame from another site. The browser only
/// sends `crossOrigin` when it's known, so a missing value counts as `false`.
fn cross_origin(client_data_json: &[u8]) -> bool {
    serde_json::from_slice::<Value>(client_data_json)
        .ok()
        .and_then(|data| data.get("crossOrigin")?.as_bool())
        .unwrap_or(false)
}

/// `target` as a path on this site, such as `/dashboard?tab=keys#recovery`, or `None` when it
/// points anywhere else. A relative target is resolved against the first allowed origin, and the
/// result must be on an allowed origin, over HTTP or HTTPS.
fn local_path(target: &str) -> Option<String> {
    // Browsers drop tabs and newlines from URLs, so `/\t/evil.test` would go to `//evil.test`.
    if target.chars().any(|char| char.is_ascii_control()) {
        return None;
    }
    let config = crate::config();
    let origins: Vec<Url> = if config.origins.is_empty() {
        vec![laravel::config().app.url.clone()]
    } else {
        config.origins
    }
    .iter()
    .filter_map(|origin| Url::parse(origin.trim()).ok())
    .collect();

    let url = origins.first()?.join(target).ok()?;
    let allowed =
        matches!(url.scheme(), "http" | "https") && origins.iter().any(|origin| origin.origin() == url.origin());
    let mut path = url.path().to_string();
    // A path starting `//` is another site to a browser.
    if !allowed || path.starts_with("//") {
        return None;
    }
    if let Some(query) = url.query() {
        path = format!("{path}?{query}");
    }
    if let Some(fragment) = url.fragment() {
        path = format!("{path}#{fragment}");
    }
    Some(path)
}
