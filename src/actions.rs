//! The passkey actions of `laravel/passkeys`, as functions. The routes call them; call them
//! yourself to confirm a user with a passkey before a sensitive action:
//!
//! ```ignore
//! let options = actions::generate_verification_options(Some(&user)).await?;
//! // Send `options.to_browser()` to the browser and keep `options.to_json()?` in the session.
//! let passkey = actions::verify_passkey(&credential, &options, Some(&user)).await?;
//! ```

use laravel::db::{Values, col};
use laravel::model::{__delete, __query, CreateBuilder, UpdateBuilder};
use laravel::time::Timestamp;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, COSEAlgorithm, PublicKeyCredential, RegisterPublicKeyCredential,
    ResidentKeyRequirement, UserVerificationPolicy,
};

use crate::webauthn::{self, CredentialRecord, RegistrationOptions, VerificationOptions, encode};
use crate::{AuthenticatorSelection, PasskeyDeleted, PasskeyModel, PasskeyRegistered, PasskeyUser, PasskeyVerified};

pub(crate) const NOT_RECOGNIZED: &str = "Passkey not recognized. It may have been removed from your account.";
pub(crate) const UNABLE_TO_REGISTER: &str = "Unable to register passkey. Please try again.";
pub(crate) const UNABLE_TO_VERIFY: &str = "Unable to verify passkey. Please try again.";

/// A validation error on `credential`, as PHP's `InvalidPasskeyException`.
pub(crate) fn invalid(message: &str) -> laravel::Error {
    InvalidInput::new().with("credential", message).into()
}

/// The options for the user to register a passkey, as `GenerateRegistrationOptions`: the
/// provider's [`AuthenticatorSelection`] (by default a discoverable credential, user verification
/// required, any authenticator), ES256 or RS256, no attestation, and the user's passkeys excluded.
///
/// # Errors
///
/// Fails when the config is invalid or the database does.
pub async fn generate_registration_options<U: PasskeyUser<P>, P: PasskeyModel>(
    user: &U,
) -> laravel::Result<RegistrationOptions> {
    let relying_party = webauthn::relying_party(&crate::config())?;
    let selection = *laravel::resolve::<AuthenticatorSelection>().await?;
    let user_handle = user.passkey_user_handle();
    let excluded = user
        .passkeys()
        .await?
        .iter()
        .filter_map(|passkey| webauthn::decode(P::CREDENTIAL_ID.get(passkey)))
        .collect();

    let builder = relying_party
        .new_challenge_register_builder(
            user_handle.as_bytes(),
            &user.passkey_username(),
            &user.passkey_display_name(),
        )?
        .attestation(AttestationConveyancePreference::None)
        .user_verification_policy(selection.user_verification)
        .exclude_credentials(Some(excluded))
        .credential_algorithms(vec![COSEAlgorithm::ES256, COSEAlgorithm::RS256])
        .require_resident_key(selection.resident_key == ResidentKeyRequirement::Required)
        .authenticator_attachment(selection.authenticator_attachment);
    let (challenge, state) = relying_party.generate_challenge_register(builder)?;

    let mut browser = webauthn::browser_value(&challenge.public_key)?;
    // webauthn-rs only asks for `required` or `discouraged`.
    if selection.resident_key == ResidentKeyRequirement::Preferred {
        browser["authenticatorSelection"]["residentKey"] = json!("preferred");
    }

    Ok(RegistrationOptions {
        browser,
        state,
        user_handle: encode(user_handle.as_bytes()),
    })
}

/// Checks the browser's new credential and stores it for the user, as `StorePasskey`.
/// Dispatches [`PasskeyRegistered`].
///
/// # Errors
///
/// Fails with a validation error on `credential` when the credential doesn't check out or is
/// already registered.
pub async fn store_passkey<U: PasskeyUser<P>, P: PasskeyModel>(
    user: &U,
    name: &str,
    credential: &RegisterPublicKeyCredential,
    options: &RegistrationOptions,
) -> laravel::Result<P> {
    let credential_id = encode(&credential.raw_id);
    if __query::<P>()
        .filter(P::CREDENTIAL_ID.eq(credential_id.clone()))
        .exists()
        .await?
    {
        return Err(invalid("Unable to register this passkey."));
    }

    let relying_party = webauthn::relying_party(&crate::config())?;
    let record = relying_party
        .register_credential(credential, &options.state, None)
        .map_err(|_| invalid(UNABLE_TO_REGISTER))?;
    let (aaguid, public_key) =
        webauthn::attested(&credential.response.attestation_object).ok_or_else(|| invalid(UNABLE_TO_REGISTER))?;

    let stored = CredentialRecord {
        public_key_credential_id: credential_id.clone(),
        kind: "public-key".into(),
        transports: Vec::new(),
        attestation_type: "none".into(),
        trust_path: json!([]),
        aaguid,
        credential_public_key: encode(&public_key),
        user_handle: options.user_handle.clone(),
        counter: record.counter,
        other_ui: None,
        backup_eligible: Some(record.backup_eligible),
        backup_status: Some(record.backup_state),
        uv_initialized: Some(record.user_verified),
    };

    let passkey = CreateBuilder::<P>::new()
        .set(P::USER_ID, user.auth_id())
        .set(P::NAME, name.to_owned())
        .set(P::CREDENTIAL_ID, credential_id)
        .set(P::CREDENTIAL, stored.to_value()?)
        .set(P::LAST_USED_AT, None::<Timestamp>)
        .await?;

    PasskeyRegistered {
        user: user.clone(),
        passkey: passkey.clone(),
    }
    .dispatch()
    .await?;

    Ok(passkey)
}

/// The options for a login, or with a user, for confirming that user with one of their passkeys,
/// as `GenerateVerificationOptions`.
///
/// # Errors
///
/// Fails when the config is invalid or the database does.
pub async fn generate_verification_options<U: PasskeyUser<P>, P: PasskeyModel>(
    user: Option<&U>,
) -> laravel::Result<VerificationOptions> {
    let relying_party = webauthn::relying_party(&crate::config())?;
    let credentials = match user {
        Some(user) => user
            .passkeys()
            .await?
            .iter()
            .filter_map(|passkey| CredentialRecord::from_value(P::CREDENTIAL.get(passkey))?.to_credential())
            .collect(),
        None => Vec::new(),
    };

    let builder = relying_party
        .new_challenge_authenticate_builder(credentials, Some(UserVerificationPolicy::Required))?
        .allow_backup_eligible_upgrade(true);
    let (challenge, state) = relying_party.generate_challenge_authenticate(builder)?;

    let mut browser = webauthn::browser_value(&challenge.public_key)?;
    if let Some(Value::Array(allowed)) = browser.get_mut("allowCredentials") {
        for descriptor in allowed.iter_mut().filter_map(Value::as_object_mut) {
            descriptor.remove("transports");
        }
    }

    Ok(VerificationOptions { browser, state })
}

/// Checks the browser's assertion and returns the passkey it used, as `VerifyPasskey`. With a
/// user, the passkey must be theirs. Saves the sign counter and `last_used_at`, and dispatches
/// [`PasskeyVerified`].
///
/// # Errors
///
/// Fails with a validation error on `credential` when the passkey isn't registered or isn't the
/// user's, when the authenticator returns another user handle, or when the assertion doesn't
/// check out.
pub async fn verify_passkey<U: PasskeyUser<P>, P: PasskeyModel>(
    credential: &PublicKeyCredential,
    options: &VerificationOptions,
    user: Option<&U>,
) -> laravel::Result<(P, U)> {
    let relying_party = webauthn::relying_party(&crate::config())?;
    let passkey = __query::<P>()
        .filter(P::CREDENTIAL_ID.eq(encode(&credential.raw_id)))
        .first()
        .await?
        .ok_or_else(|| invalid(NOT_RECOGNIZED))?;
    let id = *P::META.key.get(&passkey);
    let user_id = *P::USER_ID.get(&passkey);
    if user.is_some_and(|user| user.auth_id() != user_id) {
        return Err(invalid(NOT_RECOGNIZED));
    }

    let mut stored =
        CredentialRecord::from_value(P::CREDENTIAL.get(&passkey)).ok_or_else(|| invalid(UNABLE_TO_VERIFY))?;
    // Some platforms mangle binary user handles as UTF-8 text, so the handle never matches again.
    if let Some(handle) = credential.get_user_unique_id()
        && webauthn::decode(&stored.user_handle).as_deref() != Some(handle)
    {
        return Err(invalid(
            "This passkey can no longer be used. Please remove it from your account and register a new one.",
        ));
    }
    // webauthn-rs only refuses a cross-origin frame at registration.
    let client_data: Value = serde_json::from_slice(&credential.response.client_data_json).unwrap_or_default();
    if client_data["crossOrigin"] == true {
        return Err(invalid(UNABLE_TO_VERIFY));
    }
    let record = stored.to_credential().ok_or_else(|| invalid(UNABLE_TO_VERIFY))?;
    let result = relying_party
        .authenticate_single_credential(credential, &options.state, &record)
        .map_err(|_| invalid(UNABLE_TO_VERIFY))?;

    stored.counter = stored.counter.max(result.counter());
    stored.backup_eligible = Some(result.backup_eligible());
    stored.backup_status = Some(result.backup_state());
    let credential = stored.to_value()?;
    let connection = match P::META.connection {
        Some(name) => laravel::db::connection(name)?,
        None => laravel::db::default_connection()?,
    };
    // A model save, as PHP's, after claiming the row as it was read, so an assertion replayed at
    // the same moment, or a passkey removed since, verifies nothing. The claim writes before it
    // reads: on SQLite, a transaction that reads first gets "database is locked" instead of
    // waiting for the other write.
    let passkey = connection
        .transaction(async |_| {
            let updated_at = P::UPDATED_AT.name();
            let claimed = __query::<P>()
                .filter(P::META.key.eq(id))
                .filter(P::UPDATED_AT.eq(*P::UPDATED_AT.get(&passkey)))
                .update_values(Values::new().set(updated_at, col(updated_at)))
                .await?;
            if claimed != 1 {
                return Err(invalid(NOT_RECOGNIZED));
            }
            let mut passkey = __query::<P>().find(id).await?.ok_or_else(|| invalid(NOT_RECOGNIZED))?;
            UpdateBuilder::new(&mut passkey)
                .set(P::CREDENTIAL, credential)
                .set(P::LAST_USED_AT, Some(laravel::now()))
                .await?;
            Ok(passkey)
        })
        .await?;

    let owner = __query::<U>()
        .find(user_id)
        .await?
        .ok_or_else(|| invalid(NOT_RECOGNIZED))?;

    PasskeyVerified {
        user: owner.clone(),
        passkey: passkey.clone(),
    }
    .dispatch()
    .await?;

    Ok((passkey, owner))
}

/// Deletes the passkey, as `DeletePasskey`. Dispatches [`PasskeyDeleted`].
///
/// # Errors
///
/// Fails when the database does.
pub async fn delete_passkey<U: PasskeyUser<P>, P: PasskeyModel>(user: &U, passkey: P) -> laravel::Result<()> {
    __delete(passkey.clone()).await?;

    PasskeyDeleted {
        user: user.clone(),
        passkey,
    }
    .dispatch()
    .await
}
