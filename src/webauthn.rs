use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::proto::{
    AttestationFormat, AuthenticationState, AuthenticatorAttachment, COSEKey, Credential, ParsedAttestation,
    RegisteredExtensions, RegistrationState, ResidentKeyRequirement, UserVerificationPolicy,
};

use crate::PasskeysConfig;

/// The authenticators a registration asks for, as `GenerateRegistrationOptions::authenticatorSelection()`.
/// Set it with [`authenticator_selection`](crate::PasskeysServiceProvider::authenticator_selection).
///
/// The default is PHP's: any authenticator, a discoverable credential so users log in without a
/// username, and user verification (a biometric or PIN) rather than a tap. A passkey registered
/// with `resident_key` other than `Required` may not be discoverable, so it can confirm a signed-in
/// user but may not log in from `/passkeys/login`. Logins and confirmations always require user
/// verification, as in PHP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticatorSelection {
    /// Only built-in authenticators such as Touch ID and Windows Hello (`Platform`), or only
    /// external ones such as security keys (`CrossPlatform`). `None` allows any.
    pub authenticator_attachment: Option<AuthenticatorAttachment>,
    /// Whether the authenticator must store a discoverable credential.
    pub resident_key: ResidentKeyRequirement,
    /// Whether the authenticator must verify the user when registering.
    pub user_verification: UserVerificationPolicy,
}

impl Default for AuthenticatorSelection {
    fn default() -> Self {
        Self {
            authenticator_attachment: None,
            resident_key: ResidentKeyRequirement::Required,
            user_verification: UserVerificationPolicy::Required,
        }
    }
}

/// The options of a registration ceremony, as `PublicKeyCredentialCreationOptions`: what the
/// browser gets, and what checking its answer needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationOptions {
    pub(crate) browser: Value,
    pub(crate) state: RegistrationState,
    pub(crate) user_handle: String,
}

/// The options of a login or confirmation ceremony, as `PublicKeyCredentialRequestOptions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationOptions {
    pub(crate) browser: Value,
    pub(crate) state: AuthenticationState,
}

macro_rules! options {
    ($type:ty) => {
        impl $type {
            /// The options as the browser's `navigator.credentials` takes them.
            #[must_use]
            pub fn to_browser(&self) -> &Value {
                &self.browser
            }

            /// The options as the session keeps them.
            ///
            /// # Errors
            ///
            /// Fails when the options don't serialize.
            pub fn to_json(&self) -> laravel::Result<String> {
                Ok(serde_json::to_string(self)?)
            }

            /// The options from [`to_json`](Self::to_json).
            ///
            /// # Errors
            ///
            /// Fails when the JSON isn't options.
            pub fn from_json(json: &str) -> laravel::Result<Self> {
                Ok(serde_json::from_str(json)?)
            }
        }
    };
}

options!(RegistrationOptions);
options!(VerificationOptions);

/// The `credential` column: PHP's normalized `CredentialRecord`, so PHP and Rust read each other's
/// passkeys.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialRecord {
    pub(crate) public_key_credential_id: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) transports: Vec<String>,
    pub(crate) attestation_type: String,
    pub(crate) trust_path: Value,
    pub(crate) aaguid: String,
    pub(crate) credential_public_key: String,
    pub(crate) user_handle: String,
    pub(crate) counter: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) other_ui: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) backup_eligible: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) backup_status: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) uv_initialized: Option<bool>,
}

impl CredentialRecord {
    pub(crate) fn from_value(value: &Value) -> Option<Self> {
        serde_json::from_value(value.clone()).ok()
    }

    pub(crate) fn to_value(&self) -> laravel::Result<Value> {
        Ok(serde_json::to_value(self)?)
    }

    /// The record webauthn-rs checks a login against.
    pub(crate) fn to_credential(&self) -> Option<Credential> {
        let key = decode(&self.credential_public_key)?;
        let cose: serde_cbor_2::Value = serde_cbor_2::from_slice(&key).ok()?;

        Some(Credential {
            cred_id: decode(&self.public_key_credential_id)?,
            cred: COSEKey::try_from(&cose).ok()?,
            counter: self.counter,
            transports: None,
            user_verified: self.uv_initialized.unwrap_or(true),
            backup_eligible: self.backup_eligible.unwrap_or(false),
            backup_state: self.backup_status.unwrap_or(false),
            registration_policy: UserVerificationPolicy::Required,
            extensions: RegisteredExtensions::none(),
            attestation: ParsedAttestation::default(),
            attestation_format: AttestationFormat::None,
        })
    }
}

/// The relying party the config describes.
pub(crate) fn relying_party(config: &PasskeysConfig) -> laravel::Result<WebauthnCore> {
    let app_url = &laravel::config().app.url;
    let rp_id = config.relying_party_id(app_url);

    Ok(WebauthnCore::new_unsafe_experts_only(
        &rp_id,
        &rp_id,
        config.origins(app_url)?,
        Duration::from_millis(config.timeout),
        None,
        None,
    ))
}

/// The value without nulls, as PHP's serializer leaves them out for the browser.
pub(crate) fn browser_value<T: Serialize>(value: &T) -> laravel::Result<Value> {
    fn strip(value: &mut Value) {
        match value {
            Value::Object(map) => {
                map.retain(|_, value| !value.is_null());
                map.values_mut().for_each(strip);
            }
            Value::Array(values) => values.iter_mut().for_each(strip),
            _ => {}
        }
    }

    let mut value = serde_json::to_value(value)?;
    strip(&mut value);
    Ok(value)
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Base64url or standard base64, padded or not, as PHP's `Base64::decode` reads them.
pub(crate) fn decode(value: &str) -> Option<Vec<u8>> {
    let trimmed = value.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .ok()
        .or_else(|| STANDARD.decode(value).ok())
}

/// The AAGUID and the COSE public key in a registration's attestation object.
pub(crate) fn attested(attestation_object: &[u8]) -> Option<(String, Vec<u8>)> {
    let object: serde_cbor_2::Value = serde_cbor_2::from_slice(attestation_object).ok()?;
    let serde_cbor_2::Value::Map(map) = object else {
        return None;
    };
    let data = map.into_iter().find_map(|(key, value)| match (key, value) {
        (serde_cbor_2::Value::Text(key), serde_cbor_2::Value::Bytes(data)) if key == "authData" => Some(data),
        _ => None,
    })?;
    // rpIdHash (32), flags (1), signCount (4), then the attested credential data when AT (0x40) is
    // set: the AAGUID (16), the ID's length (2), the ID, and the CBOR public key.
    if data.len() < 55 || data[32] & 0x40 == 0 {
        return None;
    }
    let aaguid = &data[37..53];
    let id_length = usize::from(u16::from_be_bytes([data[53], data[54]]));
    let key = data.get(55 + id_length..)?;
    let mut deserializer = serde_cbor_2::Deserializer::from_slice(key);
    serde_cbor_2::Value::deserialize(&mut deserializer).ok()?;
    let key = key[..deserializer.byte_offset()].to_vec();

    let hex = aaguid
        .iter()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    );

    Some((uuid, key))
}
