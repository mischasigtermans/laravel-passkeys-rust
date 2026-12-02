use laravel::model::model;
use laravel::time::Timestamp;
use serde::Serialize;

/// A passkey a user added: one row of the `passkeys` table.
///
/// `credential` holds the public key and the sign counter as JSON. The private key never leaves
/// the user's device.
#[model]
pub struct Passkey {
    /// The row ID.
    pub id: i64,
    /// The owner's ID as text, so integer, UUID and ULID keys all fit.
    pub user_id: String,
    /// The random ID the authenticator stores for the owner, the same for all their passkeys.
    pub user_handle: String,
    /// The passkey's ID, base64url.
    pub credential_id: String,
    /// The name the user gave it, such as `iPhone`.
    pub name: String,
    /// The public key and sign counter, as JSON.
    #[serde(skip)]
    pub credential: String,
    /// When it last logged the user in.
    pub last_used_at: Option<Timestamp>,
    /// When it was added.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
}

/// The ID text a user's ID is stored as: strings without their quotes, numbers as digits.
pub(crate) fn id_text<Id: Serialize>(id: &Id) -> laravel::Result<String> {
    Ok(match serde_json::to_value(id)? {
        serde_json::Value::String(text) => text,
        other => other.to_string(),
    })
}

/// Reads an ID back from its text: as a string first, so a string ID comes back exactly as it was
/// stored, then as JSON, so `42` is a number.
pub(crate) fn parse_id<Id: serde::de::DeserializeOwned>(text: &str) -> Option<Id> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .ok()
        .or_else(|| serde_json::from_str(text).ok())
}
