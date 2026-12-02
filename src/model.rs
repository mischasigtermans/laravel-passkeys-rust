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
    /// The SHA-256 of `user_id`, in lowercase hex. Find a user's passkeys by this, with
    /// [`Passkey::user_key_of`], since some databases compare `user_id` loosely.
    pub user_key: String,
    /// The random ID the authenticator stores for the owner. A user's later passkeys reuse the
    /// handle of their first.
    pub user_handle: String,
    /// The SHA-256 of the passkey's ID, in lowercase hex. The ID itself is in `credential`.
    pub credential_hash: String,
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

impl Passkey {
    /// The `user_key` of the user with this ID, such as `42` or a ULID.
    ///
    /// # Errors
    ///
    /// Fails when the ID doesn't serialize.
    pub fn user_key_of<Id: Serialize>(user_id: &Id) -> laravel::Result<String> {
        Ok(sha256_hex(id_text(user_id)?.as_bytes()))
    }
}

/// The lowercase hex SHA-256 of `bytes`, as `credential_hash` and `user_key` hold it.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    sha2::Sha256::digest(bytes)
        .iter()
        .flat_map(|byte| [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xf)]])
        .map(char::from)
        .collect()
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
