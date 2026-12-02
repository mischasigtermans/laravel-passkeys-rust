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
    /// The `user_key` of the user with this ID, such as `42` or a ULID. It hashes the ID's JSON,
    /// so the number `42` and the string `"42"` are different owners.
    ///
    /// # Errors
    ///
    /// Fails when the ID doesn't serialize.
    pub fn user_key_of<Id: Serialize>(user_id: &Id) -> laravel::Result<String> {
        Ok(sha256_hex(serde_json::to_string(user_id)?.as_bytes()))
    }
}

/// The owner's ID: the reading of `user_id` whose key is the stored `user_key`, so an ID type
/// that holds both numbers and strings gets back the one it stored.
pub(crate) fn owner_id<Id: Serialize + serde::de::DeserializeOwned>(passkey: &Passkey) -> Option<Id> {
    let as_string = serde_json::from_value(serde_json::Value::String(passkey.user_id.clone())).ok();
    let as_json = serde_json::from_str(&passkey.user_id).ok();

    [as_string, as_json]
        .into_iter()
        .flatten()
        .find(|id| Passkey::user_key_of(id).is_ok_and(|key| key == passkey.user_key))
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

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[allow(clippy::default_trait_access, reason = "the #[model] connection type is hidden")]
    fn passkey(user_id: &str, key_of: &Value) -> Passkey {
        Passkey {
            id: 1,
            user_id: user_id.into(),
            user_key: Passkey::user_key_of(key_of).unwrap(),
            user_handle: String::new(),
            credential_hash: String::new(),
            name: String::new(),
            credential: String::new(),
            last_used_at: None,
            created_at: laravel::time::Timestamp::UNIX_EPOCH,
            updated_at: laravel::time::Timestamp::UNIX_EPOCH,
            __connection: Default::default(),
        }
    }

    #[test]
    fn a_number_and_a_string_with_the_same_digits_are_different_owners() {
        assert_ne!(
            Passkey::user_key_of(&json!(42)).unwrap(),
            Passkey::user_key_of(&json!("42")).unwrap()
        );

        assert_eq!(owner_id::<Value>(&passkey("42", &json!(42))), Some(json!(42)));
        assert_eq!(owner_id::<Value>(&passkey("42", &json!("42"))), Some(json!("42")));
        assert_eq!(owner_id::<i64>(&passkey("42", &json!(42))), Some(42));
        assert_eq!(owner_id::<String>(&passkey("abc", &json!("abc"))), Some("abc".into()));
        assert_eq!(owner_id::<i64>(&passkey("42", &json!(43))), None);
    }
}
