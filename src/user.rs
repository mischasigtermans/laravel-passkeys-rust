use std::future::Future;

use hmac::{Hmac, KeyInit, Mac};
use laravel::auth::Authenticatable;
use laravel::db::Value;
use laravel::model::{__query, Model};
use sha2::Sha256;

use crate::{Passkey, PasskeyModel};

/// The user model passkeys belong to: PHP's `PasskeyUser` contract with its
/// `PasskeyAuthenticatable` trait. Every method has PHP's default, so the impl is usually empty.
///
/// `P` is the model the user's passkeys are stored as, [`Passkey`] unless you
/// [use your own](PasskeyModel).
pub trait PasskeyUser<P: PasskeyModel = Passkey>: Model<Key = i64> + Authenticatable<Id = i64> + Clone {
    /// The user's passkeys, oldest first.
    fn passkeys(&self) -> impl Future<Output = laravel::Result<Vec<P>>> + Send {
        let id = self.auth_id();
        async move {
            __query::<P>()
                .filter(P::USER_ID.eq(id))
                .order_by(P::META.key)
                .get()
                .await
        }
    }

    /// Whether the user has a passkey.
    fn has_passkeys_enabled(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        let id = self.auth_id();
        async move { __query::<P>().filter(P::USER_ID.eq(id)).exists().await }
    }

    /// The stable WebAuthn user handle: an HMAC of the table and key with the user handle secret,
    /// equal to PHP's on the same database.
    fn passkey_user_handle(&self) -> String {
        let config = crate::config();
        let secret = config
            .user_handle_secret
            .clone()
            .or_else(|| laravel::config().app.key.clone())
            .unwrap_or_default();
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes a key of any length");
        mac.update(format!("{}|{}", Self::META.table, self.auth_id()).as_bytes());

        mac.finalize()
            .into_bytes()
            .iter()
            .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
    }

    /// The name the passkey prompt shows: the `name` column, else `email`, else the key.
    fn passkey_display_name(&self) -> String {
        column(self, "name")
            .or_else(|| column(self, "email"))
            .unwrap_or_else(|| self.auth_id().to_string())
    }

    /// The account name the passkey is saved under: the `email` column, else the key.
    fn passkey_username(&self) -> String {
        column(self, "email").unwrap_or_else(|| self.auth_id().to_string())
    }
}

fn column<M: Model>(model: &M, name: &str) -> Option<String> {
    let field = M::META.columns.iter().find(|field| field.name == name)?;

    match (field.value)(model) {
        Value::Text(Some(text)) if !text.is_empty() => Some(text.into_owned()),
        _ => None,
    }
}
