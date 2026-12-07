use laravel::event::Event;

use crate::Passkey;

/// Dispatched after a user registers a passkey.
#[derive(Clone, Debug, Event)]
pub struct PasskeyRegistered<U> {
    /// The user.
    pub user: U,
    /// The new passkey.
    pub passkey: Passkey,
}

/// Dispatched after a passkey logs a user in or confirms them.
#[derive(Clone, Debug, Event)]
pub struct PasskeyVerified<U> {
    /// The passkey's owner.
    pub user: U,
    /// The passkey.
    pub passkey: Passkey,
}

/// Dispatched after a user deletes a passkey.
#[derive(Clone, Debug, Event)]
pub struct PasskeyDeleted<U> {
    /// The user.
    pub user: U,
    /// The deleted passkey.
    pub passkey: Passkey,
}
