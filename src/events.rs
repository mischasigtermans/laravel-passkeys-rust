use laravel::event::Event;

use crate::Passkey;

/// Dispatched after a user registers a passkey.
#[derive(Clone, Debug, Event)]
pub struct PasskeyRegistered<U, P = Passkey> {
    /// The user.
    pub user: U,
    /// The new passkey.
    pub passkey: P,
}

/// Dispatched after a passkey logs a user in or confirms them.
#[derive(Clone, Debug, Event)]
pub struct PasskeyVerified<U, P = Passkey> {
    /// The passkey's owner.
    pub user: U,
    /// The passkey.
    pub passkey: P,
}

/// Dispatched after a user deletes a passkey.
#[derive(Clone, Debug, Event)]
pub struct PasskeyDeleted<U, P = Passkey> {
    /// The user.
    pub user: U,
    /// The deleted passkey.
    pub passkey: P,
}
