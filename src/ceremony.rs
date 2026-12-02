//! The state between a challenge and its answer, kept in the cache under the challenge. The
//! session lists the challenges it was given, so an answer only counts in the session that asked.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::cache;
use laravel::session::Session;
use laravel::time::ToSpan;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// How many challenges of one kind a session keeps open, such as a login page in two tabs.
const OPEN: usize = 5;

/// Keeps `state` for the answer to `challenge`.
pub(crate) async fn start(
    session: &Session,
    kind: &str,
    challenge: &[u8],
    state: &impl Serialize,
) -> laravel::Result<()> {
    let challenge = URL_SAFE_NO_PAD.encode(challenge);
    cache::put(&key(kind, &challenge), state, lifetime().seconds()).await?;

    let mut open = session.get::<Vec<String>>(&slot(kind)).unwrap_or_default();
    open.push(challenge);
    let closed: Vec<String> = open.drain(..open.len().saturating_sub(OPEN)).collect();
    session.put(&slot(kind), &open);
    for challenge in closed {
        cache::forget(&key(kind, &challenge)).await?;
    }

    Ok(())
}

/// Takes the state for the challenge `client_data_json` answers, once, and only in the session
/// that was given it.
pub(crate) async fn finish<T: DeserializeOwned>(
    session: &Session,
    kind: &str,
    client_data_json: &[u8],
) -> laravel::Result<Option<T>> {
    let data: serde_json::Value = serde_json::from_slice(client_data_json).unwrap_or_default();
    let Some(challenge) = data["challenge"]
        .as_str()
        .map(|challenge| challenge.trim_end_matches('='))
    else {
        return Ok(None);
    };

    let mut open = session.get::<Vec<String>>(&slot(kind)).unwrap_or_default();
    let Some(position) = open.iter().position(|known| known == challenge) else {
        return Ok(None);
    };
    open.remove(position);
    session.put(&slot(kind), &open);

    let key = key(kind, challenge);
    if !cache::add(&format!("{key}:claimed"), true, lifetime().seconds()).await? {
        return Ok(None);
    }

    cache::pull(&key).await
}

fn slot(kind: &str) -> String {
    format!("passkeys.{kind}")
}

fn key(kind: &str, challenge: &str) -> String {
    format!("passkeys:{kind}:{challenge}")
}

fn lifetime() -> i64 {
    crate::config().timeout.cast_signed()
}
