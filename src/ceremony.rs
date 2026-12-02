//! The state between a challenge and its answer. It stays on the server, in the cache, under the
//! challenge itself. The session lists the challenges it was given, so an answer only counts in
//! the session that asked for it, and a few can be open at once, such as a login page open in two
//! tabs.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::cache;
use laravel::session::Session;
use laravel::time::ToSpan;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// How many challenges of one kind a session keeps open. A newer one closes the oldest.
const OPEN: usize = 5;

/// Keeps `state` for the answer to `challenge`, the base64url challenge sent to the browser.
pub(crate) async fn start(
    session: &Session,
    kind: &str,
    challenge: &str,
    state: &impl Serialize,
) -> laravel::Result<()> {
    let challenge = normalize(challenge).ok_or_else(|| laravel::abort_with(500, "the challenge isn't base64url"))?;
    cache::put(&key(kind, &challenge), state, lifetime().seconds()).await?;

    let mut open = session.get::<Vec<String>>(&slot(kind)).unwrap_or_default();
    open.retain(|known| *known != challenge);
    open.push(challenge);
    let closed: Vec<String> = open.drain(..open.len().saturating_sub(OPEN)).collect();
    session.put(&slot(kind), &open);
    for challenge in closed {
        cache::forget(&key(kind, &challenge)).await?;
    }

    Ok(())
}

/// Takes the state for the challenge `client_data_json` answers, once: a second answer, even one
/// sent at the same moment, finds nothing. So does an answer to a challenge this session wasn't
/// given.
pub(crate) async fn finish<T: DeserializeOwned>(
    session: &Session,
    kind: &str,
    client_data_json: &[u8],
) -> laravel::Result<Option<T>> {
    let Some(challenge) = serde_json::from_slice::<serde_json::Value>(client_data_json)
        .ok()
        .and_then(|data| data.get("challenge")?.as_str().and_then(normalize))
    else {
        return Ok(None);
    };

    let mut open = session.get::<Vec<String>>(&slot(kind)).unwrap_or_default();
    let Some(position) = open.iter().position(|known| *known == challenge) else {
        return Ok(None);
    };
    open.remove(position);
    session.put(&slot(kind), &open);

    let key = key(kind, &challenge);
    if !cache::add(&format!("{key}:claimed"), true, lifetime().seconds()).await? {
        return Ok(None);
    }

    cache::pull(&key).await
}

/// The challenge in one spelling, whether or not it came padded.
fn normalize(challenge: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD.decode(challenge.trim_end_matches('=')).ok()?;
    (!bytes.is_empty()).then(|| URL_SAFE_NO_PAD.encode(bytes))
}

fn slot(kind: &str) -> String {
    format!("passkeys.{kind}")
}

fn key(kind: &str, challenge: &str) -> String {
    format!("passkeys:{kind}:{challenge}")
}

fn lifetime() -> i64 {
    i64::try_from(crate::config().timeout).unwrap_or(i64::MAX)
}
