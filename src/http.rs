//! The route handlers, as `laravel/passkeys`' controllers. Mount them yourself after
//! [`ignore_routes`](crate::PasskeysServiceProvider::ignore_routes), as `http::login::<User, Passkey>`.
//! The provider's response closures, such as
//! [`login_response_using`](crate::PasskeysServiceProvider::login_response_using), apply to them.

use laravel::auth::{Auth, Authenticated};
use laravel::http::{IntoResponse, Json, Redirect, Request, Response};
use laravel::validation::InvalidInput;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use webauthn_rs_core::proto::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::actions::{self, UNABLE_TO_REGISTER, UNABLE_TO_VERIFY, invalid};
use crate::{Customizations, PasskeyModel, PasskeyUser, PasskeyView, RegistrationOptions, VerificationOptions};

const REGISTRATION_OPTIONS: &str = "passkey.registration_options";
const VERIFICATION_OPTIONS: &str = "passkey.verification_options";

/// `GET /passkeys/login/options`: options any of the site's passkeys can answer.
///
/// # Errors
///
/// Fails when the config is invalid.
pub async fn login_options<U: PasskeyUser<P>, P: PasskeyModel>(request: Request) -> laravel::Result<Json<Value>> {
    let options = actions::generate_verification_options::<U, P>(None).await?;
    request.session()?.put(VERIFICATION_OPTIONS, options.to_json()?);

    Ok(Json(json!({ "options": options.to_browser() })))
}

/// `POST /passkeys/login`: checks the passkey and logs its owner in.
///
/// # Errors
///
/// Fails with a validation error on `credential` when the passkey doesn't log anyone in.
pub async fn login<U: PasskeyUser<P>, P: PasskeyModel>(
    auth: Auth<U>,
    mut request: Request,
) -> laravel::Result<Response> {
    let input = input(&mut request, false).await?;
    let remember = remember(&input).unwrap_or_default();
    let credential: PublicKeyCredential = credential::<_, RegisterPublicKeyCredential>(&input, UNABLE_TO_VERIFY)?;
    let options = verification_options(&request)?;

    let (passkey, user) = actions::verify_passkey::<U, P>(&credential, &options, None).await?;
    let customizations = laravel::resolve::<Customizations<U, P>>().await?;
    if let Some(authorize) = &customizations.authorize_login
        && !authorize(&request, &user, &passkey)?
    {
        return Err(invalid("Unable to sign in with this account."));
    }

    auth.login(&user).remember(remember).await?;

    match &customizations.login_response {
        Some(respond) => respond(&request, &user, &passkey),
        None => redirect(&request, &crate::config().redirect),
    }
}

/// `GET /passkeys/confirm/options`: options only the user's passkeys can answer.
///
/// # Errors
///
/// Fails when the config is invalid or the database does.
pub async fn confirm_options<U: PasskeyUser<P>, P: PasskeyModel>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let options = actions::generate_verification_options(Some(&user)).await?;
    request.session()?.put(VERIFICATION_OPTIONS, options.to_json()?);

    Ok(Json(json!({ "options": options.to_browser() })))
}

/// `POST /passkeys/confirm`: checks one of the user's passkeys and counts it as a password
/// confirmation.
///
/// # Errors
///
/// Fails with a validation error on `credential` when the passkey isn't the user's or doesn't
/// check out.
pub async fn confirm<U: PasskeyUser<P>, P: PasskeyModel>(
    Authenticated(user): Authenticated<U>,
    mut request: Request,
) -> laravel::Result<Response> {
    let input = input(&mut request, false).await?;
    let credential: PublicKeyCredential = credential::<_, RegisterPublicKeyCredential>(&input, UNABLE_TO_VERIFY)?;
    let options = verification_options(&request)?;

    let (passkey, _) = actions::verify_passkey::<U, P>(&credential, &options, Some(&user)).await?;
    request
        .session()?
        .put("auth.password_confirmed_at", laravel::now().timestamp().as_second());

    match &laravel::resolve::<Customizations<U, P>>().await?.confirmation_response {
        Some(respond) => respond(&request, &user, &passkey),
        None => redirect(&request, "/"),
    }
}

/// `GET /user/passkeys`: the user's passkeys, oldest first.
///
/// # Errors
///
/// Fails when the database does.
pub async fn index<U: PasskeyUser<P>, P: PasskeyModel>(
    Authenticated(user): Authenticated<U>,
) -> laravel::Result<Json<Vec<PasskeyView>>> {
    Ok(Json(user.passkeys().await?.iter().map(PasskeyView::from).collect()))
}

/// `GET /user/passkeys/options`: options for a new passkey.
///
/// # Errors
///
/// Fails when the config is invalid or the database does.
pub async fn registration_options<U: PasskeyUser<P>, P: PasskeyModel>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let options = actions::generate_registration_options(&user).await?;
    request.session()?.put(REGISTRATION_OPTIONS, options.to_json()?);

    Ok(Json(json!({ "options": options.to_browser() })))
}

/// `POST /user/passkeys`: stores the new passkey.
///
/// # Errors
///
/// Fails with a validation error when the name is missing or the credential doesn't check out.
pub async fn store<U: PasskeyUser<P>, P: PasskeyModel>(
    Authenticated(user): Authenticated<U>,
    mut request: Request,
) -> laravel::Result<Response> {
    let input = input(&mut request, true).await?;
    let name = input.get("name").and_then(Value::as_str).unwrap_or_default().to_owned();
    let credential: RegisterPublicKeyCredential = credential::<_, PublicKeyCredential>(&input, UNABLE_TO_REGISTER)?;
    let options = request
        .session()?
        .pull::<String>(REGISTRATION_OPTIONS)
        .and_then(|json| RegistrationOptions::from_json(&json).ok())
        .ok_or_else(|| invalid("Passkey registration session expired. Please try again."))?;

    let passkey = actions::store_passkey::<U, P>(&user, &name, &credential, &options).await?;

    if let Some(respond) = &laravel::resolve::<Customizations<U, P>>().await?.registration_response {
        return respond(&request, &user, &passkey);
    }

    if !request.wants_json() {
        return Ok(Redirect::back().with("status", "passkey-registered").into_response());
    }

    Ok(Json(json!({
        "status": "passkey-registered",
        "id": P::META.key.get(&passkey).to_string(),
        "name": P::NAME.get(&passkey),
    }))
    .into_response())
}

/// `DELETE /user/passkeys/{passkey}`: deletes one of the user's passkeys, found by the passkey
/// model's route key.
///
/// # Errors
///
/// Fails with a 404 when there's no such passkey and a 403 when it isn't the user's.
pub async fn destroy<U: PasskeyUser<P>, P: PasskeyModel>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let passkey = request.model::<P>("passkey").await?;
    laravel::abort_if(*P::USER_ID.get(&passkey) != user.auth_id(), 403)?;

    actions::delete_passkey(&user, passkey.clone()).await?;

    if let Some(respond) = &laravel::resolve::<Customizations<U, P>>().await?.deleted_response {
        return respond(&request, &user, &passkey);
    }

    if !request.wants_json() {
        return Ok(Redirect::back().with("status", "passkey-deleted").into_response());
    }

    Ok(Json(json!({ "status": "passkey-deleted" })).into_response())
}

/// The body, after PHP's rules: `credential` with a string `id` and `rawId`, `type` `public-key`
/// and a `response`, and with `name`, a name of at most 255 characters.
async fn input(request: &mut Request, named: bool) -> laravel::Result<Map<String, Value>> {
    request.load_input().await?;
    let input = request.parse::<Map<String, Value>>().unwrap_or_default();
    let mut errors = InvalidInput::new();

    if named {
        match input.get("name") {
            Some(Value::String(name)) if name.trim().is_empty() => {
                errors.add("name", "The name field is required.");
            }
            Some(Value::String(name)) if name.chars().count() > 255 => {
                errors.add("name", "The name field must not be greater than 255 characters.");
            }
            Some(Value::String(_)) => {}
            None | Some(Value::Null) => {
                errors.add("name", "The name field is required.");
            }
            Some(_) => {
                errors.add("name", "The name field must be a string.");
            }
        }
    }

    match input.get("credential") {
        Some(Value::Object(credential)) if !credential.is_empty() => {
            for field in ["id", "rawId"] {
                if credential.get(field).and_then(Value::as_str).is_none_or(str::is_empty) {
                    errors.add(
                        format!("credential.{field}"),
                        format!("The credential.{field} field is required."),
                    );
                }
            }
            if credential.get("type").and_then(Value::as_str) != Some("public-key") {
                errors.add("credential.type", "The selected credential.type is invalid.");
            }
            if !credential.get("response").is_some_and(Value::is_object) {
                errors.add("credential.response", "The credential.response field is required.");
            }
        }
        _ => {
            errors.add("credential", "The credential field is required.");
        }
    }

    if remember(&input).is_none() {
        errors.add("remember", "The remember field must be true or false.");
    }

    if errors.is_empty() {
        Ok(input)
    } else {
        Err(errors.into())
    }
}

/// `remember` as Laravel's `boolean` rule reads it, or `None` when it isn't a boolean.
fn remember(input: &Map<String, Value>) -> Option<bool> {
    match input.get("remember") {
        None | Some(Value::Null) => Some(false),
        Some(Value::Bool(remember)) => Some(*remember),
        Some(Value::Number(number)) if matches!(number.as_i64(), Some(0 | 1)) => Some(number.as_i64() == Some(1)),
        Some(Value::String(remember)) if matches!(remember.as_str(), "0" | "1") => Some(remember == "1"),
        Some(_) => None,
    }
}

/// The credential as `T`. A credential of the other kind, `Other`, fails as the action would.
fn credential<T: DeserializeOwned, Other: DeserializeOwned>(
    input: &Map<String, Value>,
    wrong_kind: &str,
) -> laravel::Result<T> {
    let raw = input.get("credential").cloned().unwrap_or_default();
    serde_json::from_value(raw.clone()).map_err(|_| {
        if serde_json::from_value::<Other>(raw).is_ok() {
            invalid(wrong_kind)
        } else {
            invalid("Invalid credential format.")
        }
    })
}

fn verification_options(request: &Request) -> laravel::Result<VerificationOptions> {
    request
        .session()?
        .pull::<String>(VERIFICATION_OPTIONS)
        .and_then(|json| VerificationOptions::from_json(&json).ok())
        .ok_or_else(|| invalid("Passkey verification session expired. Please try again."))
}

/// The page the user was on their way to, or `fallback`, as JSON for the JavaScript client and as
/// a redirect for a browser. Only a page on one of the allowed origins counts.
fn redirect(request: &Request, fallback: &str) -> laravel::Result<Response> {
    let target = request
        .session()?
        .pull::<String>("url.intended")
        .and_then(|intended| local_path(&intended))
        .or_else(|| local_path(fallback))
        .unwrap_or_else(|| "/".into());
    let target = laravel::url::to(&target);

    if request.wants_json() {
        return Ok(Json(json!({ "redirect": target })).into_response());
    }

    Ok(Redirect::to(target).into_response())
}

/// `target` as a path on one of the allowed origins, with its query and fragment, or `None`.
fn local_path(target: &str) -> Option<String> {
    // Browsers drop tabs and newlines, so `/\t/evil.test` would go to `//evil.test`.
    if target.chars().any(|char| char.is_ascii_control()) {
        return None;
    }
    let origins = crate::config().origins(&laravel::config().app.url).ok()?;
    let url = origins.first()?.join(target).ok()?;
    let allowed =
        matches!(url.scheme(), "http" | "https") && origins.iter().any(|origin| origin.origin() == url.origin());
    // A path starting `//` is another site to a browser.
    if !allowed || url.path().starts_with("//") {
        return None;
    }

    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path = format!("{path}?{query}");
    }
    if let Some(fragment) = url.fragment() {
        path = format!("{path}#{fragment}");
    }

    Some(path)
}
