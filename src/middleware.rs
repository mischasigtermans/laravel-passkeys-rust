use laravel::http::{IntoResponse, Json, Method, Middleware, Next, Redirect, Request, Response, StatusCode};
use serde_json::json;

/// Requires a recent password confirmation, as Laravel's `password.confirm`: reads the
/// `auth.password_confirmed_at` session key that a password check or `POST /passkeys/confirm`
/// sets. A JSON request gets a `423`, a browser goes to `password_confirm_url`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequirePassword;

impl Middleware for RequirePassword {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = crate::config();
        let confirmed_at = request
            .session()?
            .get::<i64>("auth.password_confirmed_at")
            .unwrap_or_default();
        let elapsed = laravel::now().timestamp().as_second() - confirmed_at;

        if elapsed <= i64::try_from(config.password_timeout).unwrap_or(i64::MAX) {
            return Ok(next.run(request).await);
        }

        if request.expects_json() {
            return Ok((
                StatusCode::LOCKED,
                Json(json!({ "message": "Password confirmation required." })),
            )
                .into_response());
        }

        if request.method() == Method::GET {
            request.session()?.put("url.intended", request.full_url());
        }

        Ok(Redirect::to(laravel::url::to(&config.password_confirm_url)).into_response())
    }
}
