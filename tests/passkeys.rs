//! Registering, logging in and confirming with a software passkey, through the routes and JSON
//! that `@laravel/passkeys` uses.
#![allow(missing_docs)]

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::value::{Integer, Value as Cbor};
use laravel::auth::{Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::{IntoResponse, Json, StatusCode};
use laravel::model::{Changes, Column, Draft, Hooks, create, model};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_passkeys::{
    AuthenticatorAttachment, AuthenticatorSelection, Passkey, PasskeyModel, PasskeyUser, PasskeysConfig,
    PasskeysServiceProvider, ResidentKeyRequirement, UserVerificationPolicy,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://lab.test";

/// `hash_hmac('sha256', 'users|1', 'handle-secret')`, as PHP computes it.
const PHP_USER_HANDLE: &str = "c0080084221f68eea85bcf1664fedd39a966c0c1c67ade13b89e3e6123811708";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl PasskeyUser for User {}

/// An app's own passkey model, as `Passkeys::usePasskeyModel()` takes: another table, an extra
/// column a hook fills, and passkeys found by their credential ID in the URL.
#[model(table = "team_passkeys", route_key = "credential_id", hooks)]
pub struct TeamPasskey {
    pub id: i64,
    pub user_id: i64,
    pub team: Option<String>,
    pub name: String,
    pub credential_id: String,
    #[serde(skip)]
    pub credential: Value,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// The `TeamPasskey` hooks that ran, in order.
static TEAM_HOOKS: Mutex<Vec<&str>> = Mutex::new(Vec::new());

impl Hooks for TeamPasskey {
    async fn creating(passkey: &mut Draft<Self>) -> laravel::Result<()> {
        passkey.set(TeamPasskey::team, Some("lab".to_string()));
        TEAM_HOOKS.lock().unwrap().push("creating");
        Ok(())
    }

    async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
        if changes.has(TeamPasskey::last_used_at) {
            TEAM_HOOKS.lock().unwrap().push("updating");
        }
        Ok(())
    }

    async fn deleting(&self) -> laravel::Result<()> {
        TEAM_HOOKS.lock().unwrap().push("deleting");
        Ok(())
    }
}

impl PasskeyModel for TeamPasskey {
    const USER_ID: Column<Self, i64> = Self::user_id;
    const NAME: Column<Self, String> = Self::name;
    const CREDENTIAL_ID: Column<Self, String> = Self::credential_id;
    const CREDENTIAL: Column<Self, Value> = Self::credential;
    const LAST_USED_AT: Column<Self, Option<Timestamp>> = Self::last_used_at;
    const CREATED_AT: Column<Self, Timestamp> = Self::created_at;
    const UPDATED_AT: Column<Self, Timestamp> = Self::updated_at;
}

impl PasskeyUser<TeamPasskey> for User {}

laravel::db::migrations!(fn migrations = "tests/migrations");

fn configure() -> ApplicationBuilder {
    configure_with(PasskeysServiceProvider::<User>::new())
}

fn configure_with<P: PasskeyModel>(provider: PasskeysServiceProvider<User, P>) -> ApplicationBuilder
where
    User: PasskeyUser<P>,
{
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", ORIGIN),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("PASSKEYS_USER_HANDLE_SECRET", "handle-secret"),
            ("PASSKEYS_THROTTLE", "0"),
        ])
        .with_migrations(migrations())
        .refresh_database()
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<User>>();
        })
        .with_providers(|providers| {
            providers.add(provider);
        })
}

fn create_app() -> Application {
    configure().create()
}

async fn user(email: &str) -> User {
    create!(User {
        email: email.to_string(),
        password: PasswordHash::from("not-a-password"),
        remember_token: None::<RememberToken>,
    })
    .await
    .unwrap()
}

/// A password confirmation in the session, as Laravel's `password.confirm` leaves it.
fn confirmed() -> Value {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    json!({ "auth": { "password_confirmed_at": now } })
}

/// A passkey in software: a P-256 key, as phones and password managers make.
struct Authenticator {
    key: SigningKey,
    id: Vec<u8>,
    aaguid: [u8; 16],
    cross_origin: bool,
    /// Whether it verifies the user at registration, with a biometric or PIN, or only tests their
    /// presence.
    verifies: bool,
}

impl Authenticator {
    fn new(seed: u8) -> Self {
        Self {
            key: SigningKey::from_slice(&[seed; 32]).unwrap(),
            id: vec![seed; 16],
            aaguid: [0; 16],
            cross_origin: false,
            verifies: true,
        }
    }

    fn auth_data(flags: u8, counter: u32, attested: &[u8]) -> Vec<u8> {
        let mut data = Sha256::digest(b"lab.test").to_vec();
        data.push(flags);
        data.extend(counter.to_be_bytes());
        data.extend(attested);
        data
    }

    fn client_data(&self, kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": self.cross_origin })
            .to_string()
            .into_bytes()
    }

    fn cose_key(&self) -> Vec<u8> {
        let point = VerifyingKey::from(&self.key).to_sec1_point(false);
        let point = point.as_bytes();
        let int = |value: i64| Cbor::Integer(Integer::from(value));
        let cose = Cbor::Map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), Cbor::Bytes(point[1..33].to_vec())),
            (int(-3), Cbor::Bytes(point[33..65].to_vec())),
        ]);
        let mut key = Vec::new();
        ciborium::into_writer(&cose, &mut key).unwrap();
        key
    }

    /// The answer to `navigator.credentials.create()`, as `@simplewebauthn/browser` sends it.
    fn register(&self, options: &Value) -> Value {
        let mut attested = self.aaguid.to_vec();
        attested.extend(u16::try_from(self.id.len()).unwrap().to_be_bytes());
        attested.extend(&self.id);
        attested.extend(self.cose_key());

        let object = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(Vec::new())),
            (
                Cbor::Text("authData".into()),
                Cbor::Bytes(Self::auth_data(if self.verifies { 0x45 } else { 0x41 }, 0, &attested)),
            ),
        ]);
        let mut attestation = Vec::new();
        ciborium::into_writer(&object, &mut attestation).unwrap();
        let challenge = options["challenge"].as_str().unwrap();

        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.id),
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(self.client_data("webauthn.create", challenge, ORIGIN)),
            },
            "clientExtensionResults": {},
        })
    }

    /// The answer to `navigator.credentials.get()`.
    fn login(&self, options: &Value, handle: &[u8], counter: u32, origin: &str) -> Value {
        let challenge = options["challenge"].as_str().unwrap();
        let auth_data = Self::auth_data(0x05, counter, &[]);
        let client_data = self.client_data("webauthn.get", challenge, origin);
        let mut signed = auth_data.clone();
        signed.extend(Sha256::digest(&client_data).to_vec());
        let signature: Signature = self.key.sign(&signed);

        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.id),
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
                "userHandle": URL_SAFE_NO_PAD.encode(handle),
            },
            "clientExtensionResults": {},
        })
    }
}

/// Registers `authenticator` for `user` and returns the user handle the server gave it.
async fn register(app: &Application, user: &User, authenticator: &Authenticator, name: &str) -> Vec<u8> {
    let (stored, options) = try_register(app, user, authenticator, name).await;
    stored.assert_status(200);

    URL_SAFE_NO_PAD.decode(options["user"]["id"].as_str().unwrap()).unwrap()
}

/// Asks for registration options, answers them with `authenticator`, and returns the response to
/// the answer with the options.
async fn try_register(
    app: &Application,
    user: &User,
    authenticator: &Authenticator,
    name: &str,
) -> (TestResponse, Value) {
    let options = app
        .get("/user/passkeys/options")
        .header("accept", "application/json")
        .acting_as(user)
        .with_session(confirmed())
        .await;
    options.assert_status(200);
    let (browser, options) = options_of(&options);
    let stored = app
        .post("/user/passkeys")
        .header("accept", "application/json")
        .json(json!({ "name": name, "credential": authenticator.register(&browser) }))
        .acting_as(user)
        .with_cookies_from(options)
        .await;

    (stored, browser)
}

fn options_of(response: &TestResponse) -> (Value, &TestResponse) {
    (response.json()["options"].clone(), response)
}

async fn login_options(app: &Application) -> TestResponse {
    app.get("/passkeys/login/options")
        .header("accept", "application/json")
        .await
}

/// Asks for login options and answers them with `authenticator`.
async fn log_in(app: &Application, authenticator: &Authenticator, handle: &[u8], counter: u32) -> TestResponse {
    let options = login_options(app).await;
    app.post("/passkeys/login")
        .header("accept", "application/json")
        .json(json!({ "credential": authenticator.login(&options.json()["options"], handle, counter, ORIGIN) }))
        .with_cookies_from(&options)
        .await
}

#[laravel::test(app = create_app)]
async fn a_passkey_registers_and_logs_in_as_with_laravel_passkeys(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);

    let response = app
        .get("/user/passkeys/options")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .with_session(confirmed())
        .await;
    response.assert_status(200);
    let options = &response.json()["options"];
    assert_eq!(options["rp"], json!({ "name": "lab.test", "id": "lab.test" }));
    assert_eq!(options["user"]["id"], URL_SAFE_NO_PAD.encode(PHP_USER_HANDLE));
    assert_eq!(options["user"]["name"], "taylor@example.com");
    assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(options["authenticatorSelection"]["userVerification"], "required");
    assert_eq!(options["attestation"], "none");
    let algorithms: Vec<i64> = options["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|param| param["alg"].as_i64().unwrap())
        .collect();
    assert_eq!(algorithms, [-7, -257]);

    let stored = app
        .post("/user/passkeys")
        .header("accept", "application/json")
        .json(json!({ "name": "iPhone", "credential": phone.register(options) }))
        .acting_as(&taylor)
        .with_cookies_from(&response)
        .await;
    stored.assert_status(200);
    let id = stored.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        stored.json(),
        json!({ "status": "passkey-registered", "id": id, "name": "iPhone" })
    );

    // The credential column holds PHP's normalized `CredentialRecord`.
    let passkey = Passkey::query().first().await.unwrap().unwrap();
    assert_eq!(passkey.user_id, taylor.id);
    assert_eq!(passkey.credential_id, URL_SAFE_NO_PAD.encode(&phone.id));
    let record = &passkey.credential;
    assert_eq!(record["publicKeyCredentialId"], passkey.credential_id);
    assert_eq!(record["type"], "public-key");
    assert_eq!(record["attestationType"], "none");
    assert_eq!(record["trustPath"], json!([]));
    assert_eq!(record["aaguid"], "00000000-0000-0000-0000-000000000000");
    assert_eq!(record["credentialPublicKey"], URL_SAFE_NO_PAD.encode(phone.cose_key()));
    assert_eq!(record["userHandle"], URL_SAFE_NO_PAD.encode(PHP_USER_HANDLE));
    assert_eq!(record["counter"], 0);
    assert_eq!(passkey.authenticator(), None);

    let options = login_options(&app).await;
    let request = &options.json()["options"];
    assert_eq!(request["rpId"], "lab.test");
    assert_eq!(request["userVerification"], "required");
    let credential = phone.login(request, PHP_USER_HANDLE.as_bytes(), 1, ORIGIN);
    let login = app
        .post("/passkeys/login")
        .header("accept", "application/json")
        .json(json!({ "credential": credential, "remember": true }))
        .with_cookies_from(&options)
        .await;
    login.assert_status(200).assert_authenticated_as(&taylor);
    assert_eq!(login.json(), json!({ "redirect": "https://lab.test" }));
    let passkey = Passkey::query().first().await.unwrap().unwrap();
    assert_eq!(passkey.credential["counter"], 1);
    assert!(passkey.last_used_at.is_some());

    // The options are pulled from the session, so the same answer can't log in again.
    let replay = app
        .post("/passkeys/login")
        .header("accept", "application/json")
        .json(json!({ "credential": phone.login(request, PHP_USER_HANDLE.as_bytes(), 2, ORIGIN) }))
        .with_cookies_from(&options)
        .await;
    replay.assert_status(422).assert_guest();
    assert_eq!(
        replay.json()["errors"]["credential"][0],
        "Passkey verification session expired. Please try again."
    );
}

#[laravel::test(app = create_app)]
async fn a_passkey_a_php_app_stored_logs_in(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let credential_id = URL_SAFE_NO_PAD.encode(&phone.id);
    create!(Passkey {
        user_id: taylor.id,
        name: "iPhone".to_string(),
        credential_id: credential_id.clone(),
        credential: json!({
            "publicKeyCredentialId": credential_id,
            "type": "public-key",
            "transports": [],
            "attestationType": "none",
            "trustPath": [],
            "aaguid": "fbfc3007-154e-4ecc-8c0b-6e020557d7bd",
            "credentialPublicKey": URL_SAFE_NO_PAD.encode(phone.cose_key()),
            "userHandle": URL_SAFE_NO_PAD.encode(PHP_USER_HANDLE),
            "counter": 4,
        }),
        last_used_at: None::<Timestamp>,
    })
    .await
    .unwrap();

    log_in(&app, &phone, PHP_USER_HANDLE.as_bytes(), 5)
        .await
        .assert_status(200)
        .assert_authenticated_as(&taylor);

    let list = app.get("/user/passkeys").acting_as(&taylor).await.json();
    assert_eq!(list[0]["name"], "iPhone");
    assert_eq!(list[0]["authenticator"], "Apple Passwords");
    assert!(
        list[0]["authenticator_icon_light"]
            .as_str()
            .unwrap()
            .starts_with("data:image/")
    );
}

#[laravel::test(app = create_app)]
async fn answers_that_dont_check_out_are_refused(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    let attempt = async |authenticator: &Authenticator, handle: &[u8], counter: u32, origin: &str| {
        let options = login_options(&app).await;
        app.post("/passkeys/login")
            .header("accept", "application/json")
            .json(json!({ "credential": authenticator.login(&options.json()["options"], handle, counter, origin) }))
            .with_cookies_from(&options)
            .await
    };
    let error = |response: &TestResponse| response.json()["errors"]["credential"][0].clone();

    attempt(&phone, &handle, 5, ORIGIN).await.assert_status(200);

    // A counter that didn't go up means a copied key.
    let copied = attempt(&phone, &handle, 5, ORIGIN).await;
    copied.assert_status(422).assert_guest();
    assert_eq!(error(&copied), "Unable to verify passkey. Please try again.");
    // Another site's page can't use it, nor a frame on another site.
    attempt(&phone, &handle, 6, "https://evil.test")
        .await
        .assert_status(422)
        .assert_guest();
    let mut framed = Authenticator::new(7);
    framed.cross_origin = true;
    attempt(&framed, &handle, 6, ORIGIN)
        .await
        .assert_status(422)
        .assert_guest();
    // A key the site never saw.
    let unknown = attempt(&Authenticator::new(9), &handle, 6, ORIGIN).await;
    unknown.assert_status(422);
    assert_eq!(
        error(&unknown),
        "Passkey not recognized. It may have been removed from your account."
    );
    // A handle that isn't the one the passkey was registered with.
    let mangled = attempt(&phone, &[0; 16], 6, ORIGIN).await;
    mangled.assert_status(422);
    assert_eq!(
        error(&mangled),
        "This passkey can no longer be used. Please remove it from your account and register a new one."
    );
    // Without asking for options first.
    app.post("/passkeys/login")
        .header("accept", "application/json")
        .json(json!({ "credential": phone.login(&json!({ "challenge": "AAAA" }), &handle, 7, ORIGIN) }))
        .await
        .assert_status(422);
    // Without a credential at all.
    app.post("/passkeys/login")
        .header("accept", "application/json")
        .json(json!({ "remember": "yes" }))
        .await
        .assert_invalid(&["credential", "remember"]);

    attempt(&phone, &handle, 6, ORIGIN)
        .await
        .assert_status(200)
        .assert_authenticated_as(&taylor);
}

#[laravel::test(app = create_app)]
async fn one_answer_sent_twice_at_once_logs_in_once(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    let options = login_options(&app).await;
    // Counter 0, as iCloud and Google passkeys send: the counter can't stop this replay.
    let answer = phone.login(&options.json()["options"], &handle, 0, ORIGIN);
    let send = || {
        app.post("/passkeys/login")
            .header("accept", "application/json")
            .json(json!({ "credential": answer.clone() }))
            .with_cookies_from(&options)
    };
    let (one, two) = tokio::join!(async { send().await.status() }, async { send().await.status() });
    let mut statuses = [one.as_u16(), two.as_u16()];
    statuses.sort_unstable();

    assert_eq!(statuses, [200, 422]);
}

#[laravel::test(app = create_app)]
async fn managing_passkeys_needs_a_recent_password_or_passkey_confirmation(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    let options = |app: &Application| {
        app.get("/user/passkeys/options")
            .header("accept", "application/json")
            .acting_as(&taylor)
    };
    options(&app).await.assert_status(423);
    app.get("/user/passkeys/options")
        .acting_as(&taylor)
        .await
        .assert_redirect_to("https://lab.test/confirm-password");

    // Confirmation options only list the user's own passkeys.
    let confirm = app
        .get("/passkeys/confirm/options")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .await;
    confirm.assert_status(200);
    let allowed = &confirm.json()["options"]["allowCredentials"];
    assert_eq!(
        allowed,
        &json!([{ "type": "public-key", "id": URL_SAFE_NO_PAD.encode(&phone.id) }])
    );

    let confirmed = app
        .post("/passkeys/confirm")
        .header("accept", "application/json")
        .json(json!({ "credential": phone.login(&confirm.json()["options"], &handle, 1, ORIGIN) }))
        .acting_as(&taylor)
        .with_cookies_from(&confirm)
        .await;
    confirmed.assert_status(200);
    assert_eq!(confirmed.json(), json!({ "redirect": "https://lab.test" }));

    options(&app).with_cookies_from(&confirmed).await.assert_status(200);

    // Another user's passkey can't confirm this user.
    let abigail = user("abigail@example.com").await;
    let confirm = app
        .get("/passkeys/confirm/options")
        .header("accept", "application/json")
        .acting_as(&abigail)
        .await;
    app.post("/passkeys/confirm")
        .header("accept", "application/json")
        .json(json!({ "credential": phone.login(&confirm.json()["options"], &handle, 2, ORIGIN) }))
        .acting_as(&abigail)
        .with_cookies_from(&confirm)
        .await
        .assert_status(422);
}

#[laravel::test(app = create_app)]
async fn users_delete_only_their_own_passkeys(app: Application) {
    let taylor = user("taylor@example.com").await;
    let abigail = user("abigail@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;
    register(&app, &taylor, &Authenticator::new(8), "YubiKey").await;

    let list = app.get("/user/passkeys").acting_as(&taylor).await.json();
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|passkey| passkey["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["iPhone", "YubiKey"]);
    assert_eq!(app.get("/user/passkeys").acting_as(&abigail).await.json(), json!([]));

    // The same device can't be registered twice, for this user or another.
    for owner in [&taylor, &abigail] {
        let options = app
            .get("/user/passkeys/options")
            .header("accept", "application/json")
            .acting_as(owner)
            .with_session(confirmed())
            .await;
        let duplicate = app
            .post("/user/passkeys")
            .header("accept", "application/json")
            .json(json!({ "name": "Again", "credential": phone.register(&options.json()["options"]) }))
            .acting_as(owner)
            .with_cookies_from(&options)
            .await;
        duplicate.assert_status(422);
        assert_eq!(
            duplicate.json()["errors"]["credential"][0],
            "Unable to register this passkey."
        );
    }

    let id = list[0]["id"].as_i64().unwrap();
    let delete = |user: &User, path: String| {
        app.delete(path)
            .header("accept", "application/json")
            .acting_as(user)
            .with_session(confirmed())
    };
    delete(&abigail, format!("/user/passkeys/{id}"))
        .await
        .assert_status(403);
    delete(&taylor, "/user/passkeys/999".into()).await.assert_status(404);
    let deleted = delete(&taylor, format!("/user/passkeys/{id}")).await;
    deleted.assert_status(200);
    assert_eq!(deleted.json(), json!({ "status": "passkey-deleted" }));

    log_in(&app, &phone, &handle, 1).await.assert_status(422).assert_guest();
}

#[laravel::test]
async fn authorize_login_using_can_refuse_a_login() {
    let app = configure_with(
        PasskeysServiceProvider::<User>::new()
            .authorize_login_using(|_, user, _| Ok(user.email != "banned@example.com")),
    )
    .create();
    let (banned, phone) = app
        .scope(async || (user("banned@example.com").await, Authenticator::new(7)))
        .await;
    let handle = register(&app, &banned, &phone, "iPhone").await;

    let login = log_in(&app, &phone, &handle, 1).await;
    login.assert_status(422).assert_guest();
    assert_eq!(
        login.json()["errors"]["credential"][0],
        "Unable to sign in with this account."
    );
}

#[laravel::test]
async fn the_routes_are_throttled_as_throttle_6_1() {
    let app = configure().with_envs([("PASSKEYS_THROTTLE", "6")]).create();

    for _ in 0..6 {
        login_options(&app).await.assert_status(200);
    }
    login_options(&app).await.assert_status(429);
}

#[laravel::test]
async fn ignore_routes_registers_none() {
    let app = configure_with(PasskeysServiceProvider::<User>::new().ignore_routes()).create();

    login_options(&app).await.assert_status(404);
}

#[laravel::test]
async fn an_origin_without_https_stops_the_boot() {
    let error = configure()
        .with_envs([("PASSKEYS_ALLOWED_ORIGINS", "http://lab.test")])
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("must be HTTPS or localhost"), "{error}");
}

#[test]
fn every_origin_must_be_on_the_domain_whatever_its_place() {
    let config = |rp_id: Option<&str>, origins: &[&str]| PasskeysConfig {
        relying_party_id: rp_id.map(str::to_owned),
        allowed_origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
        user_handle_secret: None,
        timeout: 60_000,
        throttle: 6,
        redirect: "/".into(),
        password_timeout: 10_800,
        password_confirm_url: "/confirm-password".into(),
    };

    for rp_id in [None, Some("lab.test")] {
        for origins in [
            ["https://lab.test", "https://evil.test"],
            ["https://evil.test", "https://lab.test"],
            ["https://lab.test", "https://notlab.test"],
        ] {
            assert!(
                config(rp_id, &origins).origins(ORIGIN).is_err(),
                "{rp_id:?} {origins:?}"
            );
        }
    }
    assert!(
        config(Some("lab.test"), &["https://app.lab.test", "https://lab.test"])
            .origins(ORIGIN)
            .is_ok()
    );

    for origin in ["http://localhost:8000", "https://localhost", "http://app.localhost"] {
        assert!(config(None, &[origin]).origins(origin).is_ok(), "{origin}");
    }
    for origin in ["ftp://localhost", "ws://localhost", "http://lab.test"] {
        assert!(config(None, &[origin]).origins(ORIGIN).is_err(), "{origin}");
    }
    let mut zero = config(None, &[]);
    zero.timeout = 0;
    assert!(zero.origins(ORIGIN).is_err());
}

#[laravel::test(app = create_app)]
async fn a_login_only_redirects_to_a_page_on_this_site(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    let cases = [
        (
            "https://lab.test/settings?tab=keys",
            "https://lab.test/settings?tab=keys",
        ),
        ("/settings#recovery", "https://lab.test/settings#recovery"),
        ("/\t/evil.test", "https://lab.test"),
        ("/\r\n/evil.test", "https://lab.test"),
        ("https://lab.test//evil.test", "https://lab.test"),
        ("https://evil.test/settings", "https://lab.test"),
        ("//evil.test/settings", "https://lab.test"),
        ("/\\evil.test/settings", "https://lab.test"),
        ("javascript:alert(1)", "https://lab.test"),
    ];
    for (counter, (intended, expected)) in (1..).zip(cases) {
        let options = app
            .get("/passkeys/login/options")
            .header("accept", "application/json")
            .with_session(json!({ "url": { "intended": intended } }))
            .await;
        let login = app
            .post("/passkeys/login")
            .header("accept", "application/json")
            .json(json!({ "credential": phone.login(&options.json()["options"], &handle, counter, ORIGIN) }))
            .with_cookies_from(&options)
            .await;
        login.assert_status(200);
        assert_eq!(login.json()["redirect"], expected, "{intended}");
    }
}

fn create_app_with_responses() -> Application {
    configure_with(
        PasskeysServiceProvider::<User>::new()
            .login_response_using(|_, user, passkey| {
                Ok(Json(json!({ "welcome": user.email, "passkey": passkey.name })).into_response())
            })
            .confirmation_response_using(|_, _, passkey| {
                Ok(Json(json!({ "confirmed_with": passkey.name })).into_response())
            })
            .registration_response_using(|_, _, passkey| {
                Ok((StatusCode::CREATED, Json(json!({ "registered": passkey.name }))).into_response())
            })
            .deleted_response_using(|_, _, passkey| Ok(Json(json!({ "deleted": passkey.name })).into_response())),
    )
    .create()
}

#[laravel::test(app = create_app_with_responses)]
async fn response_closures_replace_each_response_as_php_response_contracts(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);

    let (stored, options) = try_register(&app, &taylor, &phone, "iPhone").await;
    stored.assert_status(201);
    assert_eq!(stored.json(), json!({ "registered": "iPhone" }));
    let handle = URL_SAFE_NO_PAD.decode(options["user"]["id"].as_str().unwrap()).unwrap();

    let login = log_in(&app, &phone, &handle, 1).await;
    login.assert_status(200).assert_authenticated_as(&taylor);
    assert_eq!(
        login.json(),
        json!({ "welcome": "taylor@example.com", "passkey": "iPhone" })
    );

    let confirm = app
        .get("/passkeys/confirm/options")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .await;
    let confirmation = app
        .post("/passkeys/confirm")
        .header("accept", "application/json")
        .json(json!({ "credential": phone.login(&confirm.json()["options"], &handle, 2, ORIGIN) }))
        .acting_as(&taylor)
        .with_cookies_from(&confirm)
        .await;
    confirmation.assert_status(200);
    assert_eq!(confirmation.json(), json!({ "confirmed_with": "iPhone" }));
    // The confirmation still counts with another response.
    app.get("/user/passkeys/options")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .with_cookies_from(&confirmation)
        .await
        .assert_status(200);

    let id = Passkey::query().first().await.unwrap().unwrap().id;
    let deleted = app
        .delete(format!("/user/passkeys/{id}"))
        .header("accept", "application/json")
        .acting_as(&taylor)
        .with_session(confirmed())
        .await;
    deleted.assert_status(200);
    assert_eq!(deleted.json(), json!({ "deleted": "iPhone" }));
    assert!(!Passkey::query().exists().await.unwrap());
}

fn create_team_app() -> Application {
    configure_with(PasskeysServiceProvider::<User, TeamPasskey>::new()).create()
}

#[laravel::test(app = create_team_app)]
async fn a_custom_passkey_model_stores_logs_in_lists_and_deletes_passkeys(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    // The passkey is a `TeamPasskey`: in its table, with the column its hook fills.
    assert!(!Passkey::query().exists().await.unwrap());
    let stored = TeamPasskey::query().first().await.unwrap().unwrap();
    assert_eq!(stored.user_id, taylor.id);
    assert_eq!(stored.team.as_deref(), Some("lab"));
    assert_eq!(stored.credential["userHandle"], URL_SAFE_NO_PAD.encode(PHP_USER_HANDLE));

    log_in(&app, &phone, &handle, 1)
        .await
        .assert_status(200)
        .assert_authenticated_as(&taylor);
    let used = TeamPasskey::query().first().await.unwrap().unwrap();
    assert_eq!(used.credential["counter"], 1);
    assert!(used.last_used_at.is_some());

    let list = app.get("/user/passkeys").acting_as(&taylor).await.json();
    assert_eq!(list[0]["id"], stored.id);
    assert_eq!(list[0]["name"], "iPhone");

    // `DELETE /user/passkeys/{passkey}` finds it by the model's route key, the credential ID.
    let delete = |path: String| {
        app.delete(path)
            .header("accept", "application/json")
            .acting_as(&taylor)
            .with_session(confirmed())
    };
    delete(format!("/user/passkeys/{}", stored.id)).await.assert_status(404);
    delete(format!("/user/passkeys/{}", stored.credential_id))
        .await
        .assert_status(200);
    assert!(!TeamPasskey::query().exists().await.unwrap());

    // The sign counter update and the deletion are model writes, as PHP's `save()` and `delete()`.
    assert_eq!(*TEAM_HOOKS.lock().unwrap(), ["creating", "updating", "deleting"]);
}

#[laravel::test]
async fn authenticator_selection_sets_what_a_registration_asks_for() {
    let mut key = Authenticator::new(7);
    key.verifies = false;

    // PHP's default requires user verification, so a key that only tests presence is refused.
    let app = create_app();
    let taylor = app.scope(async || user("taylor@example.com").await).await;
    let (refused, options) = try_register(&app, &taylor, &key, "YubiKey").await;
    assert_eq!(
        options["authenticatorSelection"],
        json!({ "residentKey": "required", "requireResidentKey": true, "userVerification": "required" })
    );
    refused.assert_status(422);

    let app = configure_with(
        PasskeysServiceProvider::<User>::new().authenticator_selection(AuthenticatorSelection {
            authenticator_attachment: Some(AuthenticatorAttachment::CrossPlatform),
            resident_key: ResidentKeyRequirement::Preferred,
            user_verification: UserVerificationPolicy::Preferred,
        }),
    )
    .create();
    let taylor = app.scope(async || user("taylor@example.com").await).await;
    let (stored, options) = try_register(&app, &taylor, &key, "YubiKey").await;
    assert_eq!(
        options["authenticatorSelection"],
        json!({
            "authenticatorAttachment": "cross-platform",
            "residentKey": "preferred",
            "requireResidentKey": false,
            "userVerification": "preferred",
        })
    );
    stored.assert_status(200);
}

/// One answer sent twice at once against a database file, where each request has its own
/// connection, unlike the test transaction the other tests share. The loser waits for the
/// winner's write instead of failing with "database is locked".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_answer_sent_twice_at_once_on_a_database_file_never_fails_with_a_500() {
    let path = std::env::temp_dir().join(format!("passkeys-replay-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", ORIGIN),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", format!("sqlite://{}?mode=rwc", path.display()).as_str()),
            ("PASSKEYS_USER_HANDLE_SECRET", "handle-secret"),
            ("PASSKEYS_THROTTLE", "0"),
        ])
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<User>>();
        })
        .with_providers(|providers| {
            providers.add(PasskeysServiceProvider::<User>::new());
        })
        .create();
    let (taylor, phone) = app
        .scope(async || {
            laravel::db::query!(
                "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, password TEXT NOT NULL, remember_token TEXT, created_at TEXT, updated_at TEXT)"
            )
            .unprepared()
            .await
            .unwrap();
            laravel::db::query!(
                "CREATE TABLE passkeys (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, name TEXT NOT NULL, credential_id TEXT NOT NULL UNIQUE, credential TEXT NOT NULL, last_used_at TEXT, created_at TEXT, updated_at TEXT)"
            )
            .unprepared()
            .await
            .unwrap();
            (user("taylor@example.com").await, Authenticator::new(7))
        })
        .await;
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    for _ in 0..10 {
        let options = login_options(&app).await;
        let answer = phone.login(&options.json()["options"], &handle, 0, ORIGIN);
        let send = || {
            app.post("/passkeys/login")
                .header("accept", "application/json")
                .json(json!({ "credential": answer.clone() }))
                .with_cookies_from(&options)
        };
        let (one, two) = tokio::join!(async { send().await.status() }, async { send().await.status() });
        let mut statuses = [one.as_u16(), two.as_u16()];
        statuses.sort_unstable();

        assert!(matches!(statuses, [200, 200 | 422]), "{statuses:?}");
    }
    let _ = std::fs::remove_file(&path);
}
