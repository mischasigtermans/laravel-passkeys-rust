//! Registering and logging in with a software passkey, through the routes an app gets.
#![allow(missing_docs)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::value::{Integer, Value as Cbor};
use laravel::auth::{Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_passkeys::{Passkey, PasskeyUser, PasskeysConfig, PasskeysServiceProvider};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://lab.test";

/// A user whose passkeys go away while a login with one of them is being checked.
const REMOVED_MID_LOGIN: &str = "removed@example.com";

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

impl PasskeyUser for User {
    fn passkey_name(&self) -> String {
        self.email.clone()
    }

    async fn find_for_passkey(id: i64) -> laravel::Result<Option<Self>> {
        let user = User::find(id).await?;
        // Runs after the passkey is read and checked, and before it's saved, as a removal in
        // another request could.
        if user.as_ref().is_some_and(|user| user.email == REMOVED_MID_LOGIN) {
            Passkey::query()
                .filter(Passkey::user_id.eq(id.to_string()))
                .delete()
                .await?;
        }
        Ok(user)
    }
}

fn configure() -> ApplicationBuilder {
    configure_with(PasskeysServiceProvider::<User>::new())
}

fn configure_with(provider: PasskeysServiceProvider<User>) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", ORIGIN),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
        ])
        .with_migrations(laravel::db::migrations!("tests/migrations"))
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

/// A user keyed by a string, on a database that ignores trailing spaces in `user_id`.
#[model]
#[derive(Authenticatable)]
pub struct Member {
    pub id: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl PasskeyUser for Member {
    fn passkey_name(&self) -> String {
        self.id.clone()
    }

    async fn find_for_passkey(id: String) -> laravel::Result<Option<Self>> {
        Member::find(id).await
    }
}

fn create_member_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", ORIGIN),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
        ])
        .with_migrations(laravel::db::migrations!("tests/member_migrations"))
        .refresh_database()
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<Member>>();
        })
        .with_providers(|providers| {
            providers.add(PasskeysServiceProvider::<Member>::new());
        })
        .create()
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

/// A passkey in software: a P-256 key, as phones and password managers make.
struct Authenticator {
    key: SigningKey,
    id: Vec<u8>,
    cross_origin: bool,
}

impl Authenticator {
    fn new(seed: u8) -> Self {
        Self::with_id_length(seed, 16)
    }

    fn with_id_length(seed: u8, length: usize) -> Self {
        Self {
            key: SigningKey::from_slice(&[seed; 32]).unwrap(),
            id: vec![seed; length],
            cross_origin: false,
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

    fn register(&self, options: &Value) -> Value {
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
        let mut attested = vec![0; 16];
        attested.extend(u16::try_from(self.id.len()).unwrap().to_be_bytes());
        attested.extend(&self.id);
        ciborium::into_writer(&cose, &mut attested).unwrap();

        let object = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(Vec::new())),
            (
                Cbor::Text("authData".into()),
                Cbor::Bytes(Self::auth_data(0x45, 0, &attested)),
            ),
        ]);
        let mut attestation = Vec::new();
        ciborium::into_writer(&object, &mut attestation).unwrap();
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();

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

    fn login(&self, options: &Value, handle: &[u8], counter: u32, origin: &str) -> Value {
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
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
    let options = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .acting_as(user)
        .await;
    options.assert_status(200);
    let challenge = options.json();
    let response = app
        .post("/passkeys")
        .json(json!({ "credential": authenticator.register(&challenge), "name": name }))
        .acting_as(user)
        .with_cookies_from(&options)
        .await;
    response.assert_status(200);
    let expected = if name.trim().is_empty() { "Passkey" } else { name };
    assert_eq!(response.json()["name"], expected);

    URL_SAFE_NO_PAD
        .decode(challenge["publicKey"]["user"]["id"].as_str().unwrap())
        .unwrap()
}

#[laravel::test(app = create_app)]
async fn a_passkey_logs_in_without_a_username(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);

    // The passkey is made discoverable, so the device remembers whose it is.
    let options = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .acting_as(&taylor)
        .await;
    let selection = &options.json()["publicKey"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["userVerification"], "required");

    let handle = register(&app, &taylor, &phone, "iPhone").await;
    assert_eq!(handle.len(), 16);

    // A login button gets the prompt, not the autofill wait.
    let options = app.post("/passkeys/login/options").json(json!({})).await;
    assert!(options.json().get("mediation").is_none());
    let autofill = app
        .post("/passkeys/login/options")
        .json(json!({ "autofill": true }))
        .await;
    assert_eq!(autofill.json()["mediation"], "conditional");

    let login = app
        .post("/passkeys/login")
        .json(json!({ "credential": phone.login(&options.json(), &handle, 1, ORIGIN) }))
        .with_cookies_from(&options)
        .await;
    login.assert_status(200).assert_authenticated_as(&taylor);
    assert_eq!(login.json()["redirect"], "/");

    // The same answer again, with the session it was made in, logs nobody in.
    let replay = app
        .post("/passkeys/login")
        .json(json!({ "credential": phone.login(&options.json(), &handle, 2, ORIGIN) }))
        .with_cookies_from(&options)
        .await;
    replay.assert_status(422);
    assert_eq!(replay.json()["message"], "This passkey can't log you in.");
}

#[laravel::test(app = create_app)]
async fn answers_that_dont_check_out_are_refused(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    let attempt = async |authenticator: &Authenticator, handle: &[u8], counter: u32, origin: &str| {
        let options = app.post("/passkeys/login/options").json(json!({})).await;
        app.post("/passkeys/login")
            .json(json!({ "credential": authenticator.login(&options.json(), handle, counter, origin) }))
            .with_cookies_from(&options)
            .await
    };

    attempt(&phone, &handle, 5, ORIGIN).await.assert_status(200);

    // A counter that didn't go up means a copied key.
    attempt(&phone, &handle, 5, ORIGIN)
        .await
        .assert_status(422)
        .assert_guest();
    // Another site's page can't use it.
    attempt(&phone, &handle, 6, "https://evil.test")
        .await
        .assert_status(422)
        .assert_guest();
    // A key the site never saw, and a handle that isn't the passkey's owner.
    attempt(&Authenticator::new(9), &handle, 6, ORIGIN)
        .await
        .assert_status(422);
    attempt(&phone, &[0; 16], 6, ORIGIN).await.assert_status(422);
    // Without asking for a challenge first.
    let unasked = app
        .post("/passkeys/login")
        .json(
            json!({ "credential": phone.login(&json!({ "publicKey": { "challenge": "AAAA" } }), &handle, 7, ORIGIN) }),
        )
        .await;
    unasked.assert_status(422);

    attempt(&phone, &handle, 6, ORIGIN)
        .await
        .assert_status(200)
        .assert_authenticated_as(&taylor);
}

#[laravel::test(app = create_app)]
async fn users_list_and_remove_only_their_own_passkeys(app: Application) {
    let taylor = user("taylor@example.com").await;
    let abigail = user("abigail@example.com").await;
    let phone = Authenticator::new(7);
    let first = register(&app, &taylor, &phone, "iPhone").await;
    let second = register(&app, &taylor, &Authenticator::new(8), "  ").await;

    // One handle per user, whichever passkey carries it.
    assert_eq!(first, second);

    let list = app.get("/passkeys").acting_as(&taylor).await.json();
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["iPhone", "Passkey"]);
    assert_eq!(app.get("/passkeys").acting_as(&abigail).await.json(), json!([]));

    // The same device can't be added twice.
    let options = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .acting_as(&taylor)
        .await;
    assert_eq!(
        options.json()["publicKey"]["excludeCredentials"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    app.post("/passkeys")
        .json(json!({ "credential": phone.register(&options.json()) }))
        .acting_as(&taylor)
        .with_cookies_from(&options)
        .await
        .assert_status(422);

    // Nor added to another account.
    let options = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .acting_as(&abigail)
        .await;
    app.post("/passkeys")
        .json(json!({ "credential": phone.register(&options.json()) }))
        .acting_as(&abigail)
        .with_cookies_from(&options)
        .await
        .assert_status(422);

    let id = list[0]["id"].as_i64().unwrap();
    app.delete(format!("/passkeys/{id}"))
        .acting_as(&abigail)
        .await
        .assert_status(404);
    app.delete(format!("/passkeys/{id}"))
        .acting_as(&taylor)
        .await
        .assert_status(204);

    // A removed passkey logs nobody in.
    let options = app.post("/passkeys/login/options").json(json!({})).await;
    app.post("/passkeys/login")
        .json(json!({ "credential": phone.login(&options.json(), &first, 1, ORIGIN) }))
        .with_cookies_from(&options)
        .await
        .assert_status(422);
}

#[laravel::test(app = create_app)]
async fn one_answer_sent_twice_at_once_logs_in_once(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    let options = app.post("/passkeys/login/options").json(json!({})).await;
    // Counter 0, as iCloud and Google passkeys send: only the single-use challenge stops a replay.
    let answer = phone.login(&options.json(), &handle, 0, ORIGIN);
    let send = || {
        app.post("/passkeys/login")
            .json(json!({ "credential": answer.clone() }))
            .with_cookies_from(&options)
    };
    let (one, two) = tokio::join!(async { send().await.status() }, async { send().await.status() });
    let mut statuses = [one.as_u16(), two.as_u16()];
    statuses.sort_unstable();

    assert_eq!(statuses, [200, 422]);
}

#[laravel::test(app = create_app)]
async fn guests_cant_add_passkeys(app: Application) {
    let response = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .header("accept", "application/json")
        .await;
    response.assert_status(401);
}

#[laravel::test]
async fn an_origin_without_https_stops_the_boot() {
    let error = configure()
        .with_envs([("PASSKEYS_ORIGINS", "http://lab.test")])
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("must be HTTPS or localhost"), "{error}");
}

#[laravel::test(app = create_app)]
async fn a_challenge_only_counts_in_the_session_that_asked_for_it(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    // The login page open in two tabs: both challenges stay open in the one session.
    let first = app.post("/passkeys/login/options").json(json!({})).await;
    let second = app
        .post("/passkeys/login/options")
        .json(json!({}))
        .with_cookies_from(&first)
        .await;
    let elsewhere = app.post("/passkeys/login/options").json(json!({})).await;

    // Another session can't answer this session's challenge.
    app.post("/passkeys/login")
        .json(json!({ "credential": phone.login(&first.json(), &handle, 1, ORIGIN) }))
        .with_cookies_from(&elsewhere)
        .await
        .assert_status(422)
        .assert_guest();

    app.post("/passkeys/login")
        .json(json!({ "credential": phone.login(&first.json(), &handle, 2, ORIGIN) }))
        .with_cookies_from(&second)
        .await
        .assert_status(200)
        .assert_authenticated_as(&taylor);
}

#[laravel::test(app = create_app)]
async fn a_registration_challenge_belongs_to_the_user_who_asked(app: Application) {
    let taylor = user("taylor@example.com").await;
    let abigail = user("abigail@example.com").await;
    let phone = Authenticator::new(7);

    let options = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .acting_as(&taylor)
        .await;
    app.post("/passkeys")
        .json(json!({ "credential": phone.register(&options.json()) }))
        .acting_as(&abigail)
        .with_cookies_from(&options)
        .await
        .assert_status(422);
    assert_eq!(app.get("/passkeys").acting_as(&abigail).await.json(), json!([]));
}

#[laravel::test(app = create_app)]
async fn a_passkey_the_device_didnt_store_is_refused(app: Application) {
    let taylor = user("taylor@example.com").await;
    let options = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .acting_as(&taylor)
        .await;
    let mut credential = Authenticator::new(7).register(&options.json());
    credential["clientExtensionResults"] = json!({ "credProps": { "rk": false } });

    app.post("/passkeys")
        .json(json!({ "credential": credential }))
        .acting_as(&taylor)
        .with_cookies_from(&options)
        .await
        .assert_status(422);
}

#[laravel::test]
async fn middleware_guards_the_routes_that_change_passkeys() {
    let app = configure_with(
        PasskeysServiceProvider::<User>::new()
            .prefix("/auth/passkeys")
            .middleware(laravel::http::middleware::Throttle::per_minute(1).bucket("test")),
    )
    .create();
    let taylor = app.scope(async || user("taylor@example.com").await).await;
    let ask = || {
        app.post("/auth/passkeys/register/options")
            .json(json!({}))
            .acting_as(&taylor)
    };

    ask().await.assert_status(200);
    ask().await.assert_status(429);
}

#[laravel::test]
async fn without_routes_registers_none() {
    let app = configure_with(PasskeysServiceProvider::<User>::new().without_routes()).create();

    app.get("/passkeys/passkeys.js").await.assert_status(404);
}

#[laravel::test]
async fn a_timeout_outside_the_bounds_stops_the_boot() {
    for timeout in ["29", "601"] {
        let error = configure()
            .with_envs([("PASSKEYS_TIMEOUT", timeout)])
            .create()
            .boot()
            .await
            .expect_err("booting should fail")
            .to_string();

        assert!(error.contains("30 to 600 seconds"), "{error}");
    }
}

#[laravel::test(app = create_app)]
async fn the_script_sets_no_cookies_so_caches_can_share_it(app: Application) {
    let response = app.get("/passkeys/passkeys.js").await;

    response
        .assert_status(200)
        .assert_header("cache-control", "public, max-age=3600")
        .assert_header_missing("set-cookie");
}

#[laravel::test(app = create_app)]
async fn a_passkey_removed_during_its_login_logs_nobody_in(app: Application) {
    let removed = user(REMOVED_MID_LOGIN).await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &removed, &phone, "iPhone").await;

    let options = app.post("/passkeys/login/options").json(json!({})).await;
    app.post("/passkeys/login")
        .json(json!({ "credential": phone.login(&options.json(), &handle, 1, ORIGIN) }))
        .with_cookies_from(&options)
        .await
        .assert_status(422)
        .assert_guest();
}

#[laravel::test(app = create_app)]
async fn a_passkey_used_in_another_sites_frame_cant_log_in(app: Application) {
    let taylor = user("taylor@example.com").await;
    let mut phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;
    phone.cross_origin = true;

    let options = app.post("/passkeys/login/options").json(json!({})).await;
    app.post("/passkeys/login")
        .json(json!({ "credential": phone.login(&options.json(), &handle, 1, ORIGIN) }))
        .with_cookies_from(&options)
        .await
        .assert_status(422)
        .assert_guest();
}

#[laravel::test(app = create_app)]
async fn a_passkey_with_the_longest_id_webauthn_allows_logs_in(app: Application) {
    let taylor = user("taylor@example.com").await;
    let key = Authenticator::with_id_length(7, 1023);
    let handle = register(&app, &taylor, &key, "Security key").await;
    let stored = Passkey::query().first().await.unwrap().unwrap();
    let hex = Sha256::digest(&key.id)
        .iter()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
    assert_eq!(stored.credential_hash, hex);

    let options = app.post("/passkeys/login/options").json(json!({})).await;
    app.post("/passkeys/login")
        .json(json!({ "credential": key.login(&options.json(), &handle, 1, ORIGIN) }))
        .with_cookies_from(&options)
        .await
        .assert_status(200)
        .assert_authenticated_as(&taylor);
}

#[laravel::test(app = create_app)]
async fn a_passkey_id_longer_than_webauthn_allows_is_refused(app: Application) {
    let taylor = user("taylor@example.com").await;
    let options = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .acting_as(&taylor)
        .await;

    app.post("/passkeys")
        .json(json!({ "credential": Authenticator::with_id_length(7, 1024).register(&options.json()) }))
        .acting_as(&taylor)
        .with_cookies_from(&options)
        .await
        .assert_status(422);
    assert_eq!(app.get("/passkeys").acting_as(&taylor).await.json(), json!([]));
}

#[laravel::test(app = create_app)]
async fn a_login_only_redirects_to_a_page_on_this_site(app: Application) {
    let taylor = user("taylor@example.com").await;
    let phone = Authenticator::new(7);
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    let cases = [
        ("https://lab.test/settings?tab=keys", "/settings?tab=keys"),
        (
            "https://lab.test/settings?tab=keys#recovery",
            "/settings?tab=keys#recovery",
        ),
        ("/settings#recovery", "/settings#recovery"),
        ("/\t/evil.test", "/"),
        ("/\n/evil.test", "/"),
        ("/\r\n/evil.test", "/"),
        ("https://lab.test//evil.test", "/"),
        ("/settings", "/settings"),
        ("https://evil.test/settings", "/"),
        ("//evil.test/settings", "/"),
        ("/\\evil.test/settings", "/"),
        ("javascript:alert(1)", "/"),
    ];
    for (counter, (intended, expected)) in (1..).zip(cases) {
        let options = app
            .post("/passkeys/login/options")
            .json(json!({}))
            .with_session(json!({ "url": { "intended": intended } }))
            .await;
        let login = app
            .post("/passkeys/login")
            .json(json!({ "credential": phone.login(&options.json(), &handle, counter, ORIGIN) }))
            .with_cookies_from(&options)
            .await;
        login.assert_status(200);
        assert_eq!(login.json()["redirect"], expected, "{intended}");
    }
}

#[laravel::test]
async fn a_redirect_to_another_site_falls_back_to_the_home_page() {
    let app = configure().with_envs([("PASSKEYS_REDIRECT", "//evil.test")]).create();
    let (taylor, phone) = app
        .scope(async || (user("taylor@example.com").await, Authenticator::new(7)))
        .await;
    let handle = register(&app, &taylor, &phone, "iPhone").await;

    let options = app.post("/passkeys/login/options").json(json!({})).await;
    let login = app
        .post("/passkeys/login")
        .json(json!({ "credential": phone.login(&options.json(), &handle, 1, ORIGIN) }))
        .with_cookies_from(&options)
        .await;
    login.assert_status(200);
    assert_eq!(login.json()["redirect"], "/");
}

#[test]
fn every_origin_must_be_on_the_domain_whatever_its_place() {
    let config = |rp_id: Option<&str>, origins: &[&str]| PasskeysConfig {
        rp_id: rp_id.map(str::to_owned),
        rp_name: None,
        origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
        timeout: 300,
        redirect: "/".into(),
    };

    for rp_id in [None, Some("lab.test")] {
        for origins in [
            ["https://lab.test", "https://evil.test"],
            ["https://evil.test", "https://lab.test"],
            ["https://lab.test", "https://notlab.test"],
        ] {
            let error = config(rp_id, &origins).webauthn(ORIGIN, "Lab");
            assert!(error.is_err(), "{rp_id:?} {origins:?}");
        }
    }
    assert!(
        config(Some("lab.test"), &["https://app.lab.test", "https://lab.test"])
            .webauthn(ORIGIN, "Lab")
            .is_ok()
    );

    // Only http and https count as localhost.
    for origin in ["http://localhost:8000", "https://localhost", "http://app.localhost"] {
        assert!(config(None, &[origin]).webauthn(ORIGIN, "Lab").is_ok(), "{origin}");
    }
    for origin in ["ftp://localhost", "ws://localhost", "http://lab.test"] {
        assert!(config(None, &[origin]).webauthn(ORIGIN, "Lab").is_err(), "{origin}");
    }
}

#[laravel::test(app = create_app)]
async fn a_challenge_a_newer_one_closes_leaves_the_cache(app: Application) {
    let first = app.post("/passkeys/login/options").json(json!({})).await;
    let challenge = first.json()["publicKey"]["challenge"].as_str().unwrap().to_owned();
    let key = format!("passkeys:login:{challenge}");
    assert!(laravel::cache::has(&key).await.unwrap());

    let mut last = first;
    for _ in 0..5 {
        last = app
            .post("/passkeys/login/options")
            .json(json!({}))
            .with_cookies_from(&last)
            .await;
    }

    assert!(!laravel::cache::has(&key).await.unwrap());
}

#[laravel::test(app = create_member_app)]
async fn ids_that_differ_by_a_trailing_space_are_different_owners(app: Application) {
    let member = async |id: &str| {
        create!(Member {
            id: id.to_string(),
            email: format!("{}@example.com", id.trim()),
            password: PasswordHash::from("not-a-password"),
            remember_token: None::<RememberToken>,
        })
        .await
        .unwrap()
    };
    let owner = member("key").await;
    let other = member("key ").await;
    let handle = "00000000-0000-0000-0000-000000000001";
    let passkey = create!(Passkey {
        user_id: owner.id.clone(),
        user_key: Passkey::user_key_of(&owner.id).unwrap(),
        user_handle: handle.to_string(),
        credential_hash: "0".repeat(64),
        name: "iPhone".to_string(),
        credential: "{}".to_string(),
        last_used_at: None::<Timestamp>,
    })
    .await
    .unwrap();

    // The column itself can't tell them apart, as on MariaDB.
    let loose = Passkey::query()
        .filter(Passkey::user_id.eq(other.id.clone()))
        .count()
        .await
        .unwrap();
    assert_eq!(loose, 1);

    assert_eq!(app.get("/passkeys").acting_as(&other).await.json(), json!([]));
    assert_eq!(
        app.get("/passkeys")
            .acting_as(&owner)
            .await
            .json()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    app.delete(format!("/passkeys/{}", passkey.id))
        .acting_as(&other)
        .await
        .assert_status(404);
    // A new passkey for the other member gets a handle of its own.
    let options = app
        .post("/passkeys/register/options")
        .json(json!({}))
        .acting_as(&other)
        .await;
    options.assert_status(200);
    assert!(options.json()["publicKey"]["user"]["id"].is_string());
    assert_ne!(
        options.json()["publicKey"]["user"]["id"],
        URL_SAFE_NO_PAD.encode(uuid_bytes(handle))
    );
}

fn uuid_bytes(uuid: &str) -> Vec<u8> {
    let hex = uuid.replace('-', "");
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}
