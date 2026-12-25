//! OpenID Connect sign-ins through the routes, against a fake identity provider: discovery, the
//! redirect's parameters, PKCE, the state's binding to the browser and the connection, the ID
//! token's signature and claims, key rotation, RFC 9207's issuer, and the addresses the package
//! refuses to fetch.

mod common;

use common::*;
use laravel::event;
use laravel::prelude::*;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use laravel_sso::ClientAuth;
use laravel_sso::events::{LoginFailed, LoginSucceeded};
use laravel_sso::prelude::*;
use serde_json::{Value, json};

/// A change to what the identity provider signs.
type Change<'a> = dyn Fn(&Idp) + 'a;

fn now() -> i64 {
    NOW.parse::<Timestamp>().unwrap().as_second()
}

#[tokio::test]
async fn people_sign_in_through_discovery_and_a_verified_id_token() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let http = cluster.app().scope(async || idp.fake()).await;
    let events = cluster.app().scope(async || event::fake()).await;
    let connection = cluster.connection(&idp).await;

    let redirect = cluster.redirect(&connection, None).await;
    redirect
        .assert_redirect()
        .assert_cookie_present("laravel_sso");
    let sent = query(redirect.header("location").unwrap());
    assert_eq!(sent["client_id"], "acme-app");
    assert_eq!(
        sent["redirect_uri"],
        format!("{ORIGIN}/sso/{}/callback", connection.id)
    );
    assert_eq!(sent["response_type"], "code");
    assert_eq!(sent["scope"], "openid email profile groups");
    assert_eq!(sent["code_challenge_method"], "S256");
    for random in ["state", "nonce", "code_challenge"] {
        assert_eq!(sent[random].len(), 43, "{random}: {}", sent[random]);
    }
    assert_ne!(sent["state"], sent["nonce"]);
    let hinted = cluster
        .get(
            0,
            format!(
                "/sso/{}/redirect?login_hint=dana%40acme.test",
                connection.id
            ),
        )
        .await;
    assert_eq!(
        query(hinted.header("location").unwrap())["login_hint"],
        "dana@acme.test"
    );

    let signed_in = cluster
        .get(0, idp.approve(&redirect))
        .with_cookies_from(&redirect)
        .await;
    signed_in.assert_ok().assert_json(json!({
        "connection": connection.id,
        "organization": connection.organization_id,
        "id": "00u-dana",
        "name": "Dana Scully",
        "email": "dana@acme.test",
        "verified_email": "dana@acme.test",
        "groups": ["approvers", "requesters"],
        "access_token": "access-token",
        "intended": null,
    }));
    assert_eq!(signed_in.json()["raw"]["iss"], "https://idp.example.com");

    // The fake's token endpoint checked the code, the redirect URI and the PKCE verifier; the
    // credentials went as Basic, form-encoded first as RFC 6749 2.3.1 says, and not in the form.
    http.assert_sent(|request| {
        request.url() == "https://idp.example.com/token"
            && request
                .header("authorization")
                .is_some_and(|value| value.starts_with("Basic "))
            && !String::from_utf8_lossy(request.body()).contains("client_secret")
    });
    events.assert_dispatched_where::<LoginSucceeded>(|event| {
        event.connection_id == connection.id && event.subject == "00u-dana"
    });
    events.assert_not_dispatched::<LoginFailed>();
}

#[tokio::test]
async fn the_secret_goes_in_the_form_for_a_client_registered_so() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster
        .connection_with(idp.oidc().client_auth(ClientAuth::ClientSecretPost))
        .await;

    cluster.sign_in(&connection, &idp).await.assert_ok();
    http.assert_sent(|request| {
        request.url() == "https://idp.example.com/token"
            && request.header("authorization").is_none()
            && String::from_utf8_lossy(request.body())
                .contains("client_secret=s3cr3t%2B%2F%3D%3A%25")
    });
}

#[tokio::test]
async fn an_email_counts_as_verified_only_when_the_identity_provider_says_so() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;

    for (verified, expected) in [
        (json!(false), Value::Null),
        (json!("true"), json!("dana@acme.test")),
        (Value::Null, Value::Null),
    ] {
        idp.claims(json!({ "email_verified": verified }));
        let signed_in = cluster.sign_in(&connection, &idp).await;
        signed_in.assert_ok();
        assert_eq!(signed_in.json()["email"], "dana@acme.test");
        assert_eq!(
            signed_in.json()["verified_email"],
            expected,
            "email_verified: {verified}"
        );
    }
}

#[tokio::test]
async fn a_state_works_once_in_its_browser_at_its_connection_for_ten_minutes() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let events = cluster.app().scope(async || event::fake()).await;
    let connection = cluster.connection(&idp).await;
    let other = cluster.connection(&idp).await;

    // Twice...
    let redirect = cluster.redirect(&connection, None).await;
    let callback = idp.approve(&redirect);
    cluster
        .get(0, &callback)
        .with_cookies_from(&redirect)
        .await
        .assert_ok();
    let again = cluster.get(0, &callback).with_cookies_from(&redirect).await;
    again
        .assert_forbidden()
        .assert_see("The sign-in has expired. Please try again.");
    refused(&again, "sso.invalid_state", "no sign-in has its state");

    // ...from another browser, as a link someone else made, or with no cookie at all, which
    // doesn't use it up for its own browser...
    let redirect = cluster.redirect(&connection, None).await;
    let elsewhere = cluster.redirect(&connection, None).await;
    let callback = idp.approve(&redirect);
    let forged = cluster
        .get(0, &callback)
        .with_cookies_from(&elsewhere)
        .await;
    refused(&forged, "sso.invalid_state", "another browser");
    refused(
        &cluster.get(0, &callback).await,
        "sso.invalid_state",
        "another browser",
    );
    cluster
        .get(0, &callback)
        .with_cookies_from(&redirect)
        .await
        .assert_ok();

    // ...at another connection's callback...
    let redirect = cluster.redirect(&connection, None).await;
    let callback = idp
        .approve(&redirect)
        .replace(&connection.id.to_string(), &other.id.to_string());
    let crossed = cluster.get(0, callback).with_cookies_from(&redirect).await;
    refused(&crossed, "sso.invalid_state", "another connection");

    // ...with a made-up state or none...
    let redirect = cluster.redirect(&connection, None).await;
    let made_up = idp.answer(&redirect, |code, _| format!("code={code}&state=made-up"));
    refused(
        &cluster.get(0, made_up).with_cookies_from(&redirect).await,
        "sso.invalid_state",
        "no sign-in",
    );
    let stateless = idp.answer(&redirect, |code, _| format!("code={code}"));
    refused(
        &cluster.get(0, stateless).with_cookies_from(&redirect).await,
        "sso.invalid_state",
        "no state",
    );

    // ...or 10 minutes on, its cookie sent all the same.
    let cookie = redirect.cookie("laravel_sso").unwrap();
    let callback = idp.approve(&redirect);
    cluster.travel_to("2027-01-04T09:10:00Z");
    let late = cluster
        .get(0, &callback)
        .cookie("laravel_sso", &cookie)
        .await;
    refused(&late, "sso.invalid_state", "over 10 minutes ago");

    events.assert_dispatched_where::<LoginFailed>(|event| {
        event.connection_id == connection.id && event.code == "sso.invalid_state"
    });
}

#[tokio::test]
async fn sign_ins_in_two_tabs_of_one_browser_both_finish() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;

    let first = cluster.redirect(&connection, None).await;
    let second = cluster.redirect(&connection, Some(&first)).await;
    assert_eq!(first.cookie("laravel_sso"), second.cookie("laravel_sso"));
    let (first_callback, second_callback) = (idp.approve(&first), idp.approve(&second));
    cluster
        .get(0, second_callback)
        .with_cookies_from(&second)
        .await
        .assert_ok();
    cluster
        .get(0, first_callback)
        .with_cookies_from(&first)
        .await
        .assert_ok();
}

#[tokio::test]
async fn an_id_token_that_fails_verification_signs_no_one_in() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let events = cluster.app().scope(async || event::fake()).await;
    let connection = cluster.connection(&idp).await;
    let now = now();
    let cases: [(&str, &Change<'_>, &str); 14] = [
        (
            "another issuer",
            &|idp| idp.claims(json!({ "iss": "https://evil.example.com" })),
            "issued by",
        ),
        (
            "another client",
            &|idp| idp.claims(json!({ "aud": "other-app" })),
            "not this client",
        ),
        (
            "issued to another client",
            &|idp| idp.claims(json!({ "aud": ["acme-app", "other-app"], "azp": "other-app" })),
            "issued to",
        ),
        (
            "expired",
            &|idp| idp.claims(json!({ "exp": now - 61 })),
            "expired",
        ),
        (
            "issued in the future",
            &|idp| idp.claims(json!({ "iat": now + 120 })),
            "future",
        ),
        (
            "not valid yet",
            &|idp| idp.claims(json!({ "nbf": now + 120 })),
            "isn't valid yet",
        ),
        (
            "another sign-in's nonce",
            &|idp| idp.claims(json!({ "nonce": "replayed" })),
            "nonce",
        ),
        (
            "no nonce",
            &|idp| idp.claims(json!({ "nonce": null })),
            "nonce",
        ),
        (
            "no subject",
            &|idp| idp.claims(json!({ "sub": null })),
            "no subject",
        ),
        (
            "a broken signature",
            &|idp| idp.signature("AAAA"),
            "signature",
        ),
        (
            "no signature",
            &|idp| {
                idp.header(json!({ "alg": "none" }));
                idp.signature("");
            },
            "`none`",
        ),
        // The public key as an HMAC secret, the classic algorithm confusion...
        (
            "HS256",
            &|idp| idp.header(json!({ "alg": "HS256" })),
            "HS256",
        ),
        (
            "a critical extension",
            &|idp| idp.header(json!({ "crit": ["exp"] })),
            "crit",
        ),
        (
            "a key it never published",
            &|idp| idp.sign_with_unpublished("key-evil"),
            "key-evil",
        ),
    ];

    for (case, change, reason) in cases {
        idp.reset();
        change(&idp);
        let response = cluster.sign_in(&connection, &idp).await;
        response
            .assert_forbidden()
            .assert_see("The sign-in couldn't be verified.")
            .assert_dont_see("00u-dana");
        response.assert_error_where(|error: &Error| {
            error.code() == "sso.invalid_token" && error.hint().contains(reason)
                || panic!("{case}: {error:?}")
        });
    }
    events.assert_not_dispatched::<LoginSucceeded>();
}

/// Two tenants' connections at one issuer, as at a multi-tenant identity provider, each with a
/// client of its own: a token the issuer signed for one client signs no one in at the other's
/// connection, though it's for that sign-in in every other way.
#[tokio::test]
async fn a_token_for_another_tenant_s_client_at_the_same_issuer_signs_no_one_in() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let acme = cluster.connection(&idp).await;
    let globex = cluster
        .connection_with(Oidc::new(&idp.issuer, "globex-app", &idp.client_secret))
        .await;

    // Globex's sign-in, answered with Acme's client's token for its nonce...
    let redirect = cluster.redirect(&globex, None).await;
    let nonce = query(redirect.header("location").unwrap())["nonce"].clone();
    let token = cluster.app().scope(async || idp.id_token(&nonce)).await;
    idp.token_answer(
        200,
        json!({ "access_token": "access-token", "token_type": "Bearer", "id_token": token }),
    );
    let response = cluster
        .get(0, idp.approve(&redirect))
        .with_cookies_from(&redirect)
        .await;
    response.assert_forbidden();
    refused(&response, "sso.invalid_token", "not this client");

    // ...which Acme's own sign-in takes.
    idp.reset();
    cluster.sign_in(&acme, &idp).await.assert_ok();
}

/// A refusal's hint has what the callback or the identity provider sent, so it's logged on one
/// line, or anyone could start a sign-in and write log lines of their own.
#[tokio::test]
async fn a_refusal_is_logged_on_one_line_whatever_the_callback_says() {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);
    impl Write for Logs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // The process's subscriber, as a thread's own misses events at callsites other tests' threads
    // met first, and no other test here sets one...
    let logs = Logs::default();
    let writer = logs.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    )
    .unwrap();
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;

    let redirect = cluster.redirect(&connection, None).await;
    let callback = idp.answer(&redirect, |_, state| {
        format!(
            "error=server_error&error_description={}&state={state}",
            urlencode("down\n2027-01-04T09:00:00Z  INFO forged: dana signed in")
        )
    });
    cluster
        .get(0, callback)
        .with_cookies_from(&redirect)
        .await
        .assert_status(502);
    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("`server_error`: down 2027-01-04T09:00:00Z  INFO forged"),
        "{logged}"
    );
    assert!(
        !logged
            .lines()
            .any(|line| line.starts_with("2027-01-04T09:00:00Z")),
        "{logged}"
    );
}

#[tokio::test]
async fn a_rotated_key_is_fetched_once_a_minute_at_most() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let fetched = || {
        http.sent()
            .iter()
            .filter(|request| request.url().ends_with("/jwks"))
            .count()
    };

    cluster.sign_in(&connection, &idp).await.assert_ok();
    cluster.sign_in(&connection, &idp).await.assert_ok();
    assert_eq!(fetched(), 1, "the keys are cached");

    // A new key's kid isn't in the cached keys, so they're fetched again...
    idp.rotate("key-2");
    cluster.sign_in(&connection, &idp).await.assert_ok();
    assert_eq!(fetched(), 2);

    // ...but not again within the minute, so made-up kids can't make the server fetch them on
    // every request...
    idp.sign_with_unpublished("key-3");
    let response = cluster.sign_in(&connection, &idp).await;
    refused(&response, "sso.invalid_token", "key-3");
    assert_eq!(fetched(), 2);

    // ...and once the minute is over.
    idp.publish_all();
    cluster.travel_to("2027-01-04T09:01:01Z");
    cluster.sign_in(&connection, &idp).await.assert_ok();
    assert_eq!(fetched(), 3);
}

#[tokio::test]
async fn a_callback_naming_another_issuer_is_refused_as_a_mix_up() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let sign_in = async |iss: Option<&str>| {
        let redirect = cluster.redirect(&connection, None).await;
        let callback = idp.answer(&redirect, |code, state| match iss {
            Some(iss) => format!("code={code}&state={state}&iss={}", urlencode(iss)),
            None => format!("code={code}&state={state}"),
        });
        cluster.get(0, callback).with_cookies_from(&redirect).await
    };

    // Named by any identity provider, it must be this one...
    refused(
        &sign_in(Some("https://evil.example.com")).await,
        "sso.invalid_token",
        "names the issuer",
    );
    sign_in(Some("https://idp.example.com")).await.assert_ok();
    sign_in(None).await.assert_ok();

    // ...and named every time by one that says it names it (RFC 9207).
    idp.discovery(json!({ "authorization_response_iss_parameter_supported": true }));
    cluster
        .app()
        .scope(async || laravel::cache::flush().await)
        .await
        .unwrap();
    refused(
        &sign_in(None).await,
        "sso.invalid_token",
        "doesn't name its issuer",
    );
    sign_in(Some("https://idp.example.com")).await.assert_ok();
}

#[tokio::test]
async fn the_identity_provider_s_answers_other_than_tokens() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let events = cluster.app().scope(async || event::fake()).await;
    let connection = cluster.connection(&idp).await;
    let answer = async |make: &dyn Fn(&str, &str) -> String| {
        let redirect = cluster.redirect(&connection, None).await;
        let callback = idp.answer(&redirect, make);
        let response = cluster.get(0, &callback).with_cookies_from(&redirect).await;
        // Each uses its state up...
        refused(
            &cluster.get(0, &callback).with_cookies_from(&redirect).await,
            "sso.invalid_state",
            "no sign-in",
        );
        response
    };

    let cancelled = answer(&|_, state| format!("error=access_denied&state={state}")).await;
    cancelled
        .assert_forbidden()
        .assert_see("The sign-in was cancelled.");
    refused(&cancelled, "sso.denied", "cancelled");
    let failed =
        answer(&|_, state| format!("error=server_error&error_description=down&state={state}"))
            .await;
    failed.assert_status(502);
    refused(&failed, "sso.provider", "`server_error`: down");
    refused(
        &answer(&|_, state| format!("state={state}")).await,
        "sso.provider",
        "no code",
    );

    idp.token_answer(400, json!({ "error": "invalid_grant" }));
    refused(
        &cluster.sign_in(&connection, &idp).await,
        "sso.provider",
        "HTTP 400 with `invalid_grant`",
    );
    idp.token_answer(
        200,
        json!({ "access_token": "access-token", "token_type": "Bearer" }),
    );
    refused(
        &cluster.sign_in(&connection, &idp).await,
        "sso.provider",
        "no ID token",
    );

    events.assert_dispatched_where::<LoginFailed>(|event| event.code == "sso.denied");
    events.assert_dispatched_where::<LoginFailed>(|event| event.code == "sso.provider");
}

#[tokio::test]
async fn a_json_request_gets_the_message_and_code_and_the_hint_while_debugging() {
    for debug in [false, true] {
        let cluster = cluster_with(1, |url, _| {
            application(url, SsoServiceProvider::new()).with_env("APP_DEBUG", debug.to_string())
        })
        .await;
        let idp = Idp::new();
        let _http = cluster.app().scope(async || idp.fake()).await;
        let connection = cluster.connection(&idp).await;

        let response = cluster
            .get(
                0,
                format!("/sso/{}/callback?code=x&state=made-up", connection.id),
            )
            .header("accept", "application/json")
            .await;
        response
            .assert_forbidden()
            .assert_json_path("message", "The sign-in has expired. Please try again.")
            .assert_json_path("code", "sso.invalid_state");
        if debug {
            response.assert_json_path_where("hint", |hint: String| {
                hint.contains("no sign-in has its state")
            });
        } else {
            response.assert_json_missing_path("hint");
        }
    }
}

#[tokio::test]
async fn an_inertia_visit_leaves_for_the_identity_provider_with_a_409() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;

    let response = cluster
        .get(0, format!("/sso/{}/redirect", connection.id))
        .header("x-inertia", "true")
        .await;
    response
        .assert_conflict()
        .assert_header_contains("x-inertia-location", "https://idp.example.com/authorize?")
        .assert_cookie_present("laravel_sso");
}

#[tokio::test]
async fn the_page_the_guest_was_on_comes_back_if_it_s_on_this_site() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let intended = async |url: &str| {
        let remembered = cluster.get(0, format!("/remember?url={url}")).await;
        remembered.assert_ok();
        let redirect = cluster.redirect(&connection, Some(&remembered)).await;
        let signed_in = cluster
            .get(0, idp.approve(&redirect))
            .with_cookies_from(&redirect)
            .await;
        signed_in.assert_ok();
        signed_in.json()["intended"].clone()
    };

    assert_eq!(
        intended("http://localhost/approvals/7").await,
        "http://localhost/approvals/7"
    );
    // A prefix isn't enough: reqit's check took the first of these...
    for elsewhere in [
        "http://localhost.evil.example/approvals",
        "https://localhost/approvals",
        "http://localhost:8080/approvals",
        "javascript:alert(1)",
        "//evil.example/approvals",
    ] {
        assert_eq!(intended(elsewhere).await, Value::Null, "{elsewhere}");
    }
}

#[tokio::test]
async fn an_inactive_or_unknown_connection_has_no_sign_in() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let mut connection = cluster.connection(&idp).await;

    cluster
        .on(0, async || connection.disable().await)
        .await
        .unwrap();
    let response = cluster.redirect(&connection, None).await;
    response.assert_not_found();
    refused(&response, "sso.connection_not_found", "in reach");
    let unknown = cluster
        .get(0, format!("/sso/{}/redirect", laravel::str::uuid7()))
        .await;
    unknown.assert_not_found();
}

#[tokio::test]
async fn a_discovery_document_must_name_its_issuer_and_safe_endpoints() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;

    for (changes, reason) in [
        (
            json!({ "issuer": "https://evil.example.com" }),
            "names the issuer https://evil.example.com",
        ),
        (
            json!({ "issuer": "https://idp.example.com/" }),
            "names the issuer https://idp.example.com/",
        ),
        (
            json!({ "token_endpoint": "https://169.254.169.254/latest/meta-data" }),
            "private network",
        ),
        (
            json!({ "jwks_uri": "http://idp.example.com/jwks" }),
            "isn't https",
        ),
        (
            json!({ "authorization_endpoint": "https://user:pass@idp.example.com/authorize" }),
            "user name or password",
        ),
    ] {
        idp.reset();
        idp.discovery(changes);
        let response = cluster.redirect(&connection, None).await;
        response
            .assert_status(502)
            .assert_cookie_missing("laravel_sso");
        refused(&response, "sso.provider", reason);
    }
    http.assert_not_sent(|request| request.url().contains("169.254"));
}

#[tokio::test]
async fn a_check_fetches_discovery_and_keys_afresh() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let mut connection = cluster.connection(&idp).await;
    assert!(connection.tested_at.is_none());

    cluster
        .on(0, async || connection.check().await)
        .await
        .unwrap();
    assert_eq!(connection.tested_at, Some(NOW.parse().unwrap()));

    idp.discovery(json!({ "issuer": "https://elsewhere.example.com" }));
    let error = error(cluster.on(0, async || connection.check().await).await);
    assert_eq!(error.code(), "sso.check_failed");
    assert!(
        error
            .hint()
            .contains("names the issuer https://elsewhere.example.com"),
        "{}",
        error.hint()
    );
}

#[tokio::test]
async fn an_issuer_must_be_https_on_the_public_internet() {
    let cluster = cluster().await;
    let create = async |issuer: &str| {
        cluster
            .on(0, async || {
                Connection::create("Acme IdP", Oidc::new(issuer, "app", "secret")).await
            })
            .await
    };

    for (issuer, reason) in [
        ("http://idp.example.com", "isn't https"),
        ("https://127.0.0.1", "private network"),
        ("https://[::1]:8443", "private network"),
        ("https://169.254.169.254", "private network"),
        ("https://10.0.0.7/realms/acme", "private network"),
        // Loopback as one number, in hex, and NAT64's way to the metadata service...
        ("https://2130706433", "private network"),
        ("https://0x7f.0.0.1", "private network"),
        ("https://[64:ff9b::a9fe:a9fe]", "private network"),
        (
            "https://admin:secret@idp.example.com",
            "user name or password",
        ),
        ("file:///etc/passwd", "isn't https"),
        ("not a url", "relative URL"),
    ] {
        let error = error(create(issuer).await);
        assert_eq!(error.code(), "sso.unsafe_url", "{issuer}");
        assert!(error.hint().contains(reason), "{issuer}: {}", error.hint());
        // The admin sees what an address needs, whichever it lacks, and no more...
        assert_eq!(
            error.to_string(),
            "Use the identity provider's https address on the public internet, without a user name or password.",
            "{issuer}"
        );
    }
    for (issuer, field) in [
        ("https://idp.example.com?tenant=acme", "issuer"),
        ("https://idp.example.com#acme", "issuer"),
    ] {
        let error = error(create(issuer).await);
        assert!(
            matches!(error, Error::InvalidSettings { field: name, .. } if name == field),
            "{issuer}: {error:?}"
        );
    }
    create("https://login.example.com/realms/acme")
        .await
        .unwrap();

    // A name on the server's own network passes as it's saved, as names move, and fails as it's
    // fetched, in words that don't say where it points...
    let mut inside = create("https://localhost/realms/acme").await.unwrap();
    let failed = error(cluster.on(0, async || inside.check().await).await);
    assert_eq!(failed.code(), "sso.check_failed");
    let shown = failed.to_string();
    assert!(shown.contains("public internet"), "{shown}");
    assert!(
        !shown.contains("127.0.0.1") && !shown.contains("::1"),
        "{shown}"
    );
}

#[tokio::test]
async fn an_application_may_allow_identity_providers_in_development() {
    let cluster = cluster_with(1, |url, _| {
        application(url, SsoServiceProvider::new().allow_local_idps(true))
    })
    .await;

    for issuer in [
        "http://localhost:8080/realms/acme",
        "http://keycloak:8080/realms/acme",
        "https://10.0.0.7",
    ] {
        cluster
            .on(0, async || {
                Connection::create("Dev IdP", Oidc::new(issuer, "app", "secret")).await
            })
            .await
            .unwrap_or_else(|error| panic!("{issuer}: {error}"));
    }
}

fn logout_routes(route: &mut Router) {
    route.get("/sso/{connection}/logout", logout);
}

/// Out of the identity provider too, as a sign-out route does once it's signed them out here.
async fn logout(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    let connection = Connection::find_or_fail(id).await?;
    Ok(Redirect::to(
        connection.logout_url(&request, "/login").await?,
    ))
}

/// RP-initiated logout: an identity provider with an end-session endpoint signs them out there,
/// then sends them back; without one, as with SAML, they're back at once.
#[tokio::test]
async fn signing_out_goes_through_the_identity_provider_s_end_session_endpoint() {
    let cluster = cluster_with(1, |url, _| {
        application(url, SsoServiceProvider::new()).with_routing(|routing, _| {
            routing.web(|route| guests(route, logout_routes));
        })
    })
    .await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let mut connection = cluster.connection(&idp).await;
    let saml = cluster.saml_connection(SamlIdp::new().saml()).await;
    let logout = async |connection: &Connection| {
        let response = cluster
            .get(0, format!("/sso/{}/logout", connection.id))
            .await;
        response.assert_redirect();
        response.header("location").unwrap().to_owned()
    };
    let back = format!("{ORIGIN}/login");

    assert_eq!(logout(&connection).await, back);
    assert_eq!(logout(&saml).await, back);

    idp.discovery(
        json!({ "end_session_endpoint": "https://idp.example.com/logout?ui_locales=en" }),
    );
    cluster
        .on(0, async || connection.check().await)
        .await
        .unwrap();
    assert_eq!(
        logout(&connection).await,
        format!(
            "https://idp.example.com/logout?ui_locales=en&client_id=acme-app&post_logout_redirect_uri={}",
            urlencode(&back)
        )
    );

    // It's an endpoint of the identity provider's like the others, checked as they are.
    idp.discovery(json!({ "end_session_endpoint": "http://idp.example.com/logout" }));
    let failed = error(cluster.on(0, async || connection.check().await).await);
    assert!(failed.hint().contains("isn't https"), "{}", failed.hint());
}
