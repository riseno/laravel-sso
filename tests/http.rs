//! The package over HTTP: each refusal's status, message and code to a JSON client, with the hint
//! in debug mode alone and never on a page; the sign-in cookie's flags; the callback on the host
//! each tenant signs in at, which `TrustHosts` keeps to the application's own; and a callback the
//! identity provider posts, which the CSRF check lets through once its path is exempted.

mod common;

use common::*;
use laravel::http::middleware::PreventRequestForgery;
use laravel::prelude::*;
use laravel::str::Uuid;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_sso::prelude::*;

/// Every refusal, with its status and code.
fn refusals() -> Vec<(Error, u16, &'static str)> {
    let connection = Uuid::nil();
    let reason = "the reason 0193".to_owned();
    vec![
        (
            Error::ConnectionNotFound { connection },
            404,
            "sso.connection_not_found",
        ),
        (
            Error::WrongDriver {
                connection,
                driver: laravel_sso::Driver::Oidc,
            },
            404,
            "sso.wrong_driver",
        ),
        (
            Error::InvalidSettings {
                field: "issuer",
                reason: reason.clone(),
            },
            422,
            "sso.invalid_settings",
        ),
        (
            Error::UnsafeUrl {
                url: "https://10.0.0.7".to_owned(),
                reason: reason.clone(),
            },
            422,
            "sso.unsafe_url",
        ),
        (
            Error::CheckFailed {
                connection,
                reason: reason.clone(),
            },
            422,
            "sso.check_failed",
        ),
        (Error::Denied { connection }, 403, "sso.denied"),
        (
            Error::InvalidState {
                connection,
                reason: "the reason 0193",
            },
            403,
            "sso.invalid_state",
        ),
        (
            Error::InvalidToken {
                connection,
                reason: reason.clone(),
            },
            403,
            "sso.invalid_token",
        ),
        (
            Error::InvalidResponse {
                connection,
                reason: reason.clone(),
            },
            403,
            "sso.invalid_response",
        ),
        (Error::Replayed { connection }, 403, "sso.replayed"),
        (
            Error::MissingClaim {
                connection,
                claim: "an email".to_owned(),
            },
            403,
            "sso.missing_claim",
        ),
        (
            Error::IdentityTaken {
                connection,
                subject: "00u-dana".to_owned(),
            },
            409,
            "sso.identity_taken",
        ),
        (Error::Provider { connection, reason }, 502, "sso.provider"),
    ]
}

async fn refuse(Params(n): Params<usize>) -> laravel::Result<()> {
    Err(refusals().swap_remove(n).0.into())
}

fn refusing(debug: bool) -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("APP_DEBUG", debug.to_string())
        .with_providers(|providers| {
            providers.add(SsoServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/refused/{n}", refuse);
            });
        })
        .create()
}

#[tokio::test]
async fn every_refusal_answers_its_status_message_and_code() {
    for debug in [false, true] {
        let app = refusing(debug);
        for (n, (error, status, code)) in refusals().into_iter().enumerate() {
            let refused = app
                .get(format!("/refused/{n}"))
                .header("accept", "application/json")
                .await;
            refused.assert_status(status);
            let mut expected = serde_json::json!({ "message": error.to_string(), "code": code });
            if debug {
                expected["hint"] = error.hint().into();
            }
            assert_eq!(refused.json(), expected, "{error:?}");
        }
    }
}

/// The hint says which check failed, so a page shows the short message alone, in debug mode too:
/// a sign-in's refusal says nothing of why, and only the settings' own say what to fix.
#[tokio::test]
async fn a_page_never_shows_the_hint() {
    for debug in [false, true] {
        let app = refusing(debug);
        for (n, (error, status, _)) in refusals().into_iter().enumerate() {
            let page = app.get(format!("/refused/{n}")).await;
            page.assert_status(status).assert_dont_see(&error.hint());
            if status != 422 {
                page.assert_dont_see("0193");
            }
        }
    }
}

/// The value of the `laravel_sso` cookie's `Set-Cookie` header.
fn browser_cookie(response: &TestResponse) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("laravel_sso="))
        .expect("the browser cookie")
        .to_owned()
}

/// Over https the cookie is `SameSite=None` and `Secure`, so a SAML response the identity provider
/// posts across sites carries it; over plain http, where a browser drops `SameSite=None` without
/// `Secure`, it's `Lax`.
#[tokio::test]
async fn the_sign_in_cookie_crosses_sites_over_https_alone() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;

    let plain = browser_cookie(&cluster.redirect(&connection, None).await);
    assert!(
        plain.contains("HttpOnly") && plain.contains("SameSite=Lax"),
        "{plain}"
    );
    assert!(!plain.contains("Secure"), "{plain}");

    let redirect = cluster
        .get(
            0,
            format!("https://localhost/sso/{}/redirect", connection.id),
        )
        .await;
    let secure = browser_cookie(&redirect);
    for flag in ["HttpOnly", "Secure", "SameSite=None"] {
        assert!(secure.contains(flag), "{flag}: {secure}");
    }
    let callback = idp.approve_url(&redirect);
    assert!(
        callback.starts_with(&format!(
            "https://localhost/sso/{}/callback?",
            connection.id
        )),
        "{callback}"
    );
    cluster
        .get(0, callback)
        .with_cookies_from(&redirect)
        .await
        .assert_ok();
}

/// The callback URL is on the host the sign-in started at, so each tenant's subdomain or domain
/// has its own. `TrustHosts` refuses a host the application isn't served at before anything
/// else, and a forwarded host from a proxy it doesn't trust is dropped.
#[tokio::test]
async fn each_tenant_signs_in_at_its_own_host_and_no_other() {
    let cluster = cluster_with(1, |url, _| {
        application(url, SsoServiceProvider::new()).with_env("APP_ENV", "production")
    })
    .await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let redirect_uri = |response: &TestResponse| {
        query(response.header("location").expect("a redirect"))["redirect_uri"].clone()
    };

    // At Acme's subdomain, which with the `organization` feature names Acme...
    let redirect = cluster
        .app()
        .get(format!(
            "http://acme.localhost/sso/{}/redirect",
            connection.id
        ))
        .await;
    assert_eq!(
        redirect_uri(&redirect),
        format!("http://acme.localhost/sso/{}/callback", connection.id)
    );
    cluster
        .app()
        .get(idp.approve_url(&redirect))
        .with_cookies_from(&redirect)
        .await
        .assert_ok();

    // ...but not at a host the application isn't served at...
    cluster
        .get(
            0,
            format!("http://evil.example/sso/{}/redirect", connection.id),
        )
        .await
        .assert_status(400)
        .assert_cookie_missing("laravel_sso");

    // ...nor one a client says it was forwarded from.
    let forwarded = cluster
        .get(0, format!("/sso/{}/redirect", connection.id))
        .header("x-forwarded-host", "evil.example")
        .await;
    assert_eq!(
        redirect_uri(&forwarded),
        format!("{ORIGIN}/sso/{}/callback", connection.id)
    );
}

fn posted_routes(route: &mut Router) {
    #[cfg(feature = "organization")]
    route
        .middleware(laravel_organization::IdentifyOrganization::guests())
        .group(posted_route);
    #[cfg(not(feature = "organization"))]
    posted_route(route);
}

fn posted_route(route: &mut Router) {
    route.post("/sso/{connection}/callback", posted);
}

async fn posted(Params(id): Params<Uuid>, request: Request) -> laravel::Result<String> {
    Ok(Connection::find_active(id).await?.user(&request).await?.id)
}

/// A callback posted from the identity provider's site, as SAML's ACS is, has no CSRF token, so
/// the framework's check refuses it until the path is exempted. The sign-in waits, unused.
#[tokio::test]
async fn a_callback_posted_across_sites_needs_its_path_exempted_from_csrf() {
    let cluster = cluster_with(2, |url, i| {
        let app = application(url, SsoServiceProvider::new()).with_routing(|routing, _| {
            routing.web(posted_routes);
        });
        if i == 0 {
            return app;
        }
        app.with_middleware(|middleware, _| {
            middleware.replace(PreventRequestForgery::new().except(["sso/*/callback"]));
        })
    })
    .await;
    let idp = Idp::new();
    let _fakes = [
        cluster.apps[0].scope(async || idp.fake()).await,
        cluster.apps[1].scope(async || idp.fake()).await,
    ];
    let connection = cluster.connection(&idp).await;
    let redirect = cluster.redirect(&connection, None).await;
    let callback = idp.approve(&redirect);
    let post = |i: usize| {
        let request = cluster.apps[i].post(callback.clone());
        #[cfg(feature = "organization")]
        let request = request.header("x-organization", "acme");
        request
            .header("sec-fetch-site", "cross-site")
            .with_cookies_from(&redirect)
    };

    post(0)
        .await
        .assert_forbidden()
        .assert_header("x-csrf-error", "token-mismatch");
    post(1).await.assert_ok().assert_see("00u-dana");
}
