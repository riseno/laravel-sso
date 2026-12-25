//! PostgreSQL's row-level security, as an application's role that isn't a superuser and has no
//! BYPASSRLS: sign-ins go through the policies, which keep one organization's connections and
//! sign-ins from another's where the guard is off, and an export and a purge work through them.
//! Each request runs in a transaction there, which a handler's error rolls back, the sign-in it
//! claimed with it, and which a replayed SAML assertion's refusal doesn't abort. Elsewhere
//! `rls::enable` does nothing, and there's nothing to prove.

#![cfg(feature = "organization")]

mod common;

use common::*;
use laravel::db;
use laravel::http::middleware::PreventRequestForgery;
use laravel::prelude::*;
use laravel::storage;
use laravel::str::Uuid;
use laravel::testing::TestResponse;
use laravel_organization::{
    IdentifyOrganization, OrganizationServiceProvider, rls, without_organization_scope,
};
use laravel_sso::prelude::*;

laravel::db::migrations!(fn rls_migrations = "tests/rls-migrations");

fn postgres() -> bool {
    std::env::var("TEST_DATABASE_URL").is_ok_and(|url| url.starts_with("postgres"))
}

/// One server, with row-level security on the package's tables and the sign-in routes, and
/// `/sso/{connection}/answered`, whose handler answers a refusal with a redirect, by GET or, for
/// SAML, by POST outside CSRF protection.
async fn secured() -> Cluster {
    cluster_with(1, |url, _| {
        organization_application(url, OrganizationServiceProvider::new().row_level_security())
            .with_migrations(rls_migrations())
            .with_routing(|routing, _| {
                routing.web(|route| {
                    route
                        .middleware(IdentifyOrganization::guests())
                        .group(|route| {
                            route.get("/sso/{connection}/answered", answered);
                            route
                                .post("/sso/{connection}/answered", answered)
                                .without_middleware::<PreventRequestForgery>();
                        });
                });
            })
    })
    .await
}

async fn answered(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Redirect> {
    match Connection::find_active(id).await?.user(&request).await {
        Ok(user) => Ok(user.redirect_intended("/")),
        Err(error) => match Error::from_laravel(&error) {
            Some(refused) => Ok(Redirect::to(format!("/login?error={}", refused.code()))),
            None => Err(error),
        },
    }
}

/// How many connections and sign-ins the policies show, with the guard off.
async fn visible() -> laravel::Result<[u64; 2]> {
    without_organization_scope(async {
        Ok([
            db::table("sso_connections").count().await?,
            db::table("sso_logins").count().await?,
        ])
    })
    .await
}

#[tokio::test]
async fn row_level_security_keeps_each_organizations_sign_ins_apart() {
    if !postgres() {
        return;
    }
    let cluster = secured().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let acme = cluster.organization.clone();
    let connection = cluster.connection(&idp).await;
    let globex = cluster
        .app()
        .scope(async || organization("Globex").await)
        .await;
    cluster
        .app()
        .scope(async || {
            globex
                .execute(async || Connection::create("Globex IdP", idp.oidc()).await)
                .await
        })
        .await
        .unwrap();

    // A whole sign-in through the policies, and one under way...
    cluster.sign_in(&connection, &idp).await.assert_ok();
    cluster.redirect(&connection, None).await.assert_redirect();

    cluster
        .app()
        .scope(async || {
            let bypasses: Option<bool> = db::query!(
                "select rolsuper or rolbypassrls from pg_roles where rolname = current_user"
            )
            .scalar()
            .await?;
            assert_eq!(
                bypasses,
                Some(false),
                "connect as a role row-level security holds"
            );
            assert_eq!(acme.execute(visible).await?, [1, 1]);
            assert_eq!(
                globex.execute(visible).await?,
                [1, 0],
                "the guard is off, and the policies still hide Acme's rows"
            );
            let refused = visible().await.expect_err("no organization set");
            assert!(
                refused
                    .to_string()
                    .contains("No organization is set for row-level security"),
                "{refused}"
            );
            assert_eq!(rls::bypass(visible).await?, [2, 1]);

            // The export and the purge set the organization they're for...
            let export = acme.export().await?;
            let exported = ["sso_connections", "sso_logins"]
                .map(|table| export[table].as_array().map_or(0, Vec::len));
            assert_eq!(exported, [1, 1]);
            let _disk = storage::fake("local")?;
            acme.purge().await?;
            assert_eq!(rls::bypass(visible).await?, [1, 0]);
            Ok::<_, laravel::Error>(())
        })
        .await
        .unwrap();
}

/// A handler that returns the refusal as its error rolls the request's transaction back, so its
/// sign-in isn't used up. One that answers it with a response commits, as laravel-organization's
/// README says of a request's writes.
#[tokio::test]
async fn a_refused_callback_rolls_back_unless_its_handler_answers_it() {
    if !postgres() {
        return;
    }
    let cluster = secured().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let cancelled = |redirect: &TestResponse| {
        idp.answer(redirect, |_, state| {
            format!("error=access_denied&state={state}")
        })
    };

    // The route's error rolls the claim back: the same callback is refused the same way, and the
    // sign-in it belongs to finishes after all...
    let redirect = cluster.redirect(&connection, None).await;
    let callback = cancelled(&redirect);
    for _ in 0..2 {
        cluster
            .get(0, &callback)
            .with_cookies_from(&redirect)
            .await
            .assert_forbidden()
            .assert_error_where(|error: &Error| error.code() == "sso.denied");
    }
    cluster
        .get(0, idp.approve(&redirect))
        .with_cookies_from(&redirect)
        .await
        .assert_ok();

    // ...where a handler that answers the refusal commits, and the sign-in is used up.
    let redirect = cluster.redirect(&connection, None).await;
    let callback = cancelled(&redirect).replace("/callback", "/answered");
    let answered = cluster.get(0, &callback).with_cookies_from(&redirect).await;
    answered.assert_redirect_contains("/login?error=sso.denied");
    let again = cluster.get(0, &callback).with_cookies_from(&redirect).await;
    again.assert_redirect_contains("/login?error=sso.invalid_state");
}

/// The insert that refuses a replayed SAML assertion fails in a savepoint, which a failed
/// statement would otherwise abort the request's transaction with on PostgreSQL: a handler that
/// answers the refusal commits, so its sign-in is used up.
#[tokio::test]
async fn a_replayed_assertion_is_refused_inside_the_request_s_transaction() {
    if !postgres() {
        return;
    }
    let cluster = secured().await;
    let idp = SamlIdp::new();
    let connection = cluster.saml_connection(idp.saml()).await;
    let answer = |redirect: &TestResponse| {
        let mut answer = idp.answer(redirect, |assertion| {
            assertion.id = "_assertion-once".to_owned();
        });
        answer.acs = answer.acs.replace("/callback", "/answered");
        answer
    };

    let redirect = cluster.redirect(&connection, None).await;
    let signed_in = cluster.post_answer(&answer(&redirect), &redirect).await;
    assert_eq!(signed_in.header("location"), Some("/"));
    let again = cluster.redirect(&connection, None).await;
    let replayed = answer(&again);
    cluster
        .post_answer(&replayed, &again)
        .await
        .assert_redirect_contains("/login?error=sso.replayed");
    cluster
        .post_answer(&replayed, &again)
        .await
        .assert_redirect_contains("/login?error=sso.invalid_state");
}
