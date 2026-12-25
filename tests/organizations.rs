//! The `organization` feature: each organization's connections and sign-ins are its own, out of
//! another's reach and failing closed outside one, in a shared database or one of its own; an
//! export has them without their secrets, and a purge takes them; and laravel-organization's
//! `MemberAuth` signs a member in once the identity provider says who they are.

#![cfg(feature = "organization")]

mod common;

use std::sync::Mutex;

use common::*;
use laravel::auth::{Authenticatable, Authenticated, RememberToken};
use laravel::db;
use laravel::hash::PasswordHash;
use laravel::model::{create, model};
use laravel::prelude::*;
use laravel::storage;
use laravel::str::Uuid;
use laravel::testing::prelude::*;
use laravel_organization::{
    AuthenticateMember, BelongsToTenant, DatabasePerOrganization, IdentifyOrganization, MemberAuth,
    Organization, OrganizationServiceProvider, without_organization_scope,
};
use laravel_sso::prelude::*;
use serde_json::{Value, json};

laravel::db::migrations!(fn member_migrations = "tests/member-migrations");

/// How many rows each of the package's tables has, in every organization.
async fn sso_rows() -> laravel::Result<Vec<u64>> {
    without_organization_scope(async {
        let mut rows = Vec::new();
        for table in laravel_sso::TABLES {
            rows.push(db::table(table).count().await?);
        }
        Ok(rows)
    })
    .await
}

/// A new organization, with an active connection to `idp`.
async fn with_connection(cluster: &Cluster, name: &str, idp: &Idp) -> (Organization, Connection) {
    cluster
        .app()
        .scope(async || {
            let organization = organization(name).await;
            let connection = organization
                .execute(async || {
                    let mut connection = Connection::create(name, idp.oidc()).await?;
                    connection.activate().await?;
                    Ok(connection)
                })
                .await?;
            Ok::<_, laravel::Error>((organization, connection))
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn another_organizations_connections_and_sign_ins_are_out_of_reach() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let mut acmes = cluster.connection(&idp).await;
    let (globex, globexs) = with_connection(&cluster, "Globex", &idp).await;
    let at_globex = |path: String| {
        cluster
            .app()
            .get(path)
            .header("x-organization", &globex.slug)
    };

    // Acme's connection isn't Globex's to sign in with...
    let redirect = at_globex(format!("/sso/{}/redirect", acmes.id)).await;
    redirect
        .assert_not_found()
        .assert_cookie_missing("laravel_sso");

    // ...nor Acme's sign-in Globex's to finish, at Acme's callback or Globex's own...
    let redirect = cluster.redirect(&acmes, None).await;
    let callback = idp.approve(&redirect);
    at_globex(callback.clone())
        .with_cookies_from(&redirect)
        .await
        .assert_not_found();
    let crossed = at_globex(callback.replace(&acmes.id.to_string(), &globexs.id.to_string()))
        .with_cookies_from(&redirect)
        .await;
    crossed
        .assert_forbidden()
        .assert_error_where(|error: &Error| {
            error.code() == "sso.invalid_state" && error.hint().contains("no sign-in has its state")
        });

    // ...which Acme still finishes.
    cluster
        .get(0, callback)
        .with_cookies_from(&redirect)
        .await
        .assert_ok()
        .assert_json_path("organization", acmes.organization_id);

    // Held from before, Acme's connection is out of reach of Globex's calls too.
    let missing = Error::ConnectionNotFound {
        connection: acmes.id,
    };
    cluster
        .app()
        .scope(async || {
            globex
                .execute(async || {
                    assert_eq!(Connection::find(acmes.id).await?, None);
                    assert_eq!(error(Connection::find_or_fail(acmes.id).await), missing);
                    assert_eq!(error(Connection::find_active(acmes.id).await), missing);
                    assert_eq!(error(acmes.disable().await), missing);
                    assert_eq!(error(acmes.activate().await), missing);
                    assert_eq!(Connection::find(globexs.id).await?, Some(globexs.clone()));
                    Ok(())
                })
                .await
        })
        .await
        .unwrap();
    let kept = cluster
        .on(0, async || Connection::find_or_fail(acmes.id).await)
        .await
        .unwrap();
    assert_eq!(kept.status, laravel_sso::Status::Active);
}

/// The connection the `/held` and `/outside` routes use, as an application that keeps one it
/// read before would.
static HELD: Mutex<Option<Connection>> = Mutex::new(None);

fn held() -> Connection {
    HELD.lock().unwrap().clone().expect("a held connection")
}

fn held_routes(route: &mut Router) {
    route.get("/outside/redirect", held_redirect);
    route.get("/outside/callback", held_callback);
    route
        .middleware(IdentifyOrganization::guests())
        .group(|route| {
            route.get("/held/redirect", held_redirect);
            route.get("/held/callback", held_callback);
        });
}

async fn held_redirect(request: Request) -> laravel::Result<Redirect> {
    held().redirect(&request).await
}

async fn held_callback(request: Request) -> laravel::Result<String> {
    Ok(held().user(&request).await?.id)
}

/// A connection read in one organization, or kept by the application, can't start or finish a
/// sign-in in another or outside any: the sign-in would be Acme's identity provider's, in Globex's
/// request.
#[tokio::test]
async fn a_connection_held_from_before_signs_no_one_in_elsewhere() {
    let cluster = cluster_with(1, |url, _| {
        application(url, SsoServiceProvider::new()).with_routing(|routing, _| {
            routing.web(held_routes);
        })
    })
    .await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let acmes = cluster.connection(&idp).await;
    let (globex, _) = with_connection(&cluster, "Globex", &idp).await;
    *HELD.lock().unwrap() = Some(acmes.clone());

    let at_globex = cluster
        .app()
        .get("/held/redirect")
        .header("x-organization", &globex.slug)
        .await;
    at_globex
        .assert_not_found()
        .assert_cookie_missing("laravel_sso")
        .assert_error_where(|error: &Error| error.code() == "sso.connection_not_found");
    let mut checked = acmes.clone();
    let check = cluster
        .app()
        .scope(async || globex.execute(async || checked.check().await).await)
        .await;
    assert_eq!(
        error(check),
        Error::ConnectionNotFound {
            connection: acmes.id
        }
    );

    // Acme's own sign-in, finished through Globex's request...
    let redirect = cluster.redirect(&acmes, None).await;
    let callback = idp
        .approve(&redirect)
        .replace(&format!("/sso/{}/callback", acmes.id), "/held/callback");
    cluster
        .app()
        .get(&callback)
        .header("x-organization", &globex.slug)
        .with_cookies_from(&redirect)
        .await
        .assert_not_found();

    // ...or outside any organization.
    let no_organization = |error: &laravel_organization::Error| {
        matches!(error, laravel_organization::Error::NoCurrentOrganization)
    };
    cluster
        .app()
        .get("/outside/redirect")
        .await
        .assert_error_where(no_organization);
    cluster
        .app()
        .get(callback.replace("/held/", "/outside/"))
        .with_cookies_from(&redirect)
        .await
        .assert_error_where(no_organization);

    // Acme's sign-in is still under way, and no other was started.
    let rows = cluster.app().scope(sso_rows).await.unwrap();
    assert_eq!(rows, [2, 1, 0, 0]);
}

#[tokio::test]
async fn outside_an_organization_every_call_fails_closed() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;

    cluster
        .app()
        .scope(async || {
            let refusals = [
                Connection::create("Elsewhere", idp.oidc()).await.map(drop),
                Connection::find(connection.id).await.map(drop),
                Connection::find_or_fail(connection.id).await.map(drop),
                Connection::find_active(connection.id).await.map(drop),
                connection.clone().activate().await,
                connection.clone().disable().await,
                connection.clone().check().await.map(drop),
                connection.identities().await.map(drop),
                Identity::find(1).await.map(drop),
            ];
            for (i, refused) in refusals.into_iter().enumerate() {
                let refused = refused.expect_err("fails closed");
                assert!(
                    refused.to_string().contains("No organization is current"),
                    "call {i}: {refused}"
                );
            }
        })
        .await;
    // A sign-in route names its organization, or isn't found...
    cluster
        .app()
        .get(format!("/sso/{}/redirect", connection.id))
        .await
        .assert_not_found()
        .assert_cookie_missing("laravel_sso");

    let rows = cluster.app().scope(sso_rows).await.unwrap();
    assert_eq!(rows, [1, 0, 0, 0], "nothing written");
    let untested = cluster
        .on(0, async || Connection::find_or_fail(connection.id).await)
        .await
        .unwrap();
    assert_eq!(untested.tested_at, None);
}

/// With a database for each organization, the package's tables are in each one's, from
/// `laravel_sso::migrations()`, and the central database's copies stay empty.
#[tokio::test]
async fn a_database_for_each_organization_keeps_its_own_connections_and_sign_ins() {
    let cluster = cluster_with(1, |url, _| {
        let isolation = DatabasePerOrganization::new().migrations(laravel_sso::migrations());
        organization_application(url, OrganizationServiceProvider::new().isolation(isolation))
    })
    .await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let (globex, globexs) = with_connection(&cluster, "Globex", &idp).await;

    cluster.redirect(&connection, None).await.assert_redirect();
    cluster
        .sign_in(&connection, &idp)
        .await
        .assert_ok()
        .assert_json_path("organization", connection.organization_id);
    // Each organization's database has its own rows, and the central one none...
    assert_eq!(cluster.on(0, sso_rows).await.unwrap(), [1, 1, 0, 0]);
    let globex_rows = cluster
        .app()
        .scope(async || globex.execute(sso_rows).await)
        .await
        .unwrap();
    assert_eq!(globex_rows, [1, 0, 0, 0]);
    assert_eq!(cluster.app().scope(sso_rows).await.unwrap(), [0, 0, 0, 0]);
    // ...and Globex's connection is found in Globex's database alone.
    cluster
        .get(0, format!("/sso/{}/redirect", globexs.id))
        .await
        .assert_not_found();

    // A purge drops each one's database, the package's tables with it.
    cluster
        .app()
        .scope(async || {
            let _disk = storage::fake("local")?;
            cluster.organization.clone().purge().await?;
            globex.purge().await
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn an_export_has_the_sign_in_rows_without_secrets_and_a_purge_takes_them() {
    let cluster = cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let acme = cluster.organization.clone();
    let connection = cluster.connection(&idp).await;
    cluster.redirect(&connection, None).await.assert_redirect();
    with_connection(&cluster, "Globex", &idp).await;

    cluster
        .on(0, async || {
            // A linked identity and a used assertion, as the identities and SAML write them...
            let (organization, id) = (acme.id, connection.id);
            let now = laravel::time::Timestamp::from(laravel::now());
            without_organization_scope(async {
                db::query!(
                    "insert into sso_identities (organization_id, connection_id, subject, user_type, user_id, created_at, updated_at) values ({organization}, {id}, '00u-dana', 'member', '7', {now}, {now})"
                )
                .statement()
                .await?;
                db::query!(
                    "insert into sso_replays (id, organization_id, connection_id, expires_at, created_at) values ('assertion', {organization}, {id}, {now}, {now})"
                )
                .statement()
                .await
            })
            .await?;
            assert_eq!(sso_rows().await?, [2, 1, 1, 1]);

            // Every scoped table's rows are Acme's, the settings that aren't secret among them...
            let export = acme.export().await?;
            let rows = |table: &str| export[table].as_array().cloned().unwrap_or_default();
            assert_eq!(rows("sso_connections").len(), 1);
            assert_eq!(rows("sso_connections")[0]["config"]["issuer"], idp.issuer);
            assert_eq!(rows("sso_logins").len(), 1);
            for table in laravel_sso::TABLES {
                for row in rows(table) {
                    assert_eq!(row["organization_id"], acme.id, "{table}");
                }
            }
            // ...but not the client secret, nor what a sign-in under way checks the callback with.
            let text = export.to_string();
            for secret in [idp.client_secret.as_str(), "\"secrets\"", "\"payload\""] {
                assert!(!text.contains(secret), "{secret} in {text}");
            }
            assert_eq!(rows("sso_logins")[0].get("payload"), None::<&Value>);

            let _disk = storage::fake("local")?;
            acme.clone().purge().await?;
            assert_eq!(sso_rows().await?, [1, 0, 0, 0], "Globex's connection alone");
            Ok(())
        })
        .await
        .unwrap();
}

/// A member of an organization, in the shared database, who signs in with single sign-on.
#[laravel_organization::belongs_to_organization]
#[model]
#[derive(Authenticatable)]
pub struct Member {
    pub id: i64,
    pub organization_id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

fn member_routes(route: &mut Router) {
    route
        .middleware(IdentifyOrganization::guests())
        .group(|route| {
            route.get("/sso/{connection}/member", member_callback);
            route.middleware(AuthenticateMember).group(|route| {
                route.get("/home", home);
            });
        });
}

impl HasSsoIdentities for Member {}

/// reqit's member sign-in: the member linked to who signed in, or else the one with the verified
/// email in this organization, or a new one, linked; then signed in with `MemberAuth`.
async fn member_callback(
    Params(id): Params<Uuid>,
    auth: MemberAuth<Member>,
    request: Request,
) -> laravel::Result<Redirect> {
    let user = Connection::find_active(id).await?.user(&request).await?;
    let member = match Identity::linked(&user, Member::scoped()).await? {
        Some(member) => member,
        None => {
            let email = user.verified_email().expect("a verified email").to_owned();
            let found = Member::scoped()
                .filter(Member::email.eq(email.as_str()))
                .first()
                .await?;
            let member = match found {
                Some(member) => member,
                None => {
                    create!(Member {
                        email,
                        password: laravel::str::random(32),
                    })
                    .await?
                }
            };
            Identity::link(&user, &member).await?;
            member
        }
    };
    auth.login(&member)?;
    Ok(user.redirect_intended("/home"))
}

async fn home(Authenticated(member): Authenticated<Member>) -> String {
    format!("Hello, {} of {}", member.email, member.organization_id)
}

#[tokio::test]
async fn member_auth_signs_the_member_in_after_single_sign_on() {
    let cluster = cluster_with(1, |url, _| {
        organization_application(url, OrganizationServiceProvider::new().members::<Member>())
            .with_migrations(member_migrations())
            .with_routing(|routing, _| {
                routing.web(member_routes);
            })
    })
    .await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let (globex, _) = with_connection(&cluster, "Globex", &idp).await;
    let sign_in = async || {
        let redirect = cluster.redirect(&connection, None).await;
        let callback = idp.approve(&redirect).replace("/callback", "/member");
        cluster.get(0, callback).with_cookies_from(&redirect).await
    };

    let signed_in = sign_in().await;
    signed_in.assert_redirect_contains("/home");
    let greeting = format!("Hello, dana@acme.test of {}", connection.organization_id);
    cluster
        .get(0, "/home")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see(&greeting);
    // The session is Acme's alone...
    cluster
        .app()
        .get("/home")
        .header("x-organization", &globex.slug)
        .with_cookies_from(&signed_in)
        .await
        .assert_forbidden();

    // ...and the next sign-in finds the same member by their link, whatever their email is now.
    idp.claims(json!({ "email": "dana.scully@acme.test" }));
    let again = sign_in().await;
    cluster
        .get(0, "/home")
        .with_cookies_from(&again)
        .await
        .assert_see(&greeting);
    let (members, links) = cluster
        .on(0, async || {
            let member = Member::scoped().first().await?.expect("a member");
            Ok((
                Member::scoped().count().await?,
                member.sso_identities().await?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(members, 1);
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].email.as_deref(), Some("dana.scully@acme.test"));
}
