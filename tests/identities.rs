//! Linking an identity provider's users to the application's: `link`, `linked` and `unlink`, and
//! a model's `sso_identities`, by the connection and the subject, never by email.

mod common;

use common::*;
use laravel::model::model;
use laravel_sso::prelude::*;
use serde_json::json;

impl HasSsoIdentities for User {}

/// The application's users again, as another kind of model with the same keys.
#[model(table = "users", morph = "admin")]
pub struct Admin {
    pub id: u64,
    pub name: String,
}

impl HasSsoIdentities for Admin {}

#[tokio::test]
async fn a_linked_user_is_found_by_their_subject_at_each_sign_in() {
    let cluster = identity_cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let sso = cluster.sso_user(&connection, &idp).await;
    let dana = cluster.app().scope(async || user("Dana").await).await;

    let identity = cluster
        .on(0, async || {
            assert!(Identity::linked(&sso, User::query()).await?.is_none());
            let identity = Identity::link(&sso, &dana).await?;
            assert_eq!(Identity::link(&sso, &dana).await?, identity, "linked once");
            Ok(identity)
        })
        .await
        .unwrap();
    assert_eq!(identity.connection_id, connection.id);
    assert_eq!(identity.subject, "00u-dana");
    assert_eq!(
        (identity.user_type.as_str(), identity.user_id),
        ("user", dana.id.to_string())
    );
    assert_eq!(identity.email.as_deref(), Some("dana@acme.test"));
    assert_eq!(identity.last_login_at, Some(NOW.parse().unwrap()));

    // A day on, with another name and address at the identity provider, they're still Dana...
    cluster.travel_to("2027-01-05T09:00:00Z");
    idp.claims(json!({ "email": "dana.scully@acme.test", "name": "Dana K. Scully" }));
    let again = cluster.sso_user(&connection, &idp).await;
    let (found, identities) = cluster
        .on(0, async || {
            let found = Identity::linked(&again, User::query()).await?;
            Ok((found, dana.sso_identities().await?))
        })
        .await
        .unwrap();
    assert_eq!(found.map(|user| user.id), Some(dana.id));
    let [identity] = identities.as_slice() else {
        panic!("{identities:?}")
    };
    // ...and the link has what it said this time.
    assert_eq!(identity.email.as_deref(), Some("dana.scully@acme.test"));
    assert_eq!(identity.claims.as_ref().unwrap()["name"], "Dana K. Scully");
    assert_eq!(
        identity.last_login_at,
        Some("2027-01-05T09:00:00Z".parse().unwrap())
    );
}

#[tokio::test]
async fn a_subject_is_linked_to_one_user_at_each_connection() {
    let cluster = identity_cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let (connection, other) = (
        cluster.connection(&idp).await,
        cluster.connection(&idp).await,
    );
    let sso = cluster.sso_user(&connection, &idp).await;
    let elsewhere = cluster.sso_user(&other, &idp).await;
    let (dana, fox) = cluster
        .app()
        .scope(async || (user("Dana").await, user("Fox").await))
        .await;

    cluster
        .on(0, async || {
            Identity::link(&sso, &dana).await?;
            assert_eq!(
                error(Identity::link(&sso, &fox).await),
                Error::IdentityTaken {
                    connection: connection.id,
                    subject: "00u-dana".to_owned()
                }
            );
            // The same subject at another connection is another identity provider's user...
            Identity::link(&elsewhere, &fox).await?;
            let found = Identity::linked(&sso, User::query()).await?;
            assert_eq!(found.map(|user| user.id), Some(dana.id));
            let found = Identity::linked(&elsewhere, User::query()).await?;
            assert_eq!(found.map(|user| user.id), Some(fox.id));
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn another_kind_of_model_or_one_out_of_reach_isn_t_the_linked_one() {
    let cluster = identity_cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let sso = cluster.sso_user(&connection, &idp).await;
    let dana = cluster.app().scope(async || user("Dana").await).await;

    cluster
        .on(0, async || {
            Identity::link(&sso, &dana).await?;
            assert!(Identity::linked(&sso, Admin::query()).await?.is_none());
            let admin = Admin::find_or_fail(dana.id).await?;
            assert!(admin.sso_identities().await?.is_empty());
            let others = User::query().filter(User::name.eq("Fox"));
            assert!(Identity::linked(&sso, others).await?.is_none());
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn an_unlinked_user_is_no_one_s_until_linked_again() {
    let cluster = identity_cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let sso = cluster.sso_user(&connection, &idp).await;
    let (dana, fox) = cluster
        .app()
        .scope(async || (user("Dana").await, user("Fox").await))
        .await;

    cluster
        .on(0, async || {
            Identity::link(&sso, &dana).await?;
            let identity = dana.sso_identities().await?.remove(0);
            identity.unlink().await?;
            assert!(Identity::linked(&sso, User::query()).await?.is_none());
            assert!(dana.sso_identities().await?.is_empty());
            Identity::link(&sso, &fox).await?;
            let found = Identity::linked(&sso, User::query()).await?;
            assert_eq!(found.map(|user| user.id), Some(fox.id));
            Ok(())
        })
        .await
        .unwrap();
}

#[cfg(feature = "organization")]
#[tokio::test]
async fn a_user_of_another_organization_s_connection_isn_t_linked_here() {
    let cluster = identity_cluster().await;
    let idp = Idp::new();
    let _http = cluster.app().scope(async || idp.fake()).await;
    let connection = cluster.connection(&idp).await;
    let sso = cluster.sso_user(&connection, &idp).await;
    let (globex, dana) = cluster
        .app()
        .scope(async || (organization("Globex").await, user("Dana").await))
        .await;

    cluster
        .app()
        .scope(async || {
            globex
                .execute(async || {
                    assert_eq!(
                        error(Identity::link(&sso, &dana).await),
                        Error::ConnectionNotFound {
                            connection: connection.id
                        }
                    );
                    assert!(Identity::linked(&sso, User::query()).await?.is_none());
                    Ok(())
                })
                .await
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn a_saml_sign_in_links_and_finds_its_user_as_openid_connect_does() {
    let cluster = identity_cluster().await;
    let idp = SamlIdp::new();
    let connection = cluster.saml_connection(idp.saml()).await;
    let sso = cluster.saml_sso_user(&connection, &idp).await;
    let dana = cluster.app().scope(async || user("Dana").await).await;
    cluster
        .on(0, async || Identity::link(&sso, &dana).await)
        .await
        .unwrap();

    cluster.travel_to("2027-01-04T09:01:00Z");
    let again = cluster.saml_sso_user(&connection, &idp).await;
    let (found, identities) = cluster
        .on(0, async || {
            let found = Identity::linked(&again, User::query()).await?;
            Ok((found, dana.sso_identities().await?))
        })
        .await
        .unwrap();
    assert_eq!(found.map(|user| user.id), Some(dana.id));
    let [identity] = identities.as_slice() else {
        panic!("{identities:?}")
    };
    assert_eq!(identity.subject, "admin@acme.test");
    assert_eq!(identity.email.as_deref(), Some("dana@acme.test"));
    assert_eq!(
        identity.claims.as_ref().unwrap()["attributes"]["displayName"],
        json!(["Dana Scully"])
    );
    assert_eq!(
        identity.last_login_at,
        Some("2027-01-04T09:01:00Z".parse().unwrap())
    );
}
