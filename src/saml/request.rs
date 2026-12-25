use laravel::http::Redirect;
use laravel::time::Timestamp;
use laravel_rust_saml2_core::{AuthnRequestOptions, generate_saml_id};

use crate::models::connection::{PendingRedirect, leave_for};
use crate::models::login::{self, Payload};
use crate::oidc::callback_url;
use crate::saml::{Saml, client, misconfigured, sp_entity_id};

/// Sends the browser to the identity provider with an AuthnRequest, whose ID the sign-in keeps
/// for the response's `InResponseTo`, and the sign-in's state as the `RelayState`.
pub(crate) async fn redirect(
    pending: &PendingRedirect<'_>,
    saml: &Saml,
) -> laravel::Result<Redirect> {
    let (connection, request) = (pending.connection, pending.request);
    let acs = callback_url(request, connection);
    let client = client(saml, sp_entity_id(saml, connection, request), acs.clone())?;
    let id = generate_saml_id()?;
    let (state, cookie) = login::begin(
        connection,
        request,
        Payload {
            nonce: id.clone(),
            verifier: None,
            redirect_uri: acs,
            issuer: saml.entity_id.clone(),
        },
    )
    .await?;
    let mut options = AuthnRequestOptions::new();
    options.request_id = Some(id);
    options.relay_state = Some(state);
    options.issue_instant_unix = Some(Timestamp::from(laravel::now()).as_second());
    let mut url = client
        .build_authn_request(&options)
        .map_err(|error| misconfigured(&error))?
        .redirect_url;
    // After the signature, which covers the query as built...
    if !pending.parameters.is_empty() {
        url.push('&');
        url.push_str(
            &url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&pending.parameters)
                .finish(),
        );
    }
    Ok(leave_for(request, url).with_cookie(cookie))
}
