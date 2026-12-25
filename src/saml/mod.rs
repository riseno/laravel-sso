//! SAML 2.0's web browser SSO profile, as the service provider: an AuthnRequest out over
//! HTTP-Redirect, optionally signed, and the identity provider's response posted back to the ACS,
//! which is the connection's callback. laravel-rust-saml2-core verifies the response: strict XML
//! with no DOCTYPE, exactly one assertion, signed by a certificate the connection trusts, for this
//! application's entity ID and ACS, in reply to the sign-in's own request, within its times. Each
//! assertion works once.

mod metadata;
mod request;
mod response;
mod settings;

use laravel::http::Request;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use laravel_rust_saml2_core::{
    NAMEID_UNSPECIFIED, RequestedAuthnContext, Saml2Client, Saml2ClientConfig, Saml2Error,
    SigningKey, SpConfig, X509Certificate,
};

pub(crate) use request::redirect;
pub(crate) use response::user;
pub use settings::Saml;

use crate::{Connection, Error};

/// The sign-in URL's parameters the package sets itself, which the HTTP-Redirect binding signs.
pub(crate) const RESERVED: [&str; 4] = ["SAMLRequest", "RelayState", "SigAlg", "Signature"];

/// How long before an identity provider's certificate expires that its check warns.
const EXPIRY_WARNING_DAYS: i64 = 30;

/// The application's entity ID at the identity provider: the connection's own unless the
/// settings name one.
fn sp_entity_id(saml: &Saml, connection: &Connection, request: &Request) -> String {
    saml.sp_entity_id
        .clone()
        .unwrap_or_else(|| format!("{}/sso/{}/metadata", request.origin(), connection.id))
}

/// The SAML library's service provider: this application, at its entity ID and the ACS, trusting
/// the identity provider. Its sign-in URL passed the package's URL guard when the settings were
/// saved, and the ACS is the callback on the request's host, as OpenID Connect's redirect URI is,
/// so the library's own https rule, which would refuse an identity provider in development, is
/// off.
fn client(saml: &Saml, sp_entity_id: String, acs: String) -> Result<Saml2Client, Error> {
    let mut sp = SpConfig::new(sp_entity_id, acs);
    // Whatever the identity provider is set up to send...
    sp.name_id_format = NAMEID_UNSPECIFIED.to_owned();
    if saml.sign_requests {
        let key = saml.sp_private_key.as_deref().unwrap_or_default();
        let certificate = saml.sp_certificate.as_deref().unwrap_or_default();
        sp.private_key = Some(SigningKey::from_pem(key).map_err(|error| misconfigured(&error))?);
        sp.certificate = Some(
            X509Certificate::from_pem_or_base64(certificate)
                .map_err(|error| misconfigured(&error))?,
        );
    }
    let mut config = Saml2ClientConfig::new(sp, saml.idp()?);
    config.security.authn_requests_signed = saml.sign_requests;
    config.security.allow_insecure_http_endpoints = true;
    // An exact PasswordProtectedTransport makes Entra ID and ADFS refuse people who signed in
    // another way, such as with a passkey...
    config.security.requested_authn_context = RequestedAuthnContext::Disabled;
    Saml2Client::new(config).map_err(|error| misconfigured(&error))
}

/// The settings, refused by the SAML library though they passed `validate`.
fn misconfigured(error: &Saml2Error) -> Error {
    Error::InvalidSettings {
        field: "saml",
        reason: error.to_string(),
    }
}

/// Checks that the identity provider has a certificate that hasn't expired, and warns when the
/// last expires within 30 days, as `sso:check` runs it daily.
pub(crate) fn check(connection: Uuid, saml: &Saml) -> Result<(), String> {
    let expires_at = saml.certificates_expire_at()?;
    let now = Timestamp::from(laravel::now()).as_second();
    let date = Timestamp::from_second(expires_at).map_or_else(
        |_| expires_at.to_string(),
        |at| at.strftime("%Y-%m-%d").to_string(),
    );
    if expires_at <= now {
        return Err(format!(
            "its signing certificate expired on {date}: add the identity provider's new one to the connection"
        ));
    }
    if expires_at - now < EXPIRY_WARNING_DAYS * 86_400 {
        tracing::warn!(%connection, "the identity provider's signing certificate expires on {date}: add its new one to the connection");
    }
    Ok(())
}
