//! Metadata both ways: the identity provider's, read into a connection's settings, and the
//! application's, for the identity provider's admin to import.

use laravel::http::Request;
use laravel_rust_saml2_core::{BINDING_HTTP_REDIRECT, build_sp_metadata_at, parse_idp_metadata};

use crate::oidc::callback_url;
use crate::support::fetch;
use crate::{Connection, Error, Saml, Settings};

impl Saml {
    /// The identity provider's settings from its metadata XML, such as Entra ID's federation
    /// metadata: its entity ID, its sign-in URL for the HTTP-Redirect binding, its signing
    /// certificates, and whether it wants requests signed. A DOCTYPE, an entity or a comment in
    /// the wrong place refuses the document.
    ///
    /// ```no_run
    /// # fn example(xml: &str) -> laravel::Result<()> {
    /// let entra = laravel_sso::Saml::from_metadata_xml(xml)?
    ///     .groups_attribute("http://schemas.microsoft.com/ws/2008/06/identity/claims/groups");
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSettings`] for a document that isn't an identity provider's metadata, or
    /// has no HTTP-Redirect sign-in URL or no signing certificate.
    pub fn from_metadata_xml(xml: &str) -> Result<Self, Error> {
        let invalid = |reason: String| Error::InvalidSettings {
            field: "metadata",
            reason,
        };
        let metadata = parse_idp_metadata(xml).map_err(|error| invalid(error.to_string()))?;
        let Some(sso) = metadata
            .sso_services
            .iter()
            .find(|service| service.binding == BINDING_HTTP_REDIRECT)
        else {
            return Err(invalid(
                "it has no SingleSignOnService for the HTTP-Redirect binding".to_owned(),
            ));
        };
        let mut certificates = metadata
            .signing_certificates
            .iter()
            .map(|certificate| certificate.to_base64());
        let Some(first) = certificates.next() else {
            return Err(invalid("it has no signing certificate".to_owned()));
        };
        let mut saml = Self::new(metadata.entity_id, &sso.location, first)
            .sign_requests(metadata.want_authn_requests_signed);
        saml.certificates.extend(certificates);
        Ok(saml)
    }

    /// The identity provider's settings from its metadata URL, fetched now as the package fetches
    /// every address a tenant types: over https, from the public internet, in 10 seconds and
    /// 1 MiB at most.
    ///
    /// ```no_run
    /// # async fn example() -> laravel::Result<()> {
    /// let entra = laravel_sso::Saml::from_metadata_url(
    ///     "https://login.microsoftonline.com/{tenant}/federationmetadata/2007-06/federationmetadata.xml?appid={app}",
    /// )
    /// .await?;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::UnsafeUrl`] for an address the package won't fetch, [`Error::InvalidSettings`] when
    /// it can't be fetched, and [`from_metadata_xml`](Self::from_metadata_xml)'s.
    pub async fn from_metadata_url(url: &str) -> laravel::Result<Self> {
        let checked = fetch::check(url)?;
        let request = fetch::get(&checked).accept("application/samlmetadata+xml, application/xml");
        let xml = fetch::text(request)
            .await
            .map_err(|reason| Error::InvalidSettings {
                field: "metadata_url",
                reason: format!("its metadata at {url}: {reason}"),
            })?;
        Ok(Self::from_metadata_xml(&xml)?)
    }
}

impl Connection {
    /// The application's SAML metadata, for the identity provider's admin to import: its entity
    /// ID, its ACS, which is the callback on the request's host, and the certificate it signs
    /// requests with, if it signs them. Serve it from a route of the application's, such as
    /// `/sso/{connection}/metadata`, its entity ID unless
    /// [`Saml::sp_entity_id`](crate::Saml::sp_entity_id) sets one.
    ///
    /// ```no_run
    /// use laravel::prelude::*;
    /// use laravel::str::Uuid;
    /// use laravel_sso::Connection;
    ///
    /// pub async fn metadata(Params(id): Params<Uuid>, request: Request) -> laravel::Result<String> {
    ///     Connection::find_or_fail(id).await?.sp_metadata(&request)
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::WrongDriver`] for an OpenID Connect connection, and [`Error::InvalidSettings`]
    /// for a callback the identity provider couldn't post to, such as one on plain http.
    pub fn sp_metadata(&self, request: &Request) -> laravel::Result<String> {
        let Settings::Saml(saml) = &self.settings else {
            return Err(Error::WrongDriver {
                connection: self.id,
                driver: self.driver(),
            }
            .into());
        };
        let client = super::client(
            saml,
            super::sp_entity_id(saml, self, request),
            callback_url(request, self),
        )?;
        Ok(build_sp_metadata_at(client.config(), None, None, None)
            .map_err(|error| super::misconfigured(&error))?)
    }
}
