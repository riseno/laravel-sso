use std::fmt;

use laravel_rust_saml2_core::{IdpConfig, X509Certificate};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_RSA_SHA256};
use serde::{Deserialize, Serialize};
use x509_cert::der::Decode as _;

use crate::Error;
use crate::support::fetch;

/// A SAML 2.0 identity provider, such as Microsoft Entra ID, Okta, Google Workspace, ADFS or
/// Keycloak: its entity ID, where people sign in, and the certificates it signs with. The
/// application is the service provider: an AuthnRequest goes out over HTTP-Redirect, and the
/// identity provider posts its signed answer back to the callback, the ACS.
///
/// ```
/// use laravel_sso::Saml;
///
/// # fn example(certificate: &str) {
/// let adfs = Saml::new("http://adfs.acme.com/adfs/services/trust", "https://adfs.acme.com/adfs/ls/", certificate)
///     .subject_attribute("http://schemas.microsoft.com/identity/claims/objectidentifier")
///     .groups_attribute("http://schemas.xmlsoap.org/claims/Group")
///     .sign_requests(true);
/// # }
/// ```
///
/// Without settings for them, the user's email, name and groups come from the attributes most
/// identity providers name them by, and the email from an `emailAddress` NameID too. The key that
/// signs requests is stored encrypted with the application's key, and never in `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Saml {
    /// The identity provider's entity ID, which its answers name as their issuer.
    pub entity_id: String,
    /// Where the browser signs in: its `SingleSignOnService` for the HTTP-Redirect binding.
    pub sso_url: String,
    /// The certificates it signs with, PEM or base64: two while it rolls a new one over.
    pub certificates: Vec<String>,
    /// The application's entity ID at the identity provider, if not
    /// `https://{host}/sso/{connection}/metadata`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sp_entity_id: Option<String>,
    /// Whether AuthnRequests are signed, with a key the connection makes when it's saved.
    #[serde(default)]
    pub sign_requests: bool,
    /// The certificate of the key that signs AuthnRequests, as PEM, which
    /// [`Connection::sp_metadata`](crate::Connection::sp_metadata) publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sp_certificate: Option<String>,
    #[serde(skip)]
    pub(crate) sp_private_key: Option<String>,
    /// The attribute that names the user for good, such as Entra ID's object ID, in place of the
    /// NameID. A sign-in without it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_attribute: Option<String>,
    /// The attribute with the user's email. A sign-in without it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_attribute: Option<String>,
    /// The attribute with the user's full name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_attribute: Option<String>,
    /// The attribute that lists the user's groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_attribute: Option<String>,
    /// Whether the identity provider's emails count as verified.
    #[serde(default)]
    pub trust_emails: bool,
}

impl Saml {
    /// An identity provider by its entity ID, its sign-in URL for the HTTP-Redirect binding, and
    /// the certificate it signs with, PEM or base64. [`from_metadata_xml`](Self::from_metadata_xml)
    /// reads all three from its metadata.
    ///
    /// ```
    /// # fn example(certificate: &str) {
    /// let okta = laravel_sso::Saml::new("http://www.okta.com/exk1fcia6d6EMsf331d8", "https://acme.okta.com/app/acme_reqit_1/exk1fcia6d6EMsf331d8/sso/saml", certificate);
    /// # }
    /// ```
    pub fn new(
        entity_id: impl Into<String>,
        sso_url: impl Into<String>,
        certificate: impl Into<String>,
    ) -> Self {
        Self {
            entity_id: entity_id.into(),
            sso_url: sso_url.into(),
            certificates: vec![certificate.into()],
            sp_entity_id: None,
            sign_requests: false,
            sp_certificate: None,
            sp_private_key: None,
            subject_attribute: None,
            email_attribute: None,
            name_attribute: None,
            groups_attribute: None,
            trust_emails: false,
        }
    }

    /// Trusts another of the identity provider's certificates, as while it rolls a new one over.
    #[must_use]
    pub fn certificate(mut self, certificate: impl Into<String>) -> Self {
        self.certificates.push(certificate.into());
        self
    }

    /// The application's entity ID at the identity provider, in place of
    /// `https://{host}/sso/{connection}/metadata`: the one registered there already, say.
    #[must_use]
    pub fn sp_entity_id(mut self, entity_id: impl Into<String>) -> Self {
        self.sp_entity_id = Some(entity_id.into());
        self
    }

    /// Signs AuthnRequests, for an identity provider that wants them signed. The connection makes
    /// an RSA key and a certificate for it when it's saved, which
    /// [`Connection::sp_metadata`](crate::Connection::sp_metadata) gives the identity provider.
    #[must_use]
    pub fn sign_requests(mut self, sign: bool) -> Self {
        self.sign_requests = sign;
        self
    }

    /// Takes the user's subject from this attribute, in place of the NameID.
    #[must_use]
    pub fn subject_attribute(mut self, name: impl Into<String>) -> Self {
        self.subject_attribute = Some(name.into());
        self
    }

    /// Takes the user's email from this attribute.
    #[must_use]
    pub fn email_attribute(mut self, name: impl Into<String>) -> Self {
        self.email_attribute = Some(name.into());
        self
    }

    /// Takes the user's full name from this attribute.
    #[must_use]
    pub fn name_attribute(mut self, name: impl Into<String>) -> Self {
        self.name_attribute = Some(name.into());
        self
    }

    /// Takes the user's groups from this attribute, such as Entra ID's
    /// `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`.
    #[must_use]
    pub fn groups_attribute(mut self, name: impl Into<String>) -> Self {
        self.groups_attribute = Some(name.into());
        self
    }

    /// Counts the emails it sends as verified, for an identity provider where people can't set
    /// their own address, as in a company directory whose IT assigns them. SAML can't say an
    /// address was checked, and one that lets people sign up, as Keycloak or Auth0 can, asserts
    /// whatever they typed, so without it [`SsoUser::verified_email`](crate::SsoUser::verified_email)
    /// is `None` and the address is in `email` alone.
    ///
    /// ```
    /// # fn example(certificate: &str) {
    /// let adfs = laravel_sso::Saml::new("http://adfs.acme.com/adfs/services/trust", "https://adfs.acme.com/adfs/ls/", certificate)
    ///     .trust_emails(true);
    /// # }
    /// ```
    #[must_use]
    pub fn trust_emails(mut self, trust: bool) -> Self {
        self.trust_emails = trust;
        self
    }

    /// The identity provider, as the SAML library trusts it.
    pub(crate) fn idp(&self) -> Result<IdpConfig, Error> {
        let certificates = self
            .certificates
            .iter()
            .map(|certificate| X509Certificate::from_pem_or_base64(certificate))
            .collect::<Result<_, _>>()
            .map_err(|error| {
                invalid(
                    "certificates",
                    format!("{error}: give each as PEM or base64, as the identity provider's metadata has it"),
                )
            })?;
        Ok(IdpConfig::new(&self.entity_id, &self.sso_url, certificates))
    }

    /// Refuses settings that can't sign anyone in, before they're saved.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        fetch::check(&self.sso_url)?;
        self.idp()?
            .validate()
            .map_err(|error| invalid("saml", error.to_string()))?;
        let named = |field, value: &Option<String>| match value {
            Some(value) if value.trim().is_empty() => Err(invalid(
                field,
                "it's empty: name one, or leave it out".to_owned(),
            )),
            _ => Ok(()),
        };
        named("sp_entity_id", &self.sp_entity_id)?;
        named("subject_attribute", &self.subject_attribute)?;
        named("email_attribute", &self.email_attribute)?;
        named("name_attribute", &self.name_attribute)?;
        named("groups_attribute", &self.groups_attribute)
    }

    /// These settings with a key to sign requests with, made now if they sign them and have none.
    pub(crate) fn with_signing_key(&self) -> laravel::Result<Self> {
        let mut saml = self.clone();
        if saml.sign_requests && saml.sp_private_key.is_none() {
            let key = KeyPair::generate_for(&PKCS_RSA_SHA256)?;
            let mut certificate = CertificateParams::new(Vec::new())?;
            certificate
                .distinguished_name
                .push(DnType::CommonName, "laravel-sso service provider");
            let today = laravel::now().date();
            certificate.not_before = rcgen::date_time_ymd(
                today.year().into(),
                today.month().unsigned_abs(),
                today.day().unsigned_abs(),
            );
            certificate.not_after =
                certificate.not_before + std::time::Duration::from_secs(10 * 365 * 86_400);
            saml.sp_certificate = Some(certificate.self_signed(&key)?.pem());
            saml.sp_private_key = Some(key.serialize_pem());
        }
        Ok(saml)
    }

    /// When the last of the identity provider's certificates expires, in Unix seconds.
    pub(crate) fn certificates_expire_at(&self) -> Result<i64, String> {
        let mut last = i64::MIN;
        for certificate in &self.idp().map_err(|error| error.hint())?.certificates {
            let parsed = x509_cert::Certificate::from_der(certificate.as_der())
                .map_err(|error| {
                    format!("a certificate can't be read: {error}: replace it with the identity provider's, as PEM or base64")
                })?;
            let expires = parsed.tbs_certificate().validity().not_after;
            last =
                last.max(i64::try_from(expires.to_unix_duration().as_secs()).unwrap_or(i64::MAX));
        }
        Ok(last)
    }
}

fn invalid(field: &'static str, reason: String) -> Error {
    Error::InvalidSettings { field, reason }
}

impl fmt::Debug for Saml {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Saml")
            .field("entity_id", &self.entity_id)
            .field("sso_url", &self.sso_url)
            .field("certificates", &self.certificates.len())
            .field("sp_entity_id", &self.sp_entity_id)
            .field("sign_requests", &self.sign_requests)
            .field("sp_private_key", &"[redacted]")
            .field("subject_attribute", &self.subject_attribute)
            .field("email_attribute", &self.email_attribute)
            .field("name_attribute", &self.name_attribute)
            .field("groups_attribute", &self.groups_attribute)
            .field("trust_emails", &self.trust_emails)
            .finish_non_exhaustive()
    }
}
