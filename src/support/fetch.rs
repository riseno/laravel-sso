//! Every request the package sends to an identity provider. The addresses come from each tenant's
//! settings, so a tenant's admin could otherwise make the server fetch its own network (SSRF):
//! requests go over https to public addresses only, checked again as each connection resolves its
//! host, follow no redirects, wait 10 seconds at most, and read 1 MiB at most.
//! `SsoServiceProvider::allow_local_idps` lifts the address and https rules, for an identity
//! provider in development on `localhost` or in Docker.

use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;

use laravel::http::client::{Client, Error as ClientError, PendingRequest, reqwest};
use laravel::stream::TryStreamExt;
use laravel::time::ToSpan;
use serde::de::DeserializeOwned;
use url::{Host, Url};

use crate::Error;

const MAX_BODY: usize = 1 << 20;

static PUBLIC: LazyLock<Client> = LazyLock::new(|| client(false));
static LOCAL: LazyLock<Client> = LazyLock::new(|| client(true));

fn client(local: bool) -> Client {
    Client::new()
        .timeout(10.seconds())
        .connect_timeout(5.seconds())
        .configure_transport(move |transport| {
            let transport = transport.redirect(reqwest::redirect::Policy::none());
            if local {
                transport
            } else {
                transport.dns_resolver(PublicOnly)
            }
        })
}

/// Whether the application lets identity providers live on private addresses and plain http.
fn local() -> bool {
    crate::service_provider::settings().allow_local_idps
}

/// The URL, if the package may send requests to it: https, with a host and no user or password,
/// and not an address on a private network.
pub(crate) fn check(url: &str) -> Result<Url, Error> {
    let unsafe_url = |reason: &str| Error::UnsafeUrl {
        url: url.to_owned(),
        reason: reason.to_owned(),
    };
    let parsed = Url::parse(url).map_err(|error| unsafe_url(&error.to_string()))?;
    let local = local();
    match parsed.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return Err(unsafe_url("it isn't https")),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(unsafe_url("it has a user name or password in it"));
    }
    let public = match parsed.host() {
        None => return Err(unsafe_url("it has no host")),
        Some(Host::Domain(_)) => true,
        Some(Host::Ipv4(ip)) => is_public(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_public(IpAddr::V6(ip)),
    };
    if !public && !local {
        return Err(unsafe_url("it's an address on a private network"));
    }
    Ok(parsed)
}

/// A GET request to a URL [`check`] passed.
pub(crate) fn get(url: &Url) -> PendingRequest {
    sender().get(url.as_str()).accept_json()
}

/// A POST request to a URL [`check`] passed.
pub(crate) fn post(url: &Url) -> PendingRequest {
    sender().post(url.as_str()).accept_json()
}

fn sender() -> &'static Client {
    if local() { &LOCAL } else { &PUBLIC }
}

/// Sends the request and reads its JSON body, as [`body`] does.
pub(crate) async fn json<T: DeserializeOwned>(request: PendingRequest) -> Result<T, String> {
    serde_json::from_slice(&body(request).await?)
        .map_err(|error| format!("the response isn't the JSON expected: {error}"))
}

/// Sends the request and reads its body as text, such as SAML metadata, as [`body`] does.
pub(crate) async fn text(request: PendingRequest) -> Result<String, String> {
    String::from_utf8(body(request).await?).map_err(|_| "the response isn't UTF-8 text".to_owned())
}

/// Sends the request and reads its body, refusing a status other than 2xx with its body's OAuth
/// `error`, if any, and a body over 1 MiB.
async fn body(request: PendingRequest) -> Result<Vec<u8>, String> {
    let response = request.stream().await.map_err(describe)?;
    let status = response.status();
    let mut body = Vec::new();
    let mut chunks = response.chunks();
    while let Some(chunk) = chunks.try_next().await.map_err(describe)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(format!("the response is over {MAX_BODY} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let error = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|body| body.get("error")?.as_str().map(str::to_owned));
        return Err(match error {
            Some(error) => format!("HTTP {} with `{error}`", status.as_u16()),
            None => format!("HTTP {}", status.as_u16()),
        });
    }
    Ok(body)
}

fn describe(error: ClientError) -> String {
    format!("couldn't reach it: {error}")
}

/// Resolves a host as the system does, and refuses it when any of its addresses is private.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if let Some(private) = addresses.iter().find(|address| !is_public(address.ip())) {
                return Err(format!(
                    "{host} resolves to {}, an address on a private network",
                    private.ip()
                )
                .into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Whether an address is on the public internet: not loopback, private, link-local (such as a
/// cloud's metadata service at 169.254.169.254), shared, documentation, benchmarking, multicast,
/// reserved or unspecified.
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                || a == 0
                || a >= 240
                // Shared address space (carrier-grade NAT), 100.64.0.0/10.
                || (a == 100 && (64..128).contains(&b))
                // Benchmarking, 198.18.0.0/15.
                || (a == 198 && (18..20).contains(&b))
                // IETF protocol assignments, 192.0.0.0/24.
                || ip.octets()[..3] == [192, 0, 0])
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let first = ip.segments()[0];
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                // Unique local, fc00::/7, and link-local, fe80::/10.
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                // Documentation, 2001:db8::/32.
                || (first == 0x2001 && ip.segments()[1] == 0x0db8))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses_are_refused() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "2001:db8::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} counted as public");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "100.128.0.1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip} counted as private");
        }
    }

    #[tokio::test]
    async fn a_host_that_resolves_to_loopback_is_refused() {
        use reqwest::dns::Resolve;

        let name = "localhost".parse().unwrap();
        let error = PublicOnly.resolve(name).await.err().expect("refused");
        assert!(error.to_string().contains("private network"), "{error}");
    }
}
