//! Every request the package sends to an identity provider. The addresses come from each tenant's
//! settings, so a tenant's admin could otherwise make the server fetch its own network (SSRF):
//! requests go over https to public addresses only, checked again as each connection resolves its
//! host, follow no redirects, wait 10 seconds at most, and read 1 MiB at most. They don't go through
//! the environment's `HTTPS_PROXY`, which would resolve the host itself.
//! `SsoServiceProvider::allow_local_idps` lifts the address, https and proxy rules, for an identity
//! provider in development on `localhost` or in Docker.

use std::net::{IpAddr, SocketAddr};

use laravel::http::client::{Client, Error as ClientError, PendingRequest, reqwest};
use laravel::stream::TryStreamExt;
use laravel::time::ToSpan;
use serde::de::DeserializeOwned;
use url::{Host, Url};

use crate::Error;

const MAX_BODY: usize = 1 << 20;

/// The application's client for identity providers, which the provider registers: each
/// application's own, as a pooled connection is driven by the runtime that opened it, and a
/// test's runtime stops with its test while other tests' applications go on.
pub(crate) struct IdpClient(Client);

impl IdpClient {
    pub(crate) fn new(local: bool) -> Self {
        Self(client(local))
    }
}

fn client(local: bool) -> Client {
    Client::new()
        .timeout(10.seconds())
        .connect_timeout(5.seconds())
        .configure_transport(move |transport| {
            let transport = transport.redirect(reqwest::redirect::Policy::none());
            if local {
                transport
            } else {
                transport.no_proxy().dns_resolver(PublicOnly)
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
pub(crate) async fn get(url: &Url) -> PendingRequest {
    sender().await.get(url.as_str()).accept_json()
}

/// A POST request to a URL [`check`] passed.
pub(crate) async fn post(url: &Url) -> PendingRequest {
    sender().await.post(url.as_str()).accept_json()
}

/// The application's [`IdpClient`], or one of its own where the provider isn't registered.
async fn sender() -> Client {
    laravel::resolve::<IdpClient>()
        .await
        .map_or_else(|_| client(local()), |sender| sender.0.clone())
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

/// Resolves a host as the system does, and refuses it when any of its addresses is private, in the
/// words a host with no address gets, so a tenant's admin can't map the network by its names.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map(Iterator::collect)
                .unwrap_or_default();
            if addresses.is_empty() || addresses.iter().any(|address| !is_public(address.ip())) {
                return Err(format!("{host} isn't a name on the public internet").into());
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
                // IETF protocol assignments, 192.0.0.0/24, and 6to4's relays, 192.88.99.0/24.
                || ip.octets()[..3] == [192, 0, 0]
                || ip.octets()[..3] == [192, 88, 99])
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // An IPv4 address inside, which a gateway or the host's stack may reach for it, is
            // that address: mapped (::ffff:0:0/96), compatible (::/96, with :: and ::1), NAT64's
            // (64:ff9b::/96) or 6to4's (2002::/16)...
            let v4 = |high: u16, low: u16| {
                is_public(IpAddr::V4(std::net::Ipv4Addr::from(
                    (u32::from(high) << 16) | u32::from(low),
                )))
            };
            match segments {
                [0, 0, 0, 0, 0, 0 | 0xffff, high, low] | [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                    return v4(high, low);
                }
                [0x2002, high, low, ..] => return v4(high, low),
                _ => {}
            }
            let [first, second, third, ..] = segments;
            !(ip.is_multicast()
                // Unique local, fc00::/7, and link-local, fe80::/10.
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                // Teredo, 2001::/32, whose IPv4 address is hidden, and documentation, 2001:db8::/32.
                || (first == 0x2001 && (second == 0 || second == 0x0db8))
                // NAT64 for local use, 64:ff9b:1::/48.
                || (first == 0x64 && second == 0xff9b && third == 1))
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
            // An IPv4 address inside IPv6, as NAT64, 6to4 and the old compatible form carry one...
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::7f00:1",
            "64:ff9b:1::a00:1",
            "2002:a9fe:a9fe::1",
            "::7f00:1",
            // ...or Teredo, which hides it, and 6to4's relays.
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "192.88.99.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} counted as public");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "100.128.0.1",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip} counted as private");
        }
    }

    /// A host on the server's own network is refused in the words one with no address is, naming
    /// no address, so a tenant's admin can't map the network through `check`'s message.
    #[tokio::test]
    async fn a_host_that_resolves_to_loopback_is_refused_as_one_that_doesn_t_resolve() {
        use reqwest::dns::Resolve;

        let refused = async |host: &str| {
            let name = host.parse().unwrap();
            let error = PublicOnly.resolve(name).await.err().expect("refused");
            error.to_string()
        };
        let private = refused("localhost").await;
        assert!(private.contains("public internet"), "{private}");
        assert!(
            !private.contains("127.0.0.1") && !private.contains("::1"),
            "{private}"
        );
        assert_eq!(
            refused("nowhere.invalid").await,
            private.replace("localhost", "nowhere.invalid")
        );
    }

    /// An egress proxy in the environment would resolve the host itself, past the resolver above.
    #[tokio::test]
    async fn an_egress_proxy_carries_nothing_past_the_guard() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let address = format!("http://{}", proxy.local_addr().unwrap());
        // SAFETY: no other test in this binary reads the environment, or sends a request...
        unsafe { std::env::set_var("HTTPS_PROXY", address) };

        let app = laravel::Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create();
        let sent = app
            .scope(async || body(client(false).get("https://idp.nowhere.invalid/")).await)
            .await;
        assert!(proxy.accept().is_err(), "the request went to the proxy");
        assert!(sent.unwrap_err().contains("public internet"));
    }
}
