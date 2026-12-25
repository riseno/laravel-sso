# SAML attack vectors (test only)

SAML responses for the service provider's tests: a valid one, and each way a response can be
forged or replayed: tampered content, untrusted or SHA-1 signatures, wrong audience, recipient,
destination, `InResponseTo` or issuer, times outside the window, two assertions, the eight XML
Signature Wrapping attacks (XSW1 to XSW8), comments inside the `NameID`, a `DOCTYPE`, XXE and
billion laughs. They were issued at 2027-01-04T09:00:00Z, valid from 08:59 to 09:05, for the
service provider `https://acme.example.test/saml/metadata` and its ACS
`https://acme.example.test/saml/acs`, from the identity provider `https://idp.example.test/metadata`,
in response to `_req-1`.

`idp-cert.pem` is the identity provider's certificate, and `attacker-cert.pem` one it doesn't
trust. Their private keys aren't committed: `make.py` signs with the `xmlsec1` CLI, so no library
under test makes its own fixtures, and makes new keys when they're missing, so running it again
replaces every file here:

```sh
docker build -t laravel-sso-vectors tests/fixtures/saml
docker run --rm -v "$PWD/tests/fixtures/saml:/saml" laravel-sso-vectors python3 /saml/make.py
```
