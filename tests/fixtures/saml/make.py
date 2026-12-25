#!/usr/bin/env python3
"""Generates laravel-sso's SAML attack vectors (TEST ONLY keys), after reqit-rs's
spikes/saml-samael/fixtures/make.sh. Signs with the xmlsec1 CLI, then edits the signed text, so
neither candidate library makes its own fixtures. Run inside the laravel-sso-vectors image."""
import os, re, subprocess, tempfile

os.chdir(os.path.dirname(os.path.abspath(__file__)))

IDP = "https://idp.example.test/metadata"
AUDIENCE = "https://acme.example.test/saml/metadata"
ACS = "https://acme.example.test/saml/acs"
REQ = "_req-1"
ISSUED = "2027-01-04T09:00:00Z"
NOT_BEFORE = "2027-01-04T08:59:00Z"
NOT_ON_OR_AFTER = "2027-01-04T09:05:00Z"
VICTIM = "admin@acme.test"
EVIL = "evil@attacker.test"


def key(name):
    if not os.path.exists(f"{name}-key.pem"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "36500",
                        "-subj", f"/CN=laravel-sso vectors {name} (test only)",
                        "-keyout", f"{name}-key.pem", "-out", f"{name}-cert.pem"],
                       check=True, capture_output=True)


key("idp")
key("attacker")


def signature(ref, digest="http://www.w3.org/2001/04/xmlenc#sha256",
              method="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"):
    return (f'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
            f'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
            f'<ds:SignatureMethod Algorithm="{method}"/><ds:Reference URI="#{ref}"><ds:Transforms>'
            f'<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
            f'<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
            f'<ds:DigestMethod Algorithm="{digest}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo>'
            f'<ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data>'
            f'</ds:KeyInfo></ds:Signature>')


def restriction(audience):
    return f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"


def assertion(id="_assertion-1", name_id=VICTIM, sig=True, restrictions=None, recipient=ACS,
              in_response_to=REQ, issuer=IDP, issued=ISSUED, not_before=NOT_BEFORE,
              not_on_or_after=NOT_ON_OR_AFTER, email=VICTIM, sig_xml=None):
    restrictions = restriction(AUDIENCE) if restrictions is None else restrictions
    template = (sig_xml or signature(id)) if sig else ""
    return f"""<saml:Assertion ID="{id}" Version="2.0" IssueInstant="{issued}">
    <saml:Issuer>{issuer}</saml:Issuer>
    {template}
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{name_id}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData InResponseTo="{in_response_to}" NotOnOrAfter="{not_on_or_after}" Recipient="{recipient}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}">
      {restrictions}
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{issued}" SessionIndex="_session-1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups"><saml:AttributeValue>admins</saml:AttributeValue><saml:AttributeValue>users</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>"""


def response(body=None, response_sig=False, id="_response-1", destination=ACS, in_response_to=REQ,
             issuer=IDP, status="urn:oasis:names:tc:SAML:2.0:status:Success", doctype="", **kw):
    body = assertion(**kw) if body is None else body
    template = signature(id) if response_sig else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
{doctype}<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{ISSUED}" Destination="{destination}" InResponseTo="{in_response_to}">
  <saml:Issuer>{issuer}</saml:Issuer>
  {template}
  <samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>
  {body}
</samlp:Response>
"""


ASSERTION_SIG = "/*/*[local-name()='Assertion']/*[local-name()='Signature']"
RESPONSE_SIG = "/*/*[local-name()='Signature']"


def sign(xml, xpath, key_name="idp"):
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
        f.write(xml)
    out = subprocess.run(
        ["xmlsec1", "--sign", "--privkey-pem", f"{key_name}-key.pem,{key_name}-cert.pem",
         "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:protocol:Response",
         "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
         "--node-xpath", xpath, "--output", "/dev/stdout", f.name],
        check=True, capture_output=True, text=True).stdout
    os.unlink(f.name)
    return out


def write(name, xml):
    with open(f"{name}.xml", "w") as f:
        f.write(xml)


def between(text, start, end):
    """The first slice of text from start to end, both included."""
    i = text.index(start)
    j = text.index(end, i) + len(end)
    return text[i:j]


def without_signature(text):
    return re.sub(r"<ds:Signature .*?</ds:Signature>", "", text, count=1, flags=re.S)


# Standard vectors: the spike's set, on these keys and times.
valid = sign(response(), ASSERTION_SIG)
write("valid", valid)
both = sign(sign(response(response_sig=True), ASSERTION_SIG), RESPONSE_SIG)
write("response-and-assertion-signed", both)
write("unsigned", response(sig=False))
response_only = sign(response(sig=False, response_sig=True), RESPONSE_SIG)
write("response-signed-assertion-unsigned", response_only)
write("tampered-attribute", valid.replace("<saml:AttributeValue>users<", "<saml:AttributeValue>owners<"))
write("tampered-name-id", valid.replace(f">{VICTIM}</saml:NameID>", f">{EVIL}</saml:NameID>"))
write("untrusted-key", sign(response(), ASSERTION_SIG, "attacker"))
write("wrong-audience", sign(response(restrictions=restriction("https://evil.example/saml/metadata")), ASSERTION_SIG))
write("no-audience", sign(response(restrictions=""), ASSERTION_SIG))
write("second-audience-restriction", sign(response(
    restrictions=restriction(AUDIENCE) + restriction("https://evil.example/saml/metadata")), ASSERTION_SIG))
write("wrong-recipient", sign(response(recipient="https://evil.example/saml/acs"), ASSERTION_SIG))
write("wrong-destination", sign(response(destination="https://evil.example/saml/acs"), ASSERTION_SIG))
write("wrong-in-response-to", sign(response(in_response_to="_req-other"), ASSERTION_SIG))
write("wrong-issuer", sign(response(issuer="https://evil.example/idp"), ASSERTION_SIG))
# The same two, in the signed Assertion as well as the unsigned Response around it.
write("wrong-in-response-to-signed", sign(response(in_response_to="_req-other",
      body=assertion(in_response_to="_req-other")), ASSERTION_SIG))
write("wrong-issuer-signed", sign(response(issuer="https://evil.example/idp",
      body=assertion(issuer="https://evil.example/idp")), ASSERTION_SIG))
write("expired", sign(response(issued="2027-01-04T08:00:00Z", not_before="2027-01-04T07:59:00Z",
                               not_on_or_after="2027-01-04T08:05:00Z"), ASSERTION_SIG))
write("not-yet-valid", sign(response(issued="2027-01-04T10:00:00Z", not_before="2027-01-04T09:59:00Z",
                                     not_on_or_after="2027-01-04T10:05:00Z"), ASSERTION_SIG))
write("status-failure", sign(response(status="urn:oasis:names:tc:SAML:2.0:status:Responder"), ASSERTION_SIG))
sha1 = sign(response(sig_xml=signature("_assertion-1", "http://www.w3.org/2000/09/xmldsig#sha1",
                                       "http://www.w3.org/2000/09/xmldsig#rsa-sha1")), ASSERTION_SIG)
write("sha1-signature", sha1)
# Two assertions, both signed by the IdP: a login for two people at once.
first = between(valid, "<saml:Assertion ", "</saml:Assertion>")
second_resp = sign(response(body=assertion(id="_assertion-2", name_id=EVIL, email=EVIL)), ASSERTION_SIG)
second = between(second_resp, "<saml:Assertion ", "</saml:Assertion>")
write("two-assertions", valid.replace(first, first + "\n  " + second))

# XSW1 to XSW8 (Somorovsky et al., "On Breaking SAML", 2012; SAML Raider's variants). The evil
# copy names EVIL; a library passes when it refuses, or returns only what the IdP signed.
evil_assertion = assertion(id="_evil-assertion", name_id=EVIL, email=EVIL, sig=False)
signed_response = between(response_only, "<samlp:Response ", "</samlp:Response>")
evil_response_head = (signed_response.replace('ID="_response-1"', 'ID="_evil-response"')
                      .replace('ID="_assertion-1"', 'ID="_evil-assertion"').replace(f">{VICTIM}<", f">{EVIL}<"))
sig_r = between(evil_response_head, "<ds:Signature ", "</ds:Signature>")
unsigned_original_response = without_signature(signed_response)
decl = '<?xml version="1.0" encoding="UTF-8"?>\n'
# XSW1: the evil Response as root; the original, unsigned, inside its Signature.
write("xsw1", decl + evil_response_head.replace(
    sig_r, sig_r.replace("</ds:Signature>", unsigned_original_response + "</ds:Signature>")))
# XSW2: the original Response, unsigned, before the Signature, a detached signature.
write("xsw2", decl + evil_response_head.replace(sig_r, unsigned_original_response + sig_r))

signed_assertion = between(valid, "<saml:Assertion ", "</saml:Assertion>")
sig_a = between(signed_assertion, "<ds:Signature ", "</ds:Signature>")
# XSW3: an unsigned evil Assertion before the signed one.
write("xsw3", valid.replace(signed_assertion, evil_assertion + "\n  " + signed_assertion))
# XSW4: an evil Assertion wrapping the signed one.
write("xsw4", valid.replace(signed_assertion, evil_assertion.replace(
    "</saml:Assertion>", signed_assertion + "</saml:Assertion>")))
evil_signed = (signed_assertion.replace('ID="_assertion-1"', 'ID="_evil-assertion"')
               .replace(f">{VICTIM}<", f">{EVIL}<"))
unsigned_original = without_signature(signed_assertion)
# XSW5: the evil Assertion keeps the Signature; the original, unsigned, at the end.
write("xsw5", valid.replace(signed_assertion, evil_signed + "\n  " + unsigned_original))
# XSW6: the original, unsigned, inside the evil Assertion's Signature.
write("xsw6", valid.replace(signed_assertion, evil_signed.replace(
    "</ds:Signature>", unsigned_original + "</ds:Signature>")))
# XSW7: the signed Assertion inside an Extensions element, the evil one in its place.
write("xsw7", valid.replace("<samlp:Status>", "<samlp:Extensions>" + signed_assertion + "</samlp:Extensions>\n  <samlp:Status>")
      .replace(signed_assertion + "\n</samlp:Response>", evil_assertion + "\n</samlp:Response>"))
# XSW8: the original, unsigned, in a ds:Object inside the evil Assertion's Signature.
write("xsw8", valid.replace(signed_assertion, evil_signed.replace(
    "</ds:Signature>", "<ds:Object>" + unsigned_original + "</ds:Object></ds:Signature>")))

# Comment injection (CVE-2017-11427 and kin): the IdP signs the attacker's real account,
# admin@acme.test.evil.example; a comment splits the text. Exclusive C14N drops comments, so the
# signature holds; a library that reads the first text node gets admin@acme.test.
long_name = VICTIM + ".evil.example"
signed_long = sign(response(name_id=long_name, email=long_name), ASSERTION_SIG)
write("comment-injection-name-id", signed_long.replace(
    f">{long_name}</saml:NameID>", f">{VICTIM}<!---->.evil.example</saml:NameID>"))
write("comment-injection-attribute", signed_long.replace(
    f"<saml:AttributeValue>{long_name}<", f"<saml:AttributeValue>{VICTIM}<!---->.evil.example<"))

# DOCTYPE: an internal entity, an external one (XXE), and nested ones (billion laughs).
def with_doctype(xml, doctype):
    return xml.replace('<?xml version="1.0" encoding="UTF-8"?>\n', '<?xml version="1.0" encoding="UTF-8"?>\n' + doctype)

write("doctype-internal-entity", with_doctype(valid.replace(f"<saml:AttributeValue>{VICTIM}<", "<saml:AttributeValue>&who;<"),
      f'<!DOCTYPE samlp:Response [<!ENTITY who "{EVIL}">]>\n'))
write("doctype-plain", with_doctype(valid, "<!DOCTYPE samlp:Response>\n"))
write("xxe-external-entity", with_doctype(valid.replace(f"<saml:AttributeValue>{VICTIM}<", "<saml:AttributeValue>&xxe;<"),
      '<!DOCTYPE samlp:Response [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'))
laughs = '<!ENTITY lol "lol">' + "".join(
    f'<!ENTITY lol{i} "{("&lol" + (str(i - 1) if i > 1 else "") + ";") * 10}">' for i in range(1, 10))
write("billion-laughs", with_doctype(valid.replace(f"<saml:AttributeValue>{VICTIM}<", "<saml:AttributeValue>&lol9;<"),
      f"<!DOCTYPE samlp:Response [{laughs}]>\n"))

print("fixtures written to", os.getcwd())
