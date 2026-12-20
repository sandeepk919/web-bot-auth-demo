# Web Bot Auth: Agent vs. Impersonator

![Genuine agent versus impersonator](images/hero.png)

An interactive, local educational lab demonstrating how an AI agent can sign HTTP requests and how a merchant can verify those signatures before applying access policies. No OpenAI credentials or payments. The lab implements real Ed25519 cryptography and loopback HTTP, not live ChatGPT browser integration.

## Why this matters

OpenAI documents Web Bot Auth for certain cloud-browser traffic and automatic verification by Akamai, Cloudflare, HUMAN and Vercel. Authentication does not establish customer consent or grant checkout privileges.

![Documented production flow; merchant policy is illustrative](images/production-flow.png)

## Quick start

Requirements: Node.js 22+ and ports 8787–8789 free.

```bash
npm test
npm start
```

Open **http://127.0.0.1:8787**. Select a scenario, run it, inspect the signed request, public JWK and merchant response. No npm install is required.

![Lab architecture](images/lab-v2.png)

## Test cases

| Scenario | Expected HTTP status |
|---|---:|
| Valid signature | 200 |
| Forged signature | 401 |
| Tampered path | 401 |
| Expired signature | 401 |
| Exact replay after success | 409 |
| Unknown identity | 403 |
| Unsigned request | 401 |
| Verified agent without purchase authorization | 403 |
| Unknown key ID | 401 |

The test suite also checks the HTML route and an unknown scenario route. See [actual results](test-results.txt). Tests allocate ephemeral ports. The UI uses ports 8787–8789.

## How it works

- The agent generates ephemeral Ed25519 keys and signs a fixed set of HTTP components.
- The local directory exposes public JWKs with RFC 7638 thumbprint key IDs.
- The merchant accepts one configured directory identity mapped to a local HTTP endpoint; it never fetches arbitrary header URLs.
- The verifier uses a narrow dictionary-form syntax inspired by IETF draft-01, checks lifetime, resolves the key with 30-second caching, then reconstructs and verifies the covered components.
- A bounded in-memory nonce store rejects repeats within the validity period.
- Even a verified agent cannot perform checkout; the GET route is a read-only authorization probe.

## Protocol compatibility

OpenAI's documentation shows the older string form of Signature-Agent; the current draft-01 specifies a dictionary form. This lab uses only the latter fixed educational profile, not a general RFC 9421 or WBA-conformant parser. It is not intended to verify actual OpenAI traffic.

## Java 21 reference

The earlier dependency-free Java demo is in `reference/Demo.java`. It demonstrates the same basic fixed-profile concept with JDK HTTP servers/client. With a full JDK 21:

```bash
javac -d out reference/Demo.java
java -cp out Demo
```

The earlier Java version passed seven checks in its original environment; it was not recompiled during this package update because the current environment has a Java runtime but no compiler.

## Docker test runner (optional)

```bash
docker build -t wba-lab .
docker run --rm wba-lab
```

Container builds run the test suite; Docker is not needed for the UI and was not exercised here.

## Production boundaries

Do not expose this unauthenticated simulation service publicly. No real merchant, OpenAI keys, TLS, checkout, customer authentication, distributed state, Redis, key rotation or payment authorization. The narrow GET-only profile excludes message bodies and query parameters. Status codes are lab policy, not protocol requirements. Use an audited RFC 9421/Structured Fields implementation and vetted directory discovery, TLS, bounded state, redaction, atomic distributed replay protection as appropriate and separate customer/transaction authorization before production integration.

![Identity and authorization layers](images/trust.png)

## References

- [OpenAI merchant access](https://developers.openai.com/commerce/agent-access)
- [IETF WBA draft](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)
- [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)
- [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)
