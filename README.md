# xmip-core-authenticate-password

Authenticate by a user and password, both sides. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

- **Inward**, `PasswordAuthenticator` verifies a `password` claim against the capability's store of salted PBKDF2-HMAC-SHA256 verifiers (`authenticate::store`). `PasswordAuthenticator::admits(user, secret)` is its verdict on the claim a login makes, and what a server that logs a client in is handed as its check (`net::login::Check`): Xmip's SSH and FTP servers link no authenticator, since identity presentation is not a transport's (`architecture.toml`), and the System Tests' far ends prove a password through it (open problem 59).
- **Outward**, `PasswordPresenter` presents a `password` identity in a login — FTP's `USER` and `PASS`, IBM MQ's MQCSP, an SSH or SQL login — where the protocol frames the user and the password in fields of its own (`Frame::Login`), or as SASL PLAIN (ADR-0019 clause 3).

SASL PLAIN (RFC 4616) is this mechanism's both ways, in `plain`: `plain::initial` writes the client's one message and `plain::read` reads it at the far end, which `PlainInward` steps through `authenticate::admit` as a `password` claim the gates ask the store about. PLAIN is presented on a channel TLS protects alone (RFC 4616 section 5), and a user or password holding a NUL, which ends PLAIN's fields, is refused before anything is written. A protocol keeps only what frames the message, Kafka's `SaslAuthenticate` say (the owner, 2026-12-04: *Each authentication should be in its module aka repo*).

The mechanism, `password`, is declared by the authenticate capability (`authenticate::mechanism::password`), since several of its modules present or check it — SASL PLAIN, a login, the MySQL and MariaDB login plugins, an NTLM logon; `mechanism()` here names it (ADR-0068, amendment 2026-12-04). `xmip-service` links the presenter, behind `authenticate-password`, which every transport that carries a login or SASL brings (ADR-0019, amendment 2026-12-05); it does not link the authenticator for a Receive Location (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
