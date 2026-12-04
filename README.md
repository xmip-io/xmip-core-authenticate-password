# xmip-core-authenticate-password

Authenticate by password: verifies a username and password against the capability's store of salted PBKDF2-HMAC-SHA256 verifiers. A technology of [xmip-core-authenticate](https://github.com/IlleNilsson/xmip-core-authenticate).

`PasswordAuthenticator::admits(user, secret)` is the gate's own verdict on the `password` claim a login makes, and what a server that logs a client in is handed as its check (`net::login::Check`): Xmip's SSH and FTP servers link no authenticator, since identity presentation is not a transport's (`architecture.toml`), and the System Tests' far ends prove a password through it (open problem 59).

SASL PLAIN (RFC 4616) is this mechanism's too, both sides: `plain::initial` writes the client's one message and `plain::read` reads it at the far end, which then asks the store as any `password` claim is asked. A protocol keeps only what frames the message, Kafka's `SaslAuthenticate` say (the owner, 2026-12-04: *Each authentication should be in its module aka repo*).

The mechanism, `password`, is declared by the authenticate capability (`authenticate::mechanism::password`), since several of its modules present or check it — SASL PLAIN, a login, the MySQL and MariaDB login plugins; `mechanism()` here names it. Until 2026-12-04 xmip-core declared it (ADR-0068, amendment 2026-12-04).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`IlleNilsson/.github@v1`.
