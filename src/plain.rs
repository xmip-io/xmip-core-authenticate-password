//! SASL PLAIN (RFC 4616): a password presented as it is, both sides. One
//! message: the authorization identity, the user and the password, each
//! ended by a NUL but the last. The password travels as it is, so a
//! protocol speaks it over TLS alone, or where its operator says the wire is
//! private.
//!
//! The client writes it ([`initial`]) and the far end reads it ([`read`]):
//! a far end stepping a login through `authenticate::admit` is handed the
//! user and the password as a `password` claim for the gates
//! ([`PlainInward`]), which ask the store as any `password` claim is asked.
//! What frames the message — Kafka's `SaslAuthenticate`, an SMTP
//! `AUTH PLAIN` line in base 64 — stays with the protocol.

use authenticate::AuthenticateError;
use authenticate::admit::{Claim, Claiming, Inward, Opening};
use identify::Presented;
use identify::evidence::PASSWORD;

/// The mechanism's name, as a server lists it.
pub const MECHANISM: &str = "PLAIN";

/// The client's one message: no authorization identity, `user` and
/// `password`.
#[must_use]
pub fn initial(user: &str, password: &str) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(user.len().saturating_add(password.len()).saturating_add(2));
    message.push(0);
    message.extend_from_slice(user.as_bytes());
    message.push(0);
    message.extend_from_slice(password.as_bytes());
    message
}

/// What a PLAIN message carries, read and not yet believed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Plain<'a> {
    /// Who the client asks to act as; empty where it is the user itself.
    pub authzid: &'a str,
    /// The user it logs in as.
    pub user: &'a str,
    /// The password it presents.
    pub password: &'a str,
}

impl std::fmt::Debug for Plain<'_> {
    /// The names alone: a password is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plain")
            .field("authzid", &self.authzid)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// Read a PLAIN `message`.
///
/// # Errors
///
/// Where it is not three fields between two NULs, is not UTF-8, or names
/// no user or no password.
pub fn read(message: &[u8]) -> Result<Plain<'_>, AuthenticateError> {
    let text = str::from_utf8(message).map_err(|cause| {
        AuthenticateError::new(format!("the PLAIN message is not UTF-8: {cause}"))
    })?;
    let mut fields = text.split('\0');
    let (Some(authzid), Some(user), Some(password), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(AuthenticateError::new(
            "the PLAIN message is not an authorization identity, a user and a password",
        ));
    };
    if user.is_empty() || password.is_empty() {
        return Err(AuthenticateError::new(
            "the PLAIN message names no user or no password",
        ));
    }
    Ok(Plain {
        authzid,
        user,
        password,
    })
}

/// PLAIN's inward side: the one message read, and its user and password a
/// `password` claim for the gates. A client acting for another than itself
/// is refused: nothing authorizes one identity to act as another.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlainInward;

impl Inward for PlainInward {
    fn names(&self) -> &'static [&'static str] {
        &[MECHANISM]
    }

    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>> {
        (name == MECHANISM).then(|| {
            Box::new(Reading {
                named: opening.user.map(str::to_string),
            }) as Box<dyn Claiming>
        })
    }
}

/// One client's PLAIN message, and the user its protocol named before it,
/// where it named one.
struct Reading {
    named: Option<String>,
}

impl Claiming for Reading {
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError> {
        let plain = read(response)?;
        if !plain.authzid.is_empty() && plain.authzid != plain.user {
            return Err(AuthenticateError::new(format!(
                "the PLAIN client '{}' asks to act as '{}', which Xmip does not offer",
                plain.user, plain.authzid
            )));
        }
        if let Some(named) = self.named.as_deref().filter(|named| *named != plain.user) {
            return Err(AuthenticateError::new(format!(
                "the PLAIN client names '{}' where its protocol named '{named}'",
                plain.user
            )));
        }
        Ok(Claim::Presented(
            Presented::passed(crate::mechanism(), plain.user).with_proof(PASSWORD, plain.password),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use authenticate::present::Channel;

    /// SASL's opening: the channel alone.
    const SASL: Opening<'static> = Opening::on(Channel::protected());

    #[test]
    fn a_plain_message_is_a_password_claim_for_the_gates() {
        let mut reading = PlainInward
            .open(MECHANISM, &SASL)
            .expect("PLAIN should be offered");
        let Claim::Presented(claim) = reading
            .step(&initial("tim", "tanstaaf"))
            .expect("the PLAIN message should be read")
        else {
            panic!("a claim");
        };
        assert_eq!(claim.mechanism.name(), "password");
        assert_eq!(claim.value, "tim");
        assert_eq!(claim.proof(PASSWORD), Some("tanstaaf"));
        assert_eq!(reading.last(), b"");
        assert!(PlainInward.open("SCRAM-SHA-256", &SASL).is_none());
        let acting = PlainInward
            .open(MECHANISM, &SASL)
            .expect("PLAIN should be offered")
            .step(b"Ursel\0Kurt\0xipj3plmq")
            .expect_err("the PLAIN message should be refused");
        assert!(acting.message.contains("act as 'Ursel'"), "{acting}");
        assert!(!acting.message.contains("xipj3plmq"));
        let other = PlainInward
            .open(MECHANISM, &SASL.for_user("Ursel"))
            .expect("PLAIN should be offered")
            .step(&initial("Kurt", "xipj3plmq"))
            .expect_err("the PLAIN message should be refused");
        assert!(
            other
                .message
                .contains("names 'Kurt' where its protocol named 'Ursel'")
        );
        assert!(!other.message.contains("xipj3plmq"));
    }

    #[test]
    fn the_rfc_4616_message_is_written_and_read_back() {
        // RFC 4616 section 4's example, less its authorization identity.
        let message = initial("tim", "tanstaaftanstaaf");
        assert_eq!(message, b"\0tim\0tanstaaftanstaaf");
        let read = read(&message).expect("the PLAIN message should be read");
        assert_eq!((read.authzid, read.user), ("", "tim"));
        assert_eq!(read.password, "tanstaaftanstaaf");
        let acting =
            super::read(b"Ursel\0Kurt\0xipj3plmq").expect("the PLAIN message should be read");
        assert_eq!((acting.authzid, acting.user), ("Ursel", "Kurt"));
        assert!(!format!("{acting:?}").contains("xipj3plmq"));
    }

    #[test]
    fn a_message_of_another_shape_is_refused_in_words() {
        let refused = |message: &[u8]| {
            read(message)
                .expect_err("the PLAIN message should be refused")
                .message
        };
        assert!(refused(b"tim\0secret").contains("not an authorization identity"));
        assert!(refused(b"\0tim\0secret\0more").contains("not an authorization identity"));
        assert!(refused(b"\0\0secret").contains("no user"));
        assert!(refused(b"\0tim\0").contains("no password"));
        assert!(refused(b"\0tim\0\xff").contains("UTF-8"));
    }
}
