#![forbid(unsafe_code)]
// A Party's bytes and text are read here: every offset, length and index is
// checked and refused when it does not fit, never wrapped or a panic.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Authenticate by password: a username and a password against the
//! capability's store of salted verifiers.
//!
//! The mechanism is `password` (ADR-0050 section 4): a username and password
//! over a protected channel — an FTPS `USER` and `PASS`, SASL PLAIN, a SQL
//! login. The first gate reads the name and calls it a `username` claim,
//! with the password riding on `Presented::proof` under the name `password`
//! and never on the record. This gate takes that claim, or one already named
//! `password`, and asks the store. The store is the capability's
//! `authenticate::store::CredentialStore`, so that `basic`, `digest` and
//! `scram` verify against the same enrollments without any of them depending
//! on this crate (ADR-0044).
//!
//! Proven, or refused with the reason: no proof, another mechanism's claim,
//! or a credential the store does not hold — the last without saying whether
//! it was the name or the password that was wrong.
//!
//! SASL PLAIN, the password presented as it is in a SASL exchange, is this
//! mechanism's too, both sides ([`plain`]).
//!
//! Outward, the same module presents a user and password to the far side,
//! in a login or in PLAIN ([`present::PasswordPresenter`]; ADR-0019 clause
//! 3, amendment 2026-12-04).

pub mod plain;
pub mod present;

pub use present::PasswordPresenter;

use std::fmt;

use authenticate::store::CredentialStore;
use authenticate::{AuthenticateError, Authenticator};
use context::Verified;
use identify::Presented;
use identify::evidence::PASSWORD;
use xcore::Mechanism;

/// The mechanism this module checks and presents: a username and password
/// over a protected channel — FTPS, SASL PLAIN, a SQL login. Declared by
/// the authenticate capability, since the MySQL and MariaDB login plugins
/// present it too (ADR-0068, amendment 2026-12-04).
#[must_use]
pub fn mechanism() -> Mechanism {
    authenticate::mechanism::password()
}

/// Verifies a `username` claim with a `password` proof against a store.
pub struct PasswordAuthenticator {
    store: CredentialStore,
}

/// The iterations alone: the verifiers are secret.
impl fmt::Debug for PasswordAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordAuthenticator")
            .field("iterations", &self.store.iterations())
            .finish_non_exhaustive()
    }
}

impl PasswordAuthenticator {
    #[must_use]
    pub fn new(store: CredentialStore) -> Self {
        Self { store }
    }

    /// The enrollments this verifies against.
    #[must_use]
    pub fn store(&self) -> &CredentialStore {
        &self.store
    }

    /// Whether `user` with `secret` is proven: this gate's own verdict on
    /// the `password` claim a login makes. What a server that logs a client
    /// in is handed as its check (`net::login::Check`) — Xmip's SSH and FTP
    /// servers link no authenticator — so a far end proves a password the
    /// one way a Receive Location's gate does.
    #[must_use]
    pub fn admits(&self, user: &str, secret: &str) -> bool {
        let claim = Presented::passed(mechanism(), user).with_proof(PASSWORD, secret);
        self.verify(&claim)
            .is_ok_and(|verified| verified == Verified::Proven)
    }
}

impl Authenticator for PasswordAuthenticator {
    fn mechanism(&self) -> Mechanism {
        mechanism()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        authenticate::account::user_claim(presented, &self.mechanism())?;
        let password = presented.proof(PASSWORD).ok_or_else(|| {
            AuthenticateError::new(format!(
                "no '{PASSWORD}' proof was presented with the username '{}'",
                presented.value
            ))
        })?;
        if presented.value.is_empty() {
            return Err(AuthenticateError::new("the username presented is empty"));
        }
        if self.store.verify(&presented.value, password) {
            Ok(Verified::Proven)
        } else {
            Ok(Verified::Refused)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use authenticate::{Acceptance, PartyRegistry, Refusal, authenticate};
    use xcore::{PartyId, Purpose};

    fn verifier() -> PasswordAuthenticator {
        PasswordAuthenticator::new(CredentialStore::from_entries(
            4096,
            [("alice", "pencil"), ("bob", "correct horse")],
        ))
    }

    fn claim(username: &str, password: &str) -> Presented {
        Presented::passed(authenticate::mechanism::username(), username)
            .with_proof(PASSWORD, password)
    }

    #[test]
    fn the_right_password_proves_the_username() {
        assert_eq!(
            verifier()
                .verify(&claim("alice", "pencil"))
                .expect("a password claim should be checked"),
            Verified::Proven
        );
        // A claim the first gate already filed under this mechanism reads too.
        let filed = Presented::passed(mechanism(), "bob").with_proof(PASSWORD, "correct horse");
        assert_eq!(
            verifier()
                .verify(&filed)
                .expect("a password claim should be checked"),
            Verified::Proven
        );
    }

    #[test]
    fn a_wrong_password_and_an_unknown_name_are_refused_alike() {
        let verifier = verifier();
        assert_eq!(
            verifier
                .verify(&claim("alice", "pen"))
                .expect("a password claim should be checked"),
            Verified::Refused
        );
        assert_eq!(
            verifier
                .verify(&claim("mallory", "pencil"))
                .expect("a password claim should be checked"),
            Verified::Refused
        );
    }

    #[test]
    fn a_login_is_admitted_on_the_gates_own_verdict_alone() {
        let verifier = verifier();
        assert!(verifier.admits("alice", "pencil"));
        assert!(!verifier.admits("alice", "pen"), "a wrong password");
        assert!(!verifier.admits("mallory", "pencil"), "an unknown name");
        assert!(!verifier.admits("", ""), "no one");
    }

    #[test]
    fn a_username_without_a_password_proof_is_refused_by_name() {
        let bare = Presented::passed(authenticate::mechanism::username(), "alice");
        let failure = verifier()
            .verify(&bare)
            .expect_err("a username without a password proof should be refused");
        assert!(
            failure.message.contains("'password' proof"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn another_mechanisms_claim_is_not_this_verifiers() {
        let key = Presented::passed(authenticate::mechanism::api_key(), "k-1")
            .with_proof("api-key", "secret");
        let failure = verifier()
            .verify(&key)
            .expect_err("another mechanism's claim should be refused");
        assert!(failure.message.contains("'api-key'"), "{}", failure.message);
    }

    #[test]
    fn the_password_never_reaches_the_record() {
        // Debug prints proof names only; the value on the record is the name.
        let presented = claim("alice", "pencil");
        let printed = format!("{presented:?}");
        assert!(printed.contains("password"));
        assert!(!printed.contains("pencil"));
        assert_eq!(presented.value, "alice");
    }

    struct Registry;

    impl PartyRegistry for Registry {
        fn resolve(&self, mechanism: &str, _purpose: Purpose, value: &str) -> Option<PartyId> {
            (mechanism == "password" && value == "alice").then(|| PartyId::new(7))
        }
    }

    #[test]
    fn through_the_gate_a_proven_password_resolves_to_its_party() {
        let verifier = verifier();
        let acceptance = Acceptance::closed().accepting(&mechanism());
        let filed = Presented::passed(mechanism(), "alice").with_proof(PASSWORD, "pencil");
        let identity = authenticate(&acceptance, &[&verifier], &Registry, &filed)
            .expect("the proven password should be accepted");
        assert_eq!(identity.party_id, Some(PartyId::new(7)));
        assert_eq!(identity.verified, Verified::Proven);
        assert_eq!(identity.evidence, [] as [(String, String); 0]);

        let wrong = Presented::passed(mechanism(), "alice").with_proof(PASSWORD, "pen");
        assert_eq!(
            authenticate(&acceptance, &[&verifier], &Registry, &wrong)
                .expect_err("a wrong password should be refused"),
            Refusal::NotProven {
                mechanism: "password".to_string(),
                detail: "the claim did not hold".to_string()
            }
        );
    }
}
