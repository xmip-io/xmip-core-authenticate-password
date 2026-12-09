//! The outward side: a user and password presented to the far side
//! (ADR-0019 clause 3, amendment 2026-12-04), in this module, which checks
//! them inward.
//!
//! In a login — FTP's `USER` and `PASS`, IBM MQ's MQCSP, an SSH or SQL
//! login — the protocol frames the user and the password in fields of its
//! own, and which it is, and on what channel, is the transport's: the user
//! is the identity's value, which the transport holds, and what is
//! presented is the password. In SASL, PLAIN (RFC 4616): one message,
//! written by [`crate::plain`], its one writer, and on a protected channel
//! alone (RFC 4616 section 5). PLAIN's message is ended by NUL, so a user
//! or password holding one is refused before anything is written. No
//! refusal says the password.

use authenticate::AuthenticateError;
use authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Once, Presenter, Said, clear_refused, unpresented,
};
use xcore::{Mechanism, SecretKind};

/// A login: the password, beside the user, in the protocol's own fields.
pub const LOGIN: Form = Form::new(Frame::Login, "");

/// SASL PLAIN (RFC 4616), on a protected channel alone.
pub const PLAIN: Form = Form::new(Frame::Sasl, crate::plain::MECHANISM);

/// The user and password a Party's `password` identity holds, presented.
#[derive(Clone, Copy, Debug, Default)]
pub struct PasswordPresenter;

impl Presenter for PasswordPresenter {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn forms(&self) -> &'static [Form] {
        &[LOGIN, PLAIN]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form == LOGIN {
            let password = identity.held(SecretKind::Password, "password")?;
            return Ok(Once::saying(Said::from(password.to_string())));
        }
        if form != PLAIN {
            return Err(unpresented(&self.mechanism(), form));
        }
        if !channel.is_protected() {
            return Err(clear_refused(&self.mechanism(), form, "RFC 4616 section 5"));
        }
        let password = identity.held(SecretKind::Password, "password")?;
        let user = identity.value;
        if user.is_empty() || user.contains('\0') || password.contains('\0') {
            return Err(AuthenticateError::new(format!(
                "PLAIN carries a user that is not empty and neither a user nor a \
                 password holding NUL (RFC 4616 section 2): the user '{}' and the \
                 secret '{}' are not sent",
                user.escape_default(),
                identity.secret.name()
            )));
        }
        Ok(Once::saying(Said::new(crate::plain::initial(
            user, password,
        ))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcore::{Secret, SecretName};

    fn password(value: &str) -> Secret {
        let name = SecretName::new("party-x.login").expect("the secret's name should be valid");
        Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
            .expect("the password should make a secret")
    }

    #[test]
    fn a_login_presents_the_password_and_plain_the_user_and_password() {
        let held = password("drawn-1");
        let identity = Identity::new("xmip-out", &held);
        let login = PasswordPresenter
            .said(identity, LOGIN, &Channel::clear())
            .expect("a login should present the password, the channel the transport's to judge");
        assert_eq!(login.bytes(), b"drawn-1");
        let plain = PasswordPresenter
            .said(identity, PLAIN, &Channel::protected())
            .expect("PLAIN should be presented on a protected channel");
        assert_eq!(plain.bytes(), b"\0xmip-out\0drawn-1");
        assert_eq!(PLAIN.to_string(), "SASL 'PLAIN'");
        assert!(!format!("{login:?}{plain:?}").contains("drawn-1"));
    }

    #[test]
    fn plain_refuses_a_clear_channel_and_what_its_message_cannot_carry() {
        let held = password("drawn-2");
        let identity = Identity::new("xmip-out", &held);
        let clear = PasswordPresenter
            .said(identity, PLAIN, &Channel::clear())
            .expect_err("PLAIN on a clear channel should be refused");
        assert!(clear.message.contains("this one is clear"), "{clear}");
        assert!(!clear.message.contains("drawn-2"), "{clear}");

        let protected = Channel::protected();
        for user in ["", "xmip\0out"] {
            let identity = Identity::new(user, &held);
            assert!(PasswordPresenter.said(identity, PLAIN, &protected).is_err());
        }
        let broken = password("drawn-3\0x");
        let refused = PasswordPresenter
            .said(Identity::new("xmip-out", &broken), PLAIN, &protected)
            .expect_err("a password holding NUL should be refused");
        assert!(refused.message.contains("party-x.login"), "{refused}");
        assert!(!refused.message.contains("drawn-3"), "{refused}");
        let key = Form::new(Frame::Key, "");
        assert!(
            PasswordPresenter
                .present(identity, key, &protected)
                .is_err()
        );
    }
}
