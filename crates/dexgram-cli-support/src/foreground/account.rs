//! Personal logins for the foreground CLIs. The OS owns the only saved copy.
use std::io::{self, IsTerminal};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use dexgram_core::{Account, Session, Transport};
use keyring_core::{Entry, Error};
use zeroize::Zeroizing;

use super::{Platform, api, state, warn};
use crate::http::{DEFAULT_ORIGIN, HttpTransport, api_id};
use crate::input::{Feedback, piped_account, prompt_account};
use crate::json::{self, Login, Storage};
use crate::{diagnostic, output};

fn service(origin: &str) -> String {
    service_key(api_id(origin).as_deref())
}

fn service_key(id: Option<&str>) -> String {
    match id {
        None => "DexGram VPN".to_owned(),
        Some(id) => format!("DexGram VPN ({id})"),
    }
}

fn prompt() -> Result<Account> {
    ensure!(
        io::stdin().is_terminal(),
        "Account input requires a terminal. Run 'dexgram-vpn login' in a terminal or use --account-stdin with a private pipe."
    );
    prompt_account(Feedback::Masked)
}

fn saved(entry: &Entry) -> Result<Option<Account>> {
    const INVALID: &str = "Invalid saved account. Run 'dexgram-vpn login' again.";
    let bytes = match entry.get_secret() {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(Error::NoEntry) => return Ok(None),
        Err(error) => return Err(error).context(
            "Cannot read the saved account. Unlock the credential store or use --account-stdin.",
        ),
    };
    let number = std::str::from_utf8(&bytes).context(INVALID)?;
    Ok(Some(Account::parse(number).context(INVALID)?))
}

#[derive(Clone, Copy)]
pub(super) enum Prompt {
    IfMissing,
    Never,
}

pub(super) fn resolve(
    host: &Platform,
    api: &HttpTransport,
    from_stdin: bool,
    prompt_policy: Prompt,
) -> Result<Account> {
    if from_stdin {
        return piped_account();
    }
    if let Some(open) = host.credential
        && let Some(account) = saved(&open(&service(&api.origin()))?)?
    {
        diagnostic("Using the saved DexGram account.");
        return Ok(account);
    }
    ensure!(
        matches!(prompt_policy, Prompt::IfMissing),
        crate::json::NoSavedAccount::Personal
    );
    prompt()
}

fn remember(
    api: &impl Transport,
    entry: &Entry,
    account: Account,
    dir: &Path,
    id: Option<&str>,
) -> Result<()> {
    // Validate and close the API session before replacing an existing login.
    drop(Session::login(api, &account, &warn)?);
    state::change_login(dir, || {
        // Index before writing the secret. An interrupted write can leave an
        // empty marker, never a saved login without a cleanup reference.
        if let Some(id) = id {
            state::index_origin(dir, id)?;
        }
        entry
            .set_secret(account.expose_number().as_bytes())
            .context("Cannot save the account. Unlock the credential store and retry.")
    })
}

pub(super) fn login(host: &Platform, from_stdin: bool) -> Result<()> {
    let api = api()?;
    let account = if from_stdin {
        piped_account()?
    } else {
        prompt()?
    };
    let open = host
        .credential
        .context("Saving a login requires the native Windows or macOS build.")?;
    let id = api_id(&api.origin());
    let entry = open(&service_key(id.as_deref()))?;
    remember(&api, &entry, account, &(host.state_dir)()?, id.as_deref())?;
    output("Personal account saved. Run 'dexgram-vpn logout' to forget it.")
}

// The native credential stores can ask for authorization. Never use this
// operation as a periodic connection probe.
pub(super) fn profile(host: &Platform) -> Result<()> {
    let read = || -> Result<_> {
        let origin = HttpTransport::configured_origin()?
            .origin()
            .ascii_serialization();
        let protocol = state::protocol(&(host.state_dir)()?, None)?;
        let open = host
            .credential
            .context("Profile lookup requires the native credential store.")?;
        let configured = saved(&open(&service(&origin))?)?.is_some();
        Ok(if configured {
            Login::Configured {
                storage: Storage::Keyring,
                protocol_preference: protocol,
                mode: None,
            }
        } else {
            Login::Missing {
                protocol_preference: Some(protocol),
            }
        })
    };
    json::profile("personal", read(), io::stdout().lock())
}

fn forget(entry: &Entry) -> Result<bool> {
    match entry.delete_credential() {
        Ok(()) => Ok(true),
        Err(Error::NoEntry) => Ok(false),
        Err(error) => Err(error)
            .context("Cannot remove the saved account. Unlock the credential store and retry."),
    }
}

pub(super) fn forget_all(host: &Platform, dir: &Path) -> Result<()> {
    let open = host
        .credential
        .context("Removing logins requires a native build.")?;
    forget(&open(&service_key(None))?)?;
    state::remove_origins(dir, |id| {
        forget(&open(&service_key(Some(id)))?)?;
        Ok(())
    })
}

pub(super) fn logout(host: &Platform) -> Result<()> {
    let origin = HttpTransport::configured_origin()?
        .origin()
        .ascii_serialization();
    if origin != DEFAULT_ORIGIN {
        diagnostic(format_args!(
            "Removing only the login for the custom DexGram API at {origin}"
        ));
    }
    let open = host
        .credential
        .context("Removing a login requires the native Windows or macOS build.")?;
    let dir = (host.state_dir)()?;
    let removed = state::change_login(&dir, || {
        let removed = forget(&open(&service(&origin))?)?;
        if let Some(id) = api_id(&origin) {
            state::remove_origin(&dir, &id)?;
        }
        Ok(removed)
    })?;
    if removed {
        output("Saved account removed. Device ID retained.")
    } else {
        output("No saved account.")
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::Read;

    use dexgram_core::Request;
    use keyring_core::{api::CredentialStoreApi, mock};

    use super::*;

    const NUMBER: &str = "0123456789012345";
    const REJECTED: &str = "1111222233334444";

    #[derive(Default)]
    struct Api(RefCell<Vec<&'static str>>);

    impl Transport for Api {
        fn send(&self, request: &Request<'_>) -> Result<(u16, impl Read)> {
            self.0.borrow_mut().push(request.path());
            let (code, response) = match request {
                Request::Login(account) => match account.expose_number() {
                    NUMBER => (200, r#"{"token":"test.session"}"#),
                    REJECTED => (401, "private response"),
                    _ => panic!("Unexpected account"),
                },
                Request::Logout {
                    bearer: "test.session",
                } => (200, "{}"),
                _ => panic!("Login must only authenticate and close its session"),
            };
            Ok((code, response.as_bytes()))
        }
    }

    #[test]
    fn only_a_verified_number_is_saved_and_logout_is_local_and_repeatable() -> Result<()> {
        let api = Api::default();
        let store = mock::Store::new()?;
        let entry = store.build(&service(DEFAULT_ORIGIN), "personal", None)?;
        assert!(saved(&entry)?.is_none());
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        remember(
            &api,
            &entry,
            Account::parse("0123-4567 8901-2345")?,
            &dir,
            None,
        )?;
        assert_eq!(*api.0.borrow(), ["/v1/auth/account-id", "/v1/auth/logout"]);
        assert!(entry.get_secret()? == NUMBER.as_bytes());
        let error = remember(&api, &entry, Account::parse(REJECTED)?, &dir, None).unwrap_err();
        assert!(error.is::<dexgram_core::AccountRejected>());
        for secret in [REJECTED, "private response"] {
            assert!(!format!("{error:#}").contains(secret));
        }
        assert!(saved(&entry)?.unwrap().expose_number() == NUMBER);
        assert!(forget(&entry)?);
        assert!(!forget(&entry)?);
        assert!(saved(&entry)?.is_none());
        assert_eq!(api.0.borrow().len(), 3);
        Ok(())
    }

    #[test]
    fn a_custom_backend_cannot_retrieve_or_remove_another_origins_account() -> Result<()> {
        let store = mock::Store::new()?;
        let open = |origin| store.build(&service(origin), "personal", None);
        let origin = "https://api.example.invalid";
        assert!(!service(origin).contains("example.invalid"));
        open(origin)?.set_secret(NUMBER.as_bytes())?;
        for other in [DEFAULT_ORIGIN, "https://api.example.invalid:8443"] {
            assert!(saved(&open(other)?)?.is_none());
            assert!(!forget(&open(other)?)?);
        }
        assert!(saved(&open(origin)?)?.unwrap().expose_number() == NUMBER);
        Ok(())
    }

    #[test]
    fn locked_storage_and_malformed_credentials_are_not_missing_logins() -> Result<()> {
        let entry = mock::Store::new()?.build("test", "personal", None)?;
        let locked = || {
            let cred = entry.as_any().downcast_ref::<mock::Cred>().unwrap();
            cred.set_error(Error::NoStorageAccess(
                io::Error::from(io::ErrorKind::PermissionDenied).into(),
            ));
        };
        locked();
        assert!(saved(&entry).is_err());
        locked();
        assert!(forget(&entry).is_err());
        locked();
        let api = Api::default();
        let home = tempfile::tempdir()?;
        assert!(
            remember(
                &api,
                &entry,
                Account::parse(NUMBER)?,
                &home.path().join("DexGram VPN"),
                None
            )
            .is_err()
        );
        assert_eq!(*api.0.borrow(), ["/v1/auth/account-id", "/v1/auth/logout"]);
        assert!(saved(&entry)?.is_none());
        for invalid in [b"private-test-value".as_slice(), b"private-test-value\xff"] {
            entry.set_secret(invalid)?;
            let error = saved(&entry).err().unwrap();
            assert!(error.to_string().contains("login"));
            assert!(!format!("{error:#}").contains("private-test-value"));
        }
        Ok(())
    }
}
