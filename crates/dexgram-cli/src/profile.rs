//! Opt-in account storage. API tokens and tunnel credentials must
//! never appear in config.toml or command-line arguments.
use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::http::api_id;
use dexgram_core::Transport;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::private::{DirectorySyncFailed, LockedDir, MAX_PROFILE, PrivateDir};
use crate::{Account, Client, ProtocolChoice};

const CONFIG: &str = "config.toml";
const INVALID: &str = "Invalid config.toml. Check the private dexgram-vpn configuration.";
const TOOL_ERROR: &str =
    "Linux keyring unavailable. Check secret-tool and the Secret Service in your session.";

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Storage {
    Keyring,
    File,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "storage", rename_all = "lowercase", deny_unknown_fields)]
enum Profile {
    File {
        #[serde(alias = "origin", skip_serializing_if = "Option::is_none")]
        api_id: Option<String>,
        account_id: String,
        #[serde(default)]
        protocol: ProtocolChoice,
    },
    Keyring {
        #[serde(alias = "origin", skip_serializing_if = "Option::is_none")]
        api_id: Option<String>,
        key: String,
        #[serde(default)]
        protocol: ProtocolChoice,
    },
    // A user can set the transport without saving a login.
    #[serde(untagged)]
    Preferences { protocol: ProtocolChoice },
}

impl Drop for Profile {
    fn drop(&mut self) {
        if let Self::File { account_id, .. } = self {
            account_id.zeroize();
        }
    }
}

// Compare the original bytes, including comments and legacy fields, after
// releasing the directory lock for an external keyring operation.
struct SavedProfile {
    profile: Profile,
    text: Zeroizing<String>,
}

impl SavedProfile {
    fn read(dir: &PrivateDir) -> Result<Option<Self>> {
        let Some(text) = dir.try_read(CONFIG, MAX_PROFILE)? else {
            return Ok(None);
        };
        // A TOML error could include the line containing the secret.
        let profile: Profile = toml::from_str(&text).map_err(|_| anyhow::anyhow!(INVALID))?;
        if let Profile::Keyring { key, .. } = &profile {
            ensure!(
                key.len() == 36 && key.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
                INVALID
            );
        }
        Ok(Some(Self { profile, text }))
    }

    fn verify(&self, dir: &LockedDir) -> Result<()> {
        ensure!(
            dir.try_read(CONFIG, MAX_PROFILE)?.as_deref() == Some(&self.text),
            "The personal profile changed. Try again."
        );
        Ok(())
    }

    fn remove_login(&self, dir: &LockedDir) -> Result<Option<Self>> {
        let protocol = self.profile.protocol();
        let preferences = if protocol == ProtocolChoice::Auto {
            None
        } else {
            let profile = Profile::Preferences { protocol };
            let text = profile.serialize_private()?;
            Some(Self { profile, text })
        };
        let change = if let Some(settings) = &preferences {
            publish_profile(dir, Some(self), &settings.text).map(drop)
        } else {
            self.verify(dir)?;
            dir.remove(CONFIG).context("Cannot remove config.toml.")
        };
        if let Err(failure) = change {
            if failure.is::<DirectorySyncFailed>()
                && matches!(self.profile, Profile::Keyring { .. })
            {
                // A crash could bring back the old key reference. Keep the key
                // and restore its reference so a later logout can finish.
                let restore = publish_profile(dir, preferences.as_ref(), &self.text);
                return Err(restore_error(failure, restore));
            }
            return Err(failure);
        }
        Ok(preferences)
    }

    fn check_origin(&mut self, expected: &str) -> Result<bool> {
        let saved = match &mut self.profile {
            Profile::File { api_id, .. } | Profile::Keyring { api_id, .. } => api_id,
            Profile::Preferences { .. } => return Ok(false),
        };
        let binding = api_id(expected);
        let legacy = saved.as_deref() == Some(expected);
        ensure!(
            legacy || *saved == binding,
            "The saved account belongs to a different API. Check DEXGRAM_BACKEND_URL or use --account-stdin."
        );
        if legacy {
            *saved = binding;
        }
        Ok(legacy)
    }
}

fn lock_profile(base: &Path) -> Result<LockedDir> {
    PrivateDir::open(base, false)?
        .context("Personal configuration directory no longer available.")?
        .lock()
}

fn publish_profile(dir: &LockedDir, previous: Option<&SavedProfile>, text: &str) -> Result<bool> {
    dir.publish_checked(CONFIG, text.as_bytes(), previous.is_some(), || {
        previous.map_or(Ok(()), |saved| saved.verify(dir))
    })
    .context("Cannot write config.toml.")
}

impl Profile {
    fn protocol(&self) -> ProtocolChoice {
        match self {
            Self::File { protocol, .. }
            | Self::Keyring { protocol, .. }
            | Self::Preferences { protocol } => *protocol,
        }
    }

    fn new(
        origin: &str,
        account: &Account,
        storage: Storage,
        protocol: ProtocolChoice,
    ) -> Result<Self> {
        let api_id = api_id(origin);
        Ok(match storage {
            Storage::File => Self::File {
                api_id,
                account_id: account.0.expose_number().to_owned(),
                protocol,
            },
            Storage::Keyring => {
                // The keyring entry name is independent of the account and device ID.
                let key = std::fs::read_to_string("/proc/sys/kernel/random/uuid")?
                    .trim()
                    .to_owned();
                Self::Keyring {
                    api_id,
                    key,
                    protocol,
                }
            }
        })
    }

    fn serialize_private(&self) -> Result<Zeroizing<String>> {
        let text = Zeroizing::new(toml::to_string(self).map_err(|_| anyhow::anyhow!(INVALID))?);
        ensure!(text.len() as u64 <= MAX_PROFILE, "Configuration too large.");
        Ok(text)
    }

    fn clear_unused_key(&self, base: &Path, tool: &dyn Fn() -> Command) -> Result<()> {
        if let Self::Keyring { key, .. } = self {
            let dir = lock_profile(base)?;
            if let Some(current) = SavedProfile::read(&dir)?
                && let Self::Keyring { key: active, .. } = &current.profile
            {
                ensure!(
                    key != active,
                    "The current profile still uses this keyring entry."
                );
            }
            drop(dir);
            secret_command(tool, key, SecretOperation::Clear)?;
        }
        Ok(())
    }
}

fn base_dir() -> Result<PathBuf> {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| crate::private::home_dir().map(|p| p.join(".config")))
        .context("Cannot locate the configuration directory. Check XDG_CONFIG_HOME or HOME.")
}

enum SecretOperation<'a> {
    Lookup(Option<&'a AtomicBool>),
    Store(&'a Account),
    Clear,
}

fn keyring_program(privileged: bool) -> &'static Path {
    if !privileged {
        return Path::new("secret-tool");
    }
    option_env!("DEXGRAM_SECRET_TOOL")
        .into_iter()
        .chain(["/run/current-system/sw/bin/secret-tool"])
        .map(Path::new)
        .find(|path| path.is_absolute() && path.is_file())
        .unwrap_or_else(|| Path::new("/usr/bin/secret-tool"))
}

fn secret_tool() -> Command {
    Command::new(keyring_program(rustix::process::geteuid().is_root()))
}

fn secret_command(
    tool: &dyn Fn() -> Command,
    key: &str,
    operation: SecretOperation<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    // Allow whitespace around a single 16-digit number. Leave the sudo
    // helper and control socket time to return the result after a prompt.
    const MAX_REPLY_BYTES: usize = 64;
    const PROMPT_TIMEOUT: Duration = Duration::from_secs(60);
    let mut command = tool();
    let mut stdin = Stdio::null();
    let mut stop = None;
    match operation {
        SecretOperation::Lookup(cancel) => {
            command.arg("lookup");
            stop = cancel;
        }
        SecretOperation::Store(account) => {
            command.args(["store", "--label=DexGram VPN"]);
            // One fixed-size account fits in an empty pipe before spawning.
            let (read, mut write) = std::io::pipe()?;
            write.write_all(account.0.expose_number().as_bytes())?;
            stdin = Stdio::from(read);
        }
        SecretOperation::Clear => {
            command.arg("clear");
        }
    }
    command
        .args(["application", "dexgram-vpn", "profile", key])
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut output = Zeroizing::new(Vec::with_capacity(MAX_REPLY_BYTES));
    let (status, _) = crate::helper::run_into(
        &mut command,
        &mut output,
        MAX_REPLY_BYTES,
        PROMPT_TIMEOUT,
        stop,
    )
    .context(TOOL_ERROR)?;
    ensure!(status.success(), TOOL_ERROR);
    Ok(output)
}

fn lock_for_lookup(dir: PrivateDir, stop: Option<&AtomicBool>) -> Result<LockedDir> {
    if let Some(stop) = stop {
        crate::check_stop(stop)?;
        return dir
            .try_lock()?
            .context("The personal profile is busy. Try again.");
    }
    dir.lock()
}

/// One private profile read supplies the login and its transport preference.
#[derive(Default)]
pub struct PersonalProfile {
    pub account: Option<Account>,
    pub protocol: ProtocolChoice,
}

impl PersonalProfile {
    /// Inspect the configured login without retrieving a key or migrating a file.
    /// A keyring reference says nothing about whether the key can be unlocked.
    ///
    /// # Errors
    /// Fails on unsafe, invalid, busy or origin-mismatched profiles.
    pub fn settings(origin: &str) -> Result<(Option<Storage>, ProtocolChoice)> {
        let Some(dir) = PrivateDir::open(&base_dir()?, false)? else {
            return Ok((None, ProtocolChoice::Auto));
        };
        let dir = dir
            .try_lock()?
            .context("The personal profile is busy. Try again.")?;
        let Some(mut saved) = SavedProfile::read(&dir)? else {
            return Ok((None, ProtocolChoice::Auto));
        };
        saved.check_origin(origin)?;
        let storage = match &saved.profile {
            Profile::Preferences { .. } => None,
            Profile::Keyring { .. } => Some(Storage::Keyring),
            Profile::File { account_id, .. } => {
                Account::parse(account_id)?;
                Some(Storage::File)
            }
        };
        Ok((storage, saved.profile.protocol()))
    }

    /// Omit the origin for an explicit stdin login. Never query the keyring in that case.
    ///
    /// # Errors
    /// Reports invalid settings, origin mismatches, cancelled or failed lookups.
    pub fn read(origin: Option<&str>, stop: Option<&AtomicBool>) -> Result<Self> {
        read_profile(&base_dir()?, origin, &secret_tool, stop)
    }
}

fn read_profile(
    base: &Path,
    origin: Option<&str>,
    tool: &dyn Fn() -> Command,
    stop: Option<&AtomicBool>,
) -> Result<PersonalProfile> {
    let Some(dir) =
        PrivateDir::open(base, false).context("Cannot open the configuration directory.")?
    else {
        return Ok(PersonalProfile::default());
    };
    let dir = lock_for_lookup(dir, stop)?;
    let Some(mut saved) = SavedProfile::read(&dir)? else {
        return Ok(PersonalProfile::default());
    };
    let protocol = saved.profile.protocol();
    let Some(origin) = origin else {
        return Ok(PersonalProfile {
            account: None,
            protocol,
        });
    };
    if saved.check_origin(origin)? {
        // Only migrate a legacy profile after checking its original binding.
        let updated = saved.profile.serialize_private()?;
        publish_profile(&dir, Some(&saved), &updated)
            .context("Cannot update the saved account format.")?;
        saved.text = updated;
    }
    drop(dir);
    let account = match &saved.profile {
        Profile::Preferences { .. } => None,
        Profile::File { account_id, .. } => Some(Account::parse(account_id)?),
        Profile::Keyring { key, .. } => {
            let number = secret_command(tool, key, SecretOperation::Lookup(stop))?;
            let dir = PrivateDir::open(base, false)?
                .context("Personal configuration directory no longer available.")?;
            saved.verify(&lock_for_lookup(dir, stop)?)?;
            Some(Account::parse(
                std::str::from_utf8(&number).context(TOOL_ERROR)?,
            )?)
        }
    };
    Ok(PersonalProfile { account, protocol })
}

fn load(
    base: &Path,
    origin: &str,
    tool: &dyn Fn() -> Command,
    stop: Option<&AtomicBool>,
) -> Result<Option<Account>> {
    Ok(read_profile(base, Some(origin), tool, stop)?.account)
}

fn save(
    base: &Path,
    origin: &str,
    account: &Account,
    storage: Storage,
    tool: &dyn Fn() -> Command,
) -> Result<()> {
    let dir = PrivateDir::open(base, true)?.context("Configuration directory unavailable.")?;
    let dir = dir.lock()?;
    let mut old = SavedProfile::read(&dir)?;
    if let Some(saved) = &mut old {
        saved.check_origin(origin)?;
    }
    drop(dir);
    let protocol = old
        .as_ref()
        .map(|saved| saved.profile.protocol())
        .unwrap_or_default();
    let profile = Profile::new(origin, account, storage, protocol)?;
    let text = profile.serialize_private()?;
    if let Profile::Keyring { key, .. } = &profile {
        secret_command(tool, key, SecretOperation::Store(account)).context(
            "Cannot save the account in the keyring. Use 'dexgram-vpn login --file' for a private plain-text file \
             or 'sudo dexgram-vpn login --system' for the service."
        )?;
    }
    let published = (|| -> Result<()> {
        let dir = lock_profile(base)?;
        let installed = publish_profile(&dir, old.as_ref(), &text)?;
        ensure!(installed, "Another process created config.toml.");
        Ok(())
    })();
    if let Err(failure) = published {
        if failure.is::<DirectorySyncFailed>() {
            return Err(failure);
        }
        if let Err(error) = profile.clear_unused_key(base, tool) {
            return Err(failure.context(format!("Cannot remove the new keyring entry. {error:#}")));
        }
        return Err(failure);
    }
    if let Some(previous) = old {
        previous
            .profile
            .clear_unused_key(base, tool)
            .context("Account saved. The old keyring entry still needs to be removed.")?;
    }
    Ok(())
}

fn restore_error(failure: anyhow::Error, restore: Result<bool>) -> anyhow::Error {
    match restore {
        Ok(true) => {
            failure.context("Personal profile restored. Retry logout to remove the keyring entry.")
        }
        Ok(false) => {
            failure.context("Another profile was saved. The old keyring entry may still exist.")
        }
        Err(error) if error.is::<DirectorySyncFailed>() => failure.context(format!(
            "Personal profile restored but not synchronized. Retry logout. {error:#}"
        )),
        Err(error) => failure.context(format!(
            "Cannot restore the personal profile. The old keyring entry may still exist. {error:#}"
        )),
    }
}

fn forget(base: &Path, tool: &dyn Fn() -> Command) -> Result<bool> {
    let Some(dir) = PrivateDir::open(base, false)? else {
        return Ok(false);
    };
    let dir = dir.lock()?;
    let Some(saved) = SavedProfile::read(&dir)? else {
        return Ok(false);
    };
    if matches!(saved.profile, Profile::Preferences { .. }) {
        return Ok(false);
    }
    // Remove the reference while locked. Never unlink a file after a prompt.
    let preferences = saved.remove_login(&dir)?;
    drop(dir);
    if let Profile::Keyring { .. } = &saved.profile {
        if let Err(failure) = saved.profile.clear_unused_key(base, tool) {
            // Only restore the reference if nobody else saved a new profile.
            let restore = lock_profile(base)
                .and_then(|dir| publish_profile(&dir, preferences.as_ref(), &saved.text));
            return Err(restore_error(failure, restore));
        }
        ensure!(
            lock_profile(base)?.try_read(CONFIG, MAX_PROFILE)?.as_ref()
                == preferences.as_ref().map(|settings| &settings.text),
            "The previous account was removed. Another profile was saved during logout."
        );
    }
    Ok(true)
}

fn remember(
    api: &impl Transport,
    base: &Path,
    origin: &str,
    account: Account,
    storage: Storage,
    tool: &dyn Fn() -> Command,
) -> Result<()> {
    drop(account.login(api)?);
    save(base, origin, &account, storage, tool)
}

impl Client {
    /// Validate the account and close the test session before writing anything.
    /// Validation never requests a VPN token or registers a device.
    ///
    /// # Errors
    /// Reports authentication, storage and keyring failures. The new profile can
    /// already be visible if directory sync or old key removal fails.
    pub fn remember(&self, account: Account, storage: Storage) -> Result<()> {
        remember(
            self,
            &base_dir()?,
            &self.origin(),
            account,
            storage,
            &secret_tool,
        )
    }
}

impl Account {
    /// Path of the personal profile, including any XDG override.
    ///
    /// # Errors
    /// Fails when no absolute personal configuration directory can be resolved.
    pub fn profile_path() -> Result<PathBuf> {
        Ok(base_dir()?.join("dexgram-vpn").join(CONFIG))
    }

    /// The profile cannot change the authentication endpoint.
    ///
    /// # Errors
    /// A missing profile yields `Ok(None)`. A different origin, broken profile
    /// or failed keyring lookup is an error.
    pub fn remembered(origin: &str) -> Result<Option<Self>> {
        load(&base_dir()?, origin, &secret_tool, None)
    }

    /// Look up the account for a pending foreground switch. Disconnect
    /// cancels a keyring prompt, and a busy profile is left untouched.
    ///
    /// # Errors
    /// Reports cancellation, lock contention and the errors of [`Self::remembered`].
    pub fn remembered_until(origin: &str, stop: &AtomicBool) -> Result<Option<Self>> {
        load(&base_dir()?, origin, &secret_tool, Some(stop))
    }

    /// Forget the local account and keep a forced protocol, device ID and other sessions.
    ///
    /// # Errors
    /// Reports removal errors and intervening edits. A failed keyring removal
    /// attempts to restore the previous reference without replacing a new profile.
    /// Returns `Ok(false)` if no login is saved.
    pub fn forget() -> Result<bool> {
        forget(&base_dir()?, &secret_tool)
    }

    /// For the private channel between the sudo process and its caller.
    ///
    /// # Errors
    /// Rejects an unexpected identity or output descriptor and propagates
    /// account retrieval and write errors.
    pub fn send_saved_to_parent(origin: Option<&str>) -> Result<()> {
        use rustix::fs::{fcntl_get_seals, fstat};
        use rustix::process::geteuid;
        let out = std::io::stdout();
        let info = fstat(&out)?;
        ensure!(
            !geteuid().is_root()
                && info.st_uid == 0
                && info.st_nlink == 0
                && info.st_size == 0
                && info.st_mode & 0o777 == 0o600
                && fcntl_get_seals(&out).is_ok(),
            "Internal account channel unavailable."
        );
        let profile = PersonalProfile::read(origin, None)?;
        let mut pipe = out.lock();
        writeln!(pipe, "{}", profile.protocol.name())?;
        if let Some(account) = profile.account {
            pipe.write_all(account.0.expose_number().as_bytes())?;
        }
        pipe.flush()?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::api::DEFAULT_ORIGIN;
    use crate::device::tests::StateDir;
    use dexgram_core::Request;
    use serde_json::json;
    use std::cell::RefCell;
    use std::fs::{self, Permissions};
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    const ORIGIN: &str = "https://api.example.invalid";
    const ID: &str = "0123456789012345";
    const BAD: &str = "1000000000000000";

    #[derive(Default)]
    pub(crate) struct Mock(pub(crate) RefCell<Vec<String>>);

    impl Transport for Mock {
        fn send(&self, request: &Request<'_>) -> Result<(u16, impl Read)> {
            let path = request.path();
            let bearer = request.bearer();
            let body = request.body().map(serde_json::to_value).transpose()?;
            self.0.borrow_mut().push(path.into());
            let response = match path {
                "/v1/auth/account-id" => {
                    assert!(bearer.is_none());
                    if body != Some(json!({"accountId": ID})) {
                        anyhow::bail!("Account rejected");
                    }
                    json!({"token":"demo.fake.token","expiresInSeconds":3600})
                }
                "/v1/auth/logout" => {
                    assert_eq!(bearer, Some("demo.fake.token"));
                    json!({"status":"logged_out"})
                }
                _ => panic!("Login must never create a device or a tunnel"),
            };
            Ok((200, std::io::Cursor::new(serde_json::to_vec(&response)?)))
        }
    }

    fn config(state: &StateDir) -> PathBuf {
        state.base().join("dexgram-vpn/config.toml")
    }

    fn fake_tool(state: &StateDir) -> impl Fn() -> Command {
        let dir = state.base();
        let script = r#"
set -eu
umask 077
dir=$0
printf '%s\n' "$*" >> "$dir/arguments"
op=$1
shift
if [ "$op" = store ]; then
    test "$1" = "--label=DexGram VPN"
    shift
fi
test "$#" = 4
test "$1:$2:$3" = application:dexgram-vpn:profile
case "$op" in
  store) cat > "$dir/$4" ;;
  lookup) cat "$dir/$4" ;;
  clear) rm "$dir/$4" ;;
  *) exit 1 ;;
esac
"#;
        move || {
            let mut command = Command::new("sh");
            command.args(["-c", script]).arg(dir);
            command
        }
    }

    #[test]
    fn only_unprivileged_keyring_commands_use_path() {
        assert!(keyring_program(true).is_absolute());
        assert_eq!(keyring_program(false), Path::new("secret-tool"));
    }

    #[test]
    fn a_transport_preference_works_without_a_login_and_survives_storage_changes() -> Result<()> {
        for choice in [
            ProtocolChoice::Auto,
            ProtocolChoice::Http2,
            ProtocolChoice::Http3,
        ] {
            let state = StateDir::new();
            let base = state.base();
            let tool = fake_tool(&state);
            assert_eq!(
                read_profile(base, Some(ORIGIN), &tool, None)?.protocol,
                ProtocolChoice::Auto
            );
            let text = format!("protocol = \"{}\"\n", choice.name());
            let dir = PrivateDir::open(base, true)?.unwrap().lock()?;
            assert!(dir.publish(CONFIG, text.as_bytes(), false)?);
            drop(dir);
            let initial = read_profile(base, Some(ORIGIN), &tool, None)?;
            assert!(initial.account.is_none());
            assert_eq!(initial.protocol, choice);
            assert!(!forget(base, &tool)?);
            for storage in [Storage::Keyring, Storage::File] {
                save(base, ORIGIN, &Account::parse(ID)?, storage, &tool)?;
                let saved = read_profile(base, Some(ORIGIN), &tool, None)?;
                assert_eq!(saved.protocol, choice);
                assert!(saved.account.unwrap().0.expose_number() == ID);
                let piped =
                    read_profile(base, None, &|| panic!("Unexpected keyring lookup"), None)?;
                assert!(piped.account.is_none());
                assert_eq!(piped.protocol, choice);
            }
            assert!(forget(base, &tool)?);
            let logged_out = read_profile(base, Some(ORIGIN), &tool, None)?;
            assert!(logged_out.account.is_none());
            assert_eq!(logged_out.protocol, choice);
            if choice != ProtocolChoice::Auto {
                assert!(fs::read_to_string(config(&state))? == text);
            }
        }
        Ok(())
    }

    #[test]
    fn keyring_logout_keeps_only_the_forced_protocol_and_can_retry() -> Result<()> {
        let state = StateDir::new();
        let base = state.base();
        let tool = fake_tool(&state);
        let settings = b"protocol = \"http2\"\n";
        let dir = PrivateDir::open(base, true)?.unwrap().lock()?;
        assert!(dir.publish(CONFIG, settings, false)?);
        drop(dir);
        save(base, ORIGIN, &Account::parse(ID)?, Storage::Keyring, &tool)?;
        let path = config(&state);
        let before = fs::read(&path)?;
        assert!(forget(base, &|| Command::new("/missing/secret-tool")).is_err());
        assert!(fs::read(&path)? == before);
        assert!(forget(base, &tool)?);
        assert!(fs::read(&path)? == settings);
        assert!(!forget(base, &tool)?);

        // A failed prompt must not bring a login back over a manual edit.
        save(base, ORIGIN, &Account::parse(ID)?, Storage::Keyring, &tool)?;
        let edited = b"protocol = \"http3\"\n";
        assert!(
            forget(base, &|| {
                fs::write(&path, edited).unwrap();
                Command::new("/missing/secret-tool")
            })
            .is_err()
        );
        assert!(fs::read(&path)? == edited);
        Ok(())
    }

    #[test]
    fn an_unsynced_logout_keeps_a_retryable_keyring_reference() -> Result<()> {
        for protocol in ["auto", "http2", "http3"] {
            let state = StateDir::new();
            let base = state.base();
            let tool = fake_tool(&state);
            let dir = PrivateDir::open(base, true)?.unwrap().lock()?;
            let preference = format!("protocol = \"{protocol}\"\n");
            assert!(dir.publish(CONFIG, preference.as_bytes(), false)?);
            drop(dir);
            save(base, ORIGIN, &Account::parse(ID)?, Storage::Keyring, &tool)?;
            let mut dir = lock_profile(base)?;
            let before = SavedProfile::read(&dir)?.unwrap();
            let error = dir
                .without_directory_sync(|locked| before.remove_login(locked))
                .err()
                .unwrap();
            assert!(error.is::<DirectorySyncFailed>());
            assert!(error.to_string().contains("Retry logout"));
            before.verify(&dir)?;
            drop(dir);
            assert!(load(base, ORIGIN, &tool, None)?.is_some());
            assert!(forget(base, &tool)?);
            if protocol == "auto" {
                assert!(!config(&state).try_exists()?);
            } else {
                assert!(fs::read_to_string(config(&state))? == preference);
            }
        }
        Ok(())
    }

    #[test]
    fn a_preference_cannot_hide_a_broken_login_or_unknown_field() {
        for settings in [
            "protocol = 'invalid'",
            "protocol = 'http2'\nprotocol = 'http3'",
            "protocol = 'http3'\nunknown = true",
            "protocol = 'http3'\nstorage = 'file'",
            "protocol = 'http3'\naccount_id = '0123456789012345'",
            "protocol = 'http3'\nstorage = 'keyring'\nkey = 'test'\naccount_id = 'private'",
        ] {
            assert!(toml::from_str::<Profile>(settings).is_err());
        }
    }

    #[test]
    fn both_storage_modes_omit_urls_and_preserve_the_origin_binding() {
        for storage in [Storage::File, Storage::Keyring] {
            for origin in [DEFAULT_ORIGIN, ORIGIN] {
                let state = StateDir::new();
                let tool = fake_tool(&state);
                let base = state.base();
                save(base, origin, &Account::parse(ID).unwrap(), storage, &tool).unwrap();
                let text = fs::read_to_string(config(&state)).unwrap();
                assert!(!text.contains("://") && !text.contains("origin"));
                assert_eq!(text.contains("api_id"), origin != DEFAULT_ORIGIN);
                assert_eq!(
                    load(base, origin, &tool, None)
                        .unwrap()
                        .unwrap()
                        .0
                        .expose_number(),
                    ID
                );
                for other in [DEFAULT_ORIGIN, ORIGIN, "https://different.invalid"] {
                    if other != origin {
                        assert!(load(base, other, &tool, None).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn legacy_urls_are_removed_only_after_an_origin_match() {
        for storage in [Storage::File, Storage::Keyring] {
            for origin in [DEFAULT_ORIGIN, ORIGIN] {
                let state = StateDir::new();
                let tool = fake_tool(&state);
                let base = state.base();
                save(base, origin, &Account::parse(ID).unwrap(), storage, &tool).unwrap();
                let path = config(&state);
                let clean = fs::read_to_string(&path).unwrap();
                let mut legacy = clean.parse::<toml::Table>().unwrap();
                legacy.remove("api_id");
                legacy.insert("origin".into(), origin.into());
                let legacy = toml::to_string(&legacy).unwrap();
                fs::write(&path, &legacy).unwrap();
                assert!(load(base, "https://different.invalid", &tool, None).is_err());
                assert_eq!(fs::read_to_string(&path).unwrap(), legacy);
                assert_eq!(
                    load(base, origin, &tool, None)
                        .unwrap()
                        .unwrap()
                        .0
                        .expose_number(),
                    ID
                );
                assert_eq!(fs::read_to_string(&path).unwrap(), clean);
                let info = fs::metadata(&path).unwrap();
                assert_eq!(info.mode() & 0o777, 0o600);
                assert_eq!(
                    load(base, origin, &tool, None)
                        .unwrap()
                        .unwrap()
                        .0
                        .expose_number(),
                    ID
                );
                assert_eq!(fs::metadata(&path).unwrap().ino(), info.ino());
            }
        }
    }

    #[test]
    fn file_is_opt_in_and_only_a_valid_login_replaces_it() {
        let state = StateDir::new();
        let base = state.base();
        let tool = &|| Command::new("/no-need-for-a-keyring");
        let api = Mock::default();
        assert!(load(base, ORIGIN, tool, None).unwrap().is_none());
        assert!(!base.join("dexgram-vpn").exists());
        remember(
            &api,
            base,
            ORIGIN,
            Account::parse(ID).unwrap(),
            Storage::File,
            tool,
        )
        .unwrap();
        assert_eq!(*api.0.borrow(), ["/v1/auth/account-id", "/v1/auth/logout"]);
        let path = config(&state);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(ID));
        assert!(!text.contains("demo.fake.token"));
        assert!(!state.file().exists());
        assert!(
            remember(
                &api,
                base,
                ORIGIN,
                Account::parse(BAD).unwrap(),
                Storage::File,
                tool
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        for _ in 0..2 {
            assert_eq!(
                load(base, ORIGIN, tool, None)
                    .unwrap()
                    .unwrap()
                    .0
                    .expose_number(),
                ID
            );
        }
        let device = state.load().unwrap();
        assert!(forget(base, tool).unwrap());
        assert!(!path.exists());
        assert_eq!(state.load().unwrap().as_str(), device.as_str());
        assert!(!forget(base, tool).unwrap());
    }

    #[test]
    fn keyring_never_puts_the_account_in_toml_arguments_or_error_messages() {
        let state = StateDir::new();
        let base = state.base();
        let tool = fake_tool(&state);
        save(
            base,
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            &tool,
        )
        .unwrap();
        let text = fs::read_to_string(config(&state)).unwrap();
        assert!(!text.contains(ID) && !text.contains("account_id"));
        assert!(text.contains("keyring"));
        let key = toml::from_str::<toml::Table>(&text).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(fs::read_to_string(base.join(&key)).unwrap(), ID);
        let other = load(base, "https://other.invalid", &tool, None)
            .err()
            .unwrap();
        assert!(!format!("{other:#}").contains(ID));
        assert_eq!(
            fs::read_to_string(base.join("arguments"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert_eq!(
            load(base, ORIGIN, &tool, None)
                .unwrap()
                .unwrap()
                .0
                .expose_number(),
            ID
        );
        assert!(forget(base, &tool).unwrap());
        assert!(!base.join(key).exists());
        assert!(
            !fs::read_to_string(base.join("arguments"))
                .unwrap()
                .contains(ID)
        );
    }

    #[test]
    fn failed_keyring_write_never_falls_back_to_plaintext() {
        let state = StateDir::new();
        let base = state.base();
        let account = Account::parse(ID).unwrap();
        let error = save(base, ORIGIN, &account, Storage::Keyring, &|| {
            Command::new("/missing/secret-tool")
        })
        .unwrap_err();
        assert!(!format!("{error:#}").contains(ID));
        assert!(error.to_string().contains("login --file"));
        assert!(error.to_string().contains("login --system"));
        assert!(!config(&state).exists());
        let tool = fake_tool(&state);
        save(base, ORIGIN, &account, Storage::Keyring, &tool).unwrap();
        let text = fs::read_to_string(config(&state)).unwrap();
        let other = Account::parse(BAD).unwrap();
        assert!(
            save(base, ORIGIN, &other, Storage::Keyring, &|| Command::new(
                "/missing/secret-tool"
            ))
            .is_err()
        );
        assert_eq!(fs::read_to_string(config(&state)).unwrap(), text);
        assert_eq!(
            load(base, ORIGIN, &tool, None)
                .unwrap()
                .unwrap()
                .0
                .expose_number(),
            ID
        );
    }

    #[test]
    fn a_failed_profile_publish_reports_keyring_cleanup_failure_without_the_account() {
        let state = StateDir::new();
        let tool = || {
            let mut command = Command::new("sh");
            command.current_dir(state.base()).args([
                "-c",
                r#"
                case "$1" in
                    store) cat > stored; printf competing > dexgram-vpn/config.toml ;;
                    clear) exit 1 ;;
                    *) exit 2 ;;
                esac
            "#,
                "secret-tool",
            ]);
            command
        };
        let error = save(
            state.base(),
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            &tool,
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert_eq!(fs::read_to_string(config(&state)).unwrap(), "competing");
        assert_eq!(fs::read_to_string(state.base().join("stored")).unwrap(), ID);
        assert!(!message.contains(ID));
        assert!(message.contains("Another process"));
        assert!(message.contains("keyring"), "{message}");
    }

    #[test]
    fn a_failed_keyring_cleanup_preserves_the_competing_profile_and_both_errors() {
        let state = StateDir::new();
        let base = state.base();
        let tool = fake_tool(&state);
        let calls = std::cell::Cell::new(0);
        let interrupted = || {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                let other = Account::parse(BAD).unwrap();
                save(base, ORIGIN, &other, Storage::File, &tool).unwrap();
                tool()
            } else {
                Command::new("/missing/secret-tool")
            }
        };
        let account = Account::parse(ID).unwrap();
        let error = save(base, ORIGIN, &account, Storage::Keyring, &interrupted).unwrap_err();
        let message = format!("{error:#}");
        assert_eq!(calls.get(), 2);
        assert!(message.contains("Another process"));
        assert!(message.contains("Cannot remove the new keyring entry"));
        assert!(!message.contains(ID) && !message.contains(BAD));
        let winner = load(base, ORIGIN, &tool, None).unwrap().unwrap();
        assert!(winner.0.expose_number() == BAD);
    }

    #[test]
    fn invalid_keyring_output_never_returns_a_prefix_or_discloses_the_secret() {
        let state = StateDir::new();
        let base = state.base();
        let tool = fake_tool(&state);
        save(
            base,
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            &tool,
        )
        .unwrap();
        let dir = PrivateDir::open(base, false).unwrap().unwrap();
        let Profile::Keyring { ref key, .. } = SavedProfile::read(&dir).unwrap().unwrap().profile
        else {
            panic!("missing keyring profile");
        };
        for suffix in [vec![b' '; 49], vec![0xff]] {
            let mut value = ID.as_bytes().to_vec();
            value.extend(suffix);
            fs::write(base.join(key), value).unwrap();
            let error = load(base, ORIGIN, &tool, None).err().unwrap();
            assert!(!format!("{error:#}").contains(ID));
            assert!(error.to_string().contains("keyring"));
        }
    }

    #[test]
    fn a_switch_never_prompts_for_a_busy_or_cancelled_profile() {
        let state = StateDir::new();
        let base = state.base();
        save(
            base,
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            &fake_tool(&state),
        )
        .unwrap();
        let stop = AtomicBool::new(false);
        let lookup = || load(base, ORIGIN, &|| panic!("unexpected prompt"), Some(&stop));
        let locked = lock_profile(base).unwrap();
        assert!(lookup().err().unwrap().to_string().contains("busy"));
        drop(locked);
        let file = fs::File::open(config(&state)).unwrap();
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).unwrap();
        assert!(lookup().err().unwrap().to_string().contains("Cannot lock"));
        drop(file);
        stop.store(true, std::sync::atomic::Ordering::Release);
        assert!(lookup().err().unwrap().is::<crate::StopRequested>());
    }

    #[test]
    fn an_intervening_edit_during_lookup_never_returns_stale_credentials() {
        let state = StateDir::new();
        let base = state.base();
        let tool = fake_tool(&state);
        save(
            base,
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            &tool,
        )
        .unwrap();
        let file = config(&state);
        let mut edited = fs::read(&file).unwrap();
        edited.extend_from_slice(b"# Edited during lookup\n");
        let result = load(
            base,
            ORIGIN,
            &|| {
                fs::write(&file, &edited).unwrap();
                tool()
            },
            None,
        );
        assert!(result.err().unwrap().to_string().contains("changed"));
        assert_eq!(fs::read(&file).unwrap(), edited);
    }

    #[test]
    fn a_failed_keyring_clear_does_not_restore_over_a_new_account() {
        let state = StateDir::new();
        let base = state.base();
        let tool = fake_tool(&state);
        save(
            base,
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            &tool,
        )
        .unwrap();
        let error = forget(base, &|| {
            save(
                base,
                ORIGIN,
                &Account::parse(BAD).unwrap(),
                Storage::File,
                &tool,
            )
            .unwrap();
            Command::new("/missing/secret-tool")
        })
        .unwrap_err();
        assert!(error.to_string().contains("Another profile"));
        assert_eq!(
            load(base, ORIGIN, &tool, None)
                .unwrap()
                .unwrap()
                .0
                .expose_number(),
            BAD
        );
    }

    #[test]
    fn a_failed_publish_does_not_clear_a_key_adopted_by_an_intervening_save() {
        let state = StateDir::new();
        let base = state.base();
        let profile = Profile::new(
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            ProtocolChoice::Auto,
        )
        .unwrap();
        let text = profile.serialize_private().unwrap();
        let dir = PrivateDir::open(base, true).unwrap().unwrap();
        assert!(dir.publish(CONFIG, text.as_bytes(), false).unwrap());
        let error = profile
            .clear_unused_key(base, &|| panic!("cannot clear the visible key"))
            .unwrap_err();
        assert!(error.to_string().contains("still uses"));
        assert_eq!(fs::read(config(&state)).unwrap(), text.as_bytes());
    }

    #[test]
    fn saving_during_a_keyring_prompt_preserves_an_intervening_edit() {
        let state = StateDir::new();
        let base = state.base();
        let account = Account::parse(ID).unwrap();
        let tool = fake_tool(&state);
        save(base, ORIGIN, &account, Storage::File, &tool).unwrap();
        let file = config(&state);
        let mut edited = fs::read(&file).unwrap();
        edited.extend_from_slice(b"# Concurrent edit\n");
        let prompted = std::cell::Cell::new(false);
        let result = save(base, ORIGIN, &account, Storage::Keyring, &|| {
            if !prompted.replace(true) {
                fs::write(&file, &edited).unwrap();
            }
            tool()
        });
        assert!(prompted.get());
        assert!(fs::read(&file).unwrap() == edited);
        assert!(format!("{:#}", result.unwrap_err()).contains("changed"));
        let calls = fs::read_to_string(base.join("arguments")).unwrap();
        let mut lines = calls.lines();
        let key = lines.next().unwrap().split_whitespace().last().unwrap();
        let clear = lines.next().unwrap();
        assert!(clear.starts_with("clear ") && clear.ends_with(key));
        assert!(!base.join(key).exists());
    }

    #[test]
    fn logout_preserves_a_replacement_written_during_a_keyring_prompt() {
        let state = StateDir::new();
        let base = state.base();
        let tool = fake_tool(&state);
        save(
            base,
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            &tool,
        )
        .unwrap();
        let file = config(&state);
        let replacement = Profile::File {
            account_id: BAD.into(),
            api_id: api_id(ORIGIN),
            protocol: ProtocolChoice::Auto,
        }
        .serialize_private()
        .unwrap();
        let result = forget(base, &|| {
            fs::write(&file, replacement.as_bytes()).unwrap();
            fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
            tool()
        });
        assert!(result.is_err());
        assert!(fs::read(&file).unwrap() == replacement.as_bytes());
    }

    #[test]
    fn no_profile_lock_is_held_during_a_keyring_prompt() {
        let state = StateDir::new();
        let base = state.base();
        let fake = fake_tool(&state);
        let tool = || {
            assert!(
                PrivateDir::open(base, false)
                    .unwrap()
                    .unwrap()
                    .try_lock()
                    .unwrap()
                    .is_some()
            );
            fake()
        };
        let account = Account::parse(ID).unwrap();
        save(base, ORIGIN, &account, Storage::Keyring, &tool).unwrap();
        assert!(load(base, ORIGIN, &tool, None).unwrap().is_some());
        save(base, ORIGIN, &account, Storage::Keyring, &tool).unwrap();
        assert!(forget(base, &tool).unwrap());
    }

    #[test]
    fn failed_keyring_removal_keeps_the_profile_for_a_retry() {
        let state = StateDir::new();
        let base = state.base();
        let tool = fake_tool(&state);
        save(
            base,
            ORIGIN,
            &Account::parse(ID).unwrap(),
            Storage::Keyring,
            &tool,
        )
        .unwrap();
        let before = fs::read(config(&state)).unwrap();
        assert!(forget(base, &|| Command::new("/missing/secret-tool")).is_err());
        assert_eq!(fs::read(config(&state)).unwrap(), before);
        assert!(load(base, ORIGIN, &tool, None).unwrap().is_some());
        assert!(forget(base, &tool).unwrap());
    }

    #[test]
    fn switching_storage_cleans_up_only_the_previous_entry() {
        let state = StateDir::new();
        let tool = fake_tool(&state);
        let base = state.base();
        let account = Account::parse(ID).unwrap();
        save(base, ORIGIN, &account, Storage::File, &tool).unwrap();
        save(base, ORIGIN, &account, Storage::Keyring, &tool).unwrap();
        let text = fs::read_to_string(config(&state)).unwrap();
        assert!(!text.contains(ID));
        let key = toml::from_str::<toml::Table>(&text).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        save(
            base,
            ORIGIN,
            &Account::parse(BAD).unwrap(),
            Storage::File,
            &tool,
        )
        .unwrap();
        assert!(!base.join(key).exists());
        assert_eq!(
            load(base, ORIGIN, &tool, None)
                .unwrap()
                .unwrap()
                .0
                .expose_number(),
            BAD
        );
    }

    #[test]
    fn invalid_redirected_or_shared_configuration_is_rejected_without_leaks() {
        let state = StateDir::new();
        let base = state.base();
        let tool = &|| Command::new("/missing/secret-tool");
        let account = Account::parse(ID).unwrap();
        save(base, ORIGIN, &account, Storage::File, tool).unwrap();
        let path = config(&state);
        let text = fs::read_to_string(&path).unwrap();
        let err = load(base, "http://127.0.0.1:5000", tool, None)
            .err()
            .unwrap();
        assert!(!format!("{err:#}").contains(ID));
        assert!(save(base, "https://other.invalid", &account, Storage::File, tool).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        assert!(load(base, ORIGIN, tool, None).is_err());
        assert!(forget(base, tool).is_err());
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, format!("account_id = \"{ID}")).unwrap();
        let err = load(base, ORIGIN, tool, None).err().unwrap();
        assert!(!format!("{err:#}").contains(ID));
        fs::rename(&path, base.join("real")).unwrap();
        symlink(base.join("real"), &path).unwrap();
        assert!(load(base, ORIGIN, tool, None).is_err());
        assert!(save(base, ORIGIN, &account, Storage::File, tool).is_err());
        assert!(forget(base, tool).is_err());
        assert!(base.join("real").exists());
    }
}
