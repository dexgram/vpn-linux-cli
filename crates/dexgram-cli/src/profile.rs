//! Opt-in account storage. API tokens and tunnel credentials must
//! never appear in config.toml or command-line arguments.
use std::env;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use dexgram_core::Transport;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::api::DEFAULT_ORIGIN;
use crate::private::{MAX_PROFILE, PrivateDir, PublishedButNotSynced};
use crate::{Account, Client};

const CONFIG: &str = "config.toml";
const INVALID: &str = "Invalid config.toml. Check the private dexgram-vpn configuration.";
const TOOL_ERROR: &str =
    "Linux keyring unavailable. Check secret-tool and the Secret Service in your session.";

#[derive(Clone, Copy, PartialEq, Eq)]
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
    },
    Keyring {
        #[serde(alias = "origin", skip_serializing_if = "Option::is_none")]
        api_id: Option<String>,
        key: String,
    },
}

// Missing api_id always means the built-in API, regardless of environment
// overrides. A custom origin is identified by its digest, never its URL.
fn api_id(origin: &str) -> Option<String> {
    use std::fmt::Write;
    (origin != DEFAULT_ORIGIN).then(|| {
        let mut id = String::with_capacity(64);
        for byte in digest(&SHA256, origin.as_bytes()).as_ref() {
            write!(id, "{byte:02x}").expect("writing to a String is infallible");
        }
        id
    })
}

impl Drop for Profile {
    fn drop(&mut self) {
        if let Self::File { account_id, .. } = self {
            account_id.zeroize();
        }
    }
}

impl Profile {
    fn read(dir: &PrivateDir) -> Result<Option<Self>> {
        let Some(text) = dir.read(CONFIG, MAX_PROFILE)? else {
            return Ok(None);
        };
        // A TOML error could include the line containing the secret.
        let profile: Self = toml::from_str(&text).map_err(|_| anyhow::anyhow!(INVALID))?;
        if let Self::Keyring { key, .. } = &profile {
            ensure!(
                key.len() == 36 && key.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
                INVALID
            );
        }
        Ok(Some(profile))
    }

    // Called with the directory locked. Only migrate legacy profiles after
    // verifying the old origin and before consulting the keyring.
    fn read_bound(dir: &PrivateDir, expected: &str) -> Result<Option<Self>> {
        let Some(mut profile) = Self::read(dir)? else {
            return Ok(None);
        };
        let saved = match &mut profile {
            Self::File { api_id, .. } | Self::Keyring { api_id, .. } => api_id,
        };
        let binding = api_id(expected);
        let legacy = saved.as_deref() == Some(expected);
        ensure!(
            legacy || *saved == binding,
            "The saved account belongs to a different API. Check DEXGRAM_BACKEND_URL or use --account-stdin."
        );
        if legacy {
            *saved = binding;
            dir.publish(CONFIG, profile.serialize_private()?.as_bytes(), true)
                .context("Cannot update the saved account format.")?;
        }
        Ok(Some(profile))
    }

    fn serialize_private(&self) -> Result<Zeroizing<String>> {
        let text = Zeroizing::new(toml::to_string(self).map_err(|_| anyhow::anyhow!(INVALID))?);
        ensure!(text.len() as u64 <= MAX_PROFILE, "Configuration too large.");
        Ok(text)
    }

    fn clear_key(&self, tool: &dyn Fn() -> Command) -> Result<()> {
        if let Self::Keyring { key, .. } = self {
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
    Lookup,
    Store(&'a Account),
    Clear,
}

fn secret_command(
    tool: &dyn Fn() -> Command,
    key: &str,
    operation: SecretOperation<'_>,
) -> Result<Zeroizing<String>> {
    const MAX_REPLY: u64 = 64;
    let mut command = tool();
    match operation {
        SecretOperation::Lookup => command.arg("lookup"),
        SecretOperation::Store(_) => command.args(["store", "--label=DexGram VPN"]),
        SecretOperation::Clear => command.arg("clear"),
    };
    let mut child = command
        .args(["application", "dexgram-vpn", "profile", key])
        .stdin(if matches!(operation, SecretOperation::Store(_)) {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context(TOOL_ERROR)?;
    let transfer = (|| -> Result<Zeroizing<String>> {
        if let SecretOperation::Store(account) = operation {
            child
                .stdin
                .take()
                .context(TOOL_ERROR)?
                .write_all(account.0.expose_number().as_bytes())?;
        }
        let mut output = Zeroizing::new(String::new());
        child
            .stdout
            .take()
            .context(TOOL_ERROR)?
            .take(MAX_REPLY + 1)
            .read_to_string(&mut output)?;
        ensure!(output.len() as u64 <= MAX_REPLY, TOOL_ERROR);
        Ok(output)
    })();
    if transfer.is_err() {
        if let Err(error) = child.kill() {
            crate::warn(format_args!("cannot stop secret-tool. {error}"));
        }
    }
    let status = child.wait().context(TOOL_ERROR)?;
    ensure!(status.success(), TOOL_ERROR);
    transfer.map_err(|_| anyhow::anyhow!(TOOL_ERROR))
}

fn load(base: &Path, origin: &str, tool: &dyn Fn() -> Command) -> Result<Option<Account>> {
    let Some(dir) =
        PrivateDir::open(base, false).context("Cannot open the configuration directory.")?
    else {
        return Ok(None);
    };
    let dir = dir.lock()?;
    let Some(profile) = Profile::read_bound(&dir, origin)? else {
        return Ok(None);
    };
    drop(dir);
    let account = match &profile {
        Profile::File { account_id, .. } => Account::parse(account_id)?,
        Profile::Keyring { key, .. } => {
            Account::parse(&secret_command(tool, key, SecretOperation::Lookup)?)?
        }
    };
    Ok(Some(account))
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
    let old = Profile::read_bound(&dir, origin)?;
    let api_id = api_id(origin);
    let profile = match storage {
        Storage::File => Profile::File {
            api_id,
            account_id: account.0.expose_number().to_owned(),
        },
        Storage::Keyring => {
            // The keyring entry name is independent of the account and device ID.
            let key = std::fs::read_to_string("/proc/sys/kernel/random/uuid")?
                .trim()
                .to_owned();
            Profile::Keyring { api_id, key }
        }
    };
    let text = profile.serialize_private()?;
    if let Profile::Keyring { key, .. } = &profile {
        secret_command(tool, key, SecretOperation::Store(account)).map_err(|_| {
            anyhow::anyhow!(
                "{TOOL_ERROR}\nUse 'dexgram-vpn login --file' for a private plain-text file \
                 or 'sudo dexgram-vpn login --system' for the service."
            )
        })?;
    }
    let published = dir
        .publish(CONFIG, text.as_bytes(), old.is_some())
        .context("Cannot write config.toml.")
        .and_then(|installed| {
            ensure!(installed, "Another process created config.toml.");
            Ok(())
        });
    if let Err(failure) = published {
        if failure.is::<PublishedButNotSynced>() {
            return Err(failure);
        }
        if let Err(error) = profile.clear_key(tool) {
            return Err(failure.context(format!("Cannot remove the new keyring entry. {error}")));
        }
        return Err(failure);
    }
    if let Some(previous) = old {
        previous
            .clear_key(tool)
            .context("Account saved. The old keyring entry still needs to be removed.")?;
    }
    Ok(())
}

fn forget(base: &Path, tool: &dyn Fn() -> Command) -> Result<bool> {
    let Some(dir) = PrivateDir::open(base, false)? else {
        return Ok(false);
    };
    let dir = dir.lock()?;
    let Some(profile) = Profile::read(&dir)? else {
        return Ok(false);
    };
    profile.clear_key(tool)?;
    dir.remove(CONFIG).context("Cannot remove config.toml.")?;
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
            &|| Command::new("secret-tool"),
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
        load(&base_dir()?, origin, &|| Command::new("secret-tool"))
    }

    /// Forget the local account and keep the device ID and other sessions.
    ///
    /// # Errors
    /// Reports profile and keyring removal errors. Returns `Ok(false)` if no
    /// profile exists.
    pub fn forget() -> Result<bool> {
        forget(&base_dir()?, &|| Command::new("secret-tool"))
    }

    /// For the private channel between the sudo process and its caller.
    ///
    /// # Errors
    /// Rejects an unexpected identity or output descriptor and propagates
    /// account retrieval and write errors.
    pub fn send_saved_to_parent(origin: &str) -> Result<()> {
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
        if let Some(account) = Self::remembered(origin)? {
            let mut pipe = out.lock();
            pipe.write_all(account.0.expose_number().as_bytes())?;
            pipe.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::device::tests::StateDir;
    use dexgram_core::Request;
    use serde_json::json;
    use std::cell::RefCell;
    use std::fs::{self, Permissions};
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
                    load(base, origin, &tool)
                        .unwrap()
                        .unwrap()
                        .0
                        .expose_number(),
                    ID
                );
                for other in [DEFAULT_ORIGIN, ORIGIN, "https://different.invalid"] {
                    if other != origin {
                        assert!(load(base, other, &tool).is_err());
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
                assert!(load(base, "https://different.invalid", &tool).is_err());
                assert_eq!(fs::read_to_string(&path).unwrap(), legacy);
                assert_eq!(
                    load(base, origin, &tool)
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
                    load(base, origin, &tool)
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
        assert!(load(base, ORIGIN, tool).unwrap().is_none());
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
                load(base, ORIGIN, tool).unwrap().unwrap().0.expose_number(),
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
        let other = load(base, "https://other.invalid", &tool).err().unwrap();
        assert!(!format!("{other:#}").contains(ID));
        assert_eq!(
            fs::read_to_string(base.join("arguments"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert_eq!(
            load(base, ORIGIN, &tool)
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
            load(base, ORIGIN, &tool)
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
        let Profile::Keyring { ref key, .. } = Profile::read(&dir).unwrap().unwrap() else {
            panic!("missing keyring profile");
        };
        for suffix in [vec![b' '; 49], vec![0xff]] {
            let mut value = ID.as_bytes().to_vec();
            value.extend(suffix);
            fs::write(base.join(key), value).unwrap();
            let error = load(base, ORIGIN, &tool).err().unwrap();
            assert!(!format!("{error:#}").contains(ID));
            assert!(error.to_string().contains("keyring"));
        }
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
            load(base, ORIGIN, &tool)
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
        let err = load(base, "http://127.0.0.1:5000", tool).err().unwrap();
        assert!(!format!("{err:#}").contains(ID));
        assert!(save(base, "https://other.invalid", &account, Storage::File, tool).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        assert!(load(base, ORIGIN, tool).is_err());
        assert!(forget(base, tool).is_err());
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, format!("account_id = \"{ID}")).unwrap();
        let err = load(base, ORIGIN, tool).err().unwrap();
        assert!(!format!("{err:#}").contains(ID));
        fs::rename(&path, base.join("real")).unwrap();
        symlink(base.join("real"), &path).unwrap();
        assert!(load(base, ORIGIN, tool).is_err());
        assert!(save(base, ORIGIN, &account, Storage::File, tool).is_err());
        assert!(forget(base, tool).is_err());
        assert!(base.join("real").exists());
    }
}
