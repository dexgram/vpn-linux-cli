use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap();
        let root = std::env::temp_dir().join(format!("dexgram-cli-test-{}", name.trim()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "Cannot remove test directory {} — {error}",
                self.0.display()
            );
        }
    }
}

fn client() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dexgram-vpn"));
    cmd.env_remove("SUDO_UID")
        .env_remove("SUDO_GID")
        .env_remove("DEXGRAM_PIN_PRIMARY")
        .env_remove("DEXGRAM_PIN_BACKUP")
        .env("DEXGRAM_BACKEND_URL", "https://api.example.invalid")
        .stdin(Stdio::null());
    cmd
}

#[test]
fn binary_name_and_commands() {
    let help = client().arg("--help").output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(!text.contains("internal-"));
    let output = client().arg("--version").output().unwrap();
    assert!(output.status.success());
    let version = format!("dexgram-vpn {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(String::from_utf8(output.stdout).unwrap(), version);
    let commands = [
        "login",
        "logout",
        "profile",
        "status",
        "exit-ip",
        "list",
        "check",
        "connect",
        "disconnect",
        "lockdown-mode",
        "firewall",
        "service",
        "json",
    ];
    let displayed = text
        .lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_whitespace().next());
    assert!(displayed.eq(commands.into_iter().chain(["help"])), "{text}");
    assert!(text.contains("[alias: servers]"), "{text}");
    for action in commands {
        let output = client().args([action, "--help"]).output().unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains(&format!("dexgram-vpn {action}"))
        );
    }
}

#[test]
fn exclude_launcher_is_a_separate_binary_and_never_treats_flags_as_an_app() {
    let binary = env!("CARGO_BIN_EXE_dexgram-vpn-exclude");
    let output = Command::new(binary).arg("--version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("dexgram-vpn-exclude {}\n", env!("CARGO_PKG_VERSION"))
    );
    let output = Command::new(binary).arg("--help").output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("--check") && text.contains("direct IP") && text.contains("net_cls"));
    assert!(!text.contains("--in-scope"));
    for args in [
        vec![],
        vec!["--unknown"],
        vec!["--in-scope", "true"],
        vec!["--check", "true"],
    ] {
        let output = Command::new(binary).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
    }
}

#[test]
fn login_explains_storage_and_uses_the_effective_personal_path() {
    let help = client().args(["login", "--help"]).output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("~/.config/dexgram-vpn/config.toml"));
    assert!(text.contains("sudo dexgram-vpn login --system"));
    assert!(text.contains("/etc/dexgram-vpn/config.toml"));
    for (flag, storage) in [(None, "keyring"), (Some("--file"), "plain text")] {
        let out = client()
            .env("XDG_CONFIG_HOME", "/example/profile")
            .args(["login", "--account-stdin"])
            .args(flag)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let msg = String::from_utf8(out.stderr).unwrap();
        assert!(msg.contains("/example/profile/dexgram-vpn/config.toml"));
        assert!(msg.contains(storage) && msg.contains("16 digits"));
        assert!(!msg.contains("/etc/dexgram-vpn"));
    }
}

#[test]
fn login_parse_errors_never_echo_an_account_argument() {
    let number = "0123456789012345";
    for args in [
        &["login", number][..],
        &["--account-stdin", "login", number],
        &["--account-stdin", number, "login"],
        &["--account-stdin=0123456789012345", "login"],
        &["login", "--system", number],
        &["login", "--account-id", number],
        &["login", "--system", "--country", number],
    ] {
        let output = client().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(!message.contains(number));
        assert!(message.contains("--account-stdin"));
    }
}

#[test]
fn login_reports_conflicting_or_missing_options() {
    for args in [
        ["login", "--file", "--system"],
        ["login", "--country", "CA"],
    ] {
        let output = client().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(message.contains(args[1]) && message.contains("--system"));
    }
}

#[test]
fn connection_help_shows_how_to_reuse_a_profile() {
    let output = client().args(["connect", "--help"]).output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for hint in [
        "sudo dexgram-vpn connect AT",
        "dexgram-vpn connect Paris",
        "dexgram-vpn connect Silicon Valley",
        "dexgram-vpn connect vpn.example.org",
        "/etc/dexgram-vpn/config.toml",
        "--personal",
        "--system",
        "--server",
        "keyring",
    ] {
        assert!(text.contains(hint), "Missing {hint} from connect --help");
    }
}

fn assert_destination_error(command: &mut Command, message: &str) {
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{command:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains(message), "{command:?} produced {error}");
}

#[test]
fn connect_rejects_ambiguous_or_malformed_destinations_before_startup() {
    for (args, message) in [
        (&["Paris", "--city", "Lyon"][..], "city only once"),
        (
            &["one.test", "--server", "two.test"][..],
            "server only once",
        ),
        (&["vpn.example.org:443"][..], "server must be a domain"),
        (&[""][..], "Invalid city name"),
    ] {
        assert_destination_error(
            client().arg("connect").args(args).args([
                "--personal",
                "--client",
                "/missing/dexgram-vpn-test-client",
            ]),
            message,
        );
    }
}

#[test]
fn list_rejects_invalid_filters_before_reading_the_account() {
    assert_destination_error(
        client().args(["list", "--city", "", "--account-stdin"]),
        "Invalid city name",
    );
    assert_destination_error(
        client().args(["servers", "--server", "bad..test", "--account-stdin"]),
        "server must be a domain",
    );
}

#[test]
fn json_list_failures_leave_stdout_empty_and_do_not_prompt() {
    let temp = TempDir::new();
    for (args, reason) in [
        (&["list", "--json", "--personal"][..], "No personal account"),
        (&["list", "--json", "--account-stdin"][..], "16 digits"),
        (
            &["servers", "--server", "bad..test", "--json"][..],
            "server must be a domain",
        ),
    ] {
        let output = client()
            .env("XDG_CONFIG_HOME", &temp.0)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains("Hidden input"));
    }
}

#[test]
fn json_help_shows_how_to_query_status_and_servers() -> std::io::Result<()> {
    for args in [&["json"][..], &["json", "--help"], &["help", "json"]] {
        let output = client().args(args).output()?;
        assert!(output.status.success(), "{args:?} produced {output:?}");
        assert!(output.stderr.is_empty());
        let text = String::from_utf8_lossy(&output.stdout);
        for example in [
            "dexgram-vpn status --json",
            "dexgram-vpn list --json",
            "dexgram-vpn servers --json",
        ] {
            assert!(text.contains(example), "{args:?} omitted {example}");
        }
    }
    Ok(())
}

#[test]
fn read_commands_accept_json_and_mutations_reject_it() {
    for command in ["list", "servers", "status", "profile"] {
        let help = client().args([command, "--help"]).output().unwrap();
        assert!(help.status.success());
        assert!(String::from_utf8(help.stdout).unwrap().contains("--json"));
    }
    for command in ["login", "connect", "check", "service", "disconnect", "json"] {
        let output = client().args([command, "--json"]).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
    for args in [
        &["firewall", "release", "--json"][..],
        &["lockdown-mode", "set", "off", "--json"],
        &["profile", "--personal", "--system"],
        &["profile", "--account-stdin", "--json"],
        &["status", "--json-version", "2"],
        &["list", "--json", "--json-version", "3"],
    ] {
        let out = client().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn profile_json_only_inspects_local_metadata_and_never_opens_the_keyring() {
    use serde_json::{Value, json};
    let temp = TempDir::new();
    let dir = temp.0.join("dexgram-vpn");
    let config = dir.join("config.toml");
    let inspect = |code| {
        let output = client()
            .env_remove("DEXGRAM_BACKEND_URL")
            .env("XDG_CONFIG_HOME", &temp.0)
            .env("XDG_STATE_HOME", &temp.0)
            .env("PATH", &temp.0)
            .args(["profile", "--json", "--personal"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(output.stdout.last(), Some(&b'\n'));
        for bytes in [&output.stdout, &output.stderr] {
            for secret in ["0123456789012345", "aaaabbbb", "different.invalid"] {
                assert!(!String::from_utf8_lossy(bytes).contains(secret));
            }
        }
        assert!(!dir.join("device-id").exists());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(
        inspect(0),
        json!({
            "version":1,"scope":"personal","account":"missing","protocolPreference":"auto"
        })
    );
    assert!(!dir.exists());
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let write = |text| {
        fs::write(&config, text).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    };
    write("protocol = 'http2'\n");
    assert_eq!(
        inspect(0),
        json!({
            "version":1,"scope":"personal","account":"missing","protocolPreference":"http2"
        })
    );
    write(
        "storage = 'keyring'\nkey = 'aaaabbbb-cccc-dddd-eeee-aaaabbbbcccc'\nprotocol = 'http3'\n",
    );
    assert_eq!(
        inspect(0),
        json!({
            "version":1,"scope":"personal","account":"configured","storage":"keyring","protocolPreference":"http3"
        })
    );
    let file = "storage = 'file'\naccount_id = '0123456789012345'\n";
    write(file);
    assert_eq!(
        inspect(0),
        json!({
            "version":1,"scope":"personal","account":"configured","storage":"file","protocolPreference":"auto"
        })
    );
    let unknown = json!({"version":1,"scope":"personal","account":"unavailable"});
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(inspect(1), unknown);
    write("storage = 'file'\naccount_id = 'broken'\n");
    assert_eq!(inspect(1), unknown);
    write(
        "storage = 'file'\naccount_id = '0123456789012345'\norigin = 'https://different.invalid'\n",
    );
    let original = fs::read(&config).unwrap();
    assert_eq!(inspect(1), unknown);
    assert_eq!(fs::read(&config).unwrap(), original);
    fs::remove_file(&config).unwrap();
    symlink("missing", &config).unwrap();
    assert_eq!(inspect(1), unknown);
}

#[test]
fn version_two_catalog_errors_are_machine_readable_and_v1_stays_empty() {
    use serde_json::{Value, json};
    let temp = TempDir::new();
    for (version, expected) in [("1", None), ("2", Some("accountMissing"))] {
        let out = client()
            .env("XDG_CONFIG_HOME", &temp.0)
            .args(["list", "--personal", "--json", "--json-version", version])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        if let Some(error) = expected {
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stdout).unwrap(),
                json!({"version":2,"error":error})
            );
        } else {
            assert!(out.stdout.is_empty());
        }
        assert!(!String::from_utf8_lossy(&out.stderr).contains("Hidden input"));
    }
}

// Each request gets a separate connection. Verify the entire sequence so an
// accidental device registration or a missing logout fails this test.
fn catalog_request(listener: &std::net::TcpListener, request: &str, body: &str) {
    use rustix::event::{PollFd, PollFlags, poll};
    use std::io::{BufRead, BufReader, Read};
    use std::time::Duration;

    let mut fds = [PollFd::new(listener, PollFlags::IN)];
    assert_eq!(poll(&mut fds, 5000).unwrap(), 1, "Missing {request}");
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut input = BufReader::new((&stream).take(8192));
    let mut lines = input.by_ref().lines();
    assert_eq!(
        lines.next().unwrap().unwrap(),
        format!("{request} HTTP/1.1")
    );
    let mut bearer = false;
    let mut length = 0;
    for line in lines {
        let line = line.unwrap();
        if line.is_empty() {
            break;
        }
        let (header, value) = line.split_once(':').unwrap();
        if header.eq_ignore_ascii_case("authorization") {
            assert!(value.trim() == "Bearer fixture.token");
            bearer = true;
        } else if header.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse::<usize>().unwrap();
        }
    }
    assert!(length <= 128);
    let mut payload = vec![0; length];
    input.read_exact(&mut payload).unwrap();
    let login = request == "POST /v1/auth/account-id";
    assert_ne!(bearer, login);
    if login {
        assert!(payload == br#"{"accountId":"0123456789012345"}"#);
    }
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

fn query_catalog(args: &[&str]) -> std::process::Output {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let base = TempDir::new();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(b"0123456789012345\n").unwrap();
    drop(writer);
    let output = std::thread::scope(|scope| {
        scope.spawn(move || {
            catalog_request(
                &listener,
                "POST /v1/auth/account-id",
                r#"{"token":"fixture.token"}"#,
            );
            catalog_request(
                &listener,
                "GET /v1/vpn/servers",
                r#"{"servers":[
        {"country":"CA","city":"Québec","domain":"z.test","ipv4":"192.0.2.3","loadRate":25,"premiumOnly":true,"password":"private-field"},
        {"country":"FR","city":"Paris","domain":"fr.test","ipv4":"192.0.2.4"},
        {"country":"CA","city":"Montréal","domain":"m.test","ipv4":"192.0.2.2","loadRate":5},
        {"country":"CA","city":"Québec","domain":"a.test","ipv4":"192.0.2.1","ipv6":"2001:db8::1","loadRate":25}
    ]}"#,
            );
            catalog_request(&listener, "POST /v1/auth/logout", "{}");
        });
        client()
            .env("DEXGRAM_BACKEND_URL", api)
            .env("XDG_STATE_HOME", &base.0)
            .env("XDG_CONFIG_HOME", &base.0)
            .args(args)
            .arg("--account-stdin")
            .stdin(reader)
            .output()
            .unwrap()
    });
    assert!(!base.0.join("dexgram-vpn").exists());
    for stream in [&output.stdout, &output.stderr] {
        for secret in [
            "0123456789012345",
            "fixture.token",
            "private-field",
            "192.0.2.",
            "2001:db8",
        ] {
            assert!(!String::from_utf8_lossy(stream).contains(secret));
        }
    }
    output
}

#[test]
#[ignore = "requires a TCP socket on 127.0.0.1"]
fn list_json_preserves_filters_order_unicode_and_the_default_table() {
    use serde_json::{Value, json};
    let rows = json!([
        {"country":"CA","city":"Montréal","domain":"m.test","loadRate":5,"premiumOnly":false},
        {"country":"CA","city":"Québec","domain":"a.test","loadRate":25,"premiumOnly":false},
        {"country":"CA","city":"Québec","domain":"z.test","loadRate":25,"premiumOnly":true}
    ]);
    let list = query_catalog(&["list", "ca", "--json"]);
    assert!(list.status.success());
    assert!(String::from_utf8_lossy(&list.stderr).contains("custom DexGram API"));
    assert_eq!(list.stdout.last(), Some(&b'\n'));
    assert_eq!(
        serde_json::from_slice::<Value>(&list.stdout).unwrap(),
        json!({"version":1,"servers":rows})
    );
    let alias = query_catalog(&["servers", "--json", "--city", "QUÉBEC"]);
    assert!(alias.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&alias.stdout).unwrap(),
        json!({"version":1,"servers":[rows[1], rows[2]]})
    );

    let table = query_catalog(&["list", "--server", "Z.TEST"]);
    assert!(table.status.success());
    assert_eq!(
        String::from_utf8(table.stdout).unwrap(),
        concat!(
            "COUNTRY  CITY                      LOAD  SERVER\n",
            "CA       Québec                     25%  z.test  [premium]\n"
        )
    );
    let missing = query_catalog(&["list", "--json", "NL"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("No matching servers."));
    let v2 = query_catalog(&["list", "ca", "--json", "--json-version", "2"]);
    assert!(v2.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&v2.stdout).unwrap(),
        json!({"version":2,"servers":rows})
    );
    let missing = query_catalog(&["list", "--json", "--json-version", "2", "NL"]);
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&missing.stdout).unwrap(),
        json!({"version":2,"error":"noMatchingServers"})
    );
}

#[test]
fn check_rejects_invalid_filters_before_preparing_the_engine() {
    assert_destination_error(
        client().args([
            "check",
            "--server",
            "vpn.example.org:443",
            "--client",
            "/missing/dexgram-vpn-test-client",
        ]),
        "server must be a domain",
    );
}

#[test]
fn service_commands_fail_before_prompting_without_privileges_or_a_profile() {
    for args in [
        vec!["connect", "--system", "AT"],
        vec!["connect", "--system", "--server", "vpn.example.org"],
        vec!["list", "--system", "AT"],
        vec!["--account-stdin", "list", "--system"],
    ] {
        let output = client().args(args).output().unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!error.contains("16 digits") && !error.contains("Hidden input"));
        assert!(
            error.contains("sudo")
                || error.contains("built-in API")
                || error.contains("--account-stdin")
        );
        assert!(!error.contains("api.example.invalid"));
    }
}

#[test]
fn desktop_commands_never_forward_a_custom_origin_or_privileged_overrides() {
    let response = client()
        .args(["list", "--system", "--json", "--json-version", "2"])
        .output()
        .unwrap();
    assert_eq!(response.status.code(), Some(1));
    let document: serde_json::Value = serde_json::from_slice(&response.stdout).unwrap();
    assert_eq!(
        document,
        serde_json::json!({"version":2, "error":"unavailable"})
    );
    assert!(!String::from_utf8_lossy(&response.stderr).contains("api.example.invalid"));
    for opts in [
        &["--client", "/tmp/rogue"][..],
        &["--port", "1080"],
        &["--tun", "--no-killswitch"],
        &["--tun", "--dns", "192.0.2.1:53"],
        &["--ipv4-only"],
    ] {
        let output = client()
            .args(["connect", "--system"])
            .args(opts)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{opts:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("service manages its own"),
            "{opts:?}"
        );
    }
}

#[test]
fn system_login_checks_privileges_and_origin_before_requesting_a_number() {
    let out = client()
        .args(["login", "--system", "--country", "fr", "--account-stdin"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let message = String::from_utf8(out.stderr).unwrap();
    if rustix::process::geteuid().is_root() {
        assert!(message.contains("built-in API"));
    } else {
        assert!(message.contains("sudo dexgram-vpn login --system"));
    }
    assert!(!message.contains("16 digits") && !message.contains("keyring"));
    assert!(!message.contains("api.example.invalid"));
}

#[test]
fn sudo_helper_reads_only_the_user_state_and_never_uses_the_api() {
    let temp = TempDir::new();
    let root = &temp.0;
    let mut helper = client();
    helper
        .arg("internal-device-id")
        .env_clear()
        .env("DEXGRAM_BACKEND_URL", "intentionally-invalid")
        .env("XDG_STATE_HOME", root);
    let device = root.join("dexgram-vpn/device-id");
    let mut existing = client();
    existing
        .args(["internal-device-id", "--existing-only"])
        .env_clear()
        .env("XDG_STATE_HOME", root);
    let absent = existing.output().unwrap();
    assert_eq!(
        absent.status.success(),
        !rustix::process::geteuid().is_root()
    );
    assert!(absent.stdout.is_empty());
    assert!(!device.parent().unwrap().exists());
    let result = helper.output().unwrap();
    if rustix::process::geteuid().is_root() {
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!device.exists());
    } else {
        assert!(result.status.success());
        assert!(result.stderr.is_empty());
        assert_eq!(result.stdout.len(), 36);
        let saved = fs::read_to_string(&device).unwrap();
        assert_eq!(saved.trim_end().as_bytes(), result.stdout);
        let second = helper.output().unwrap();
        assert!(second.status.success());
        assert_eq!(result.stdout, second.stdout);
        assert_eq!(result.stdout, existing.output().unwrap().stdout);
    }
}

#[test]
fn missing_client_fails_before_login() {
    let output = client()
        .args([
            "check",
            "FR",
            "--client",
            "/missing/dexgram-vpn-test-client",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--client"));
    assert!(!error.contains("account"));
    assert!(!error.contains("DexGram API"));
}

fn list_from_pipe(input: &[u8]) -> std::process::Output {
    let mut child = client()
        .env("DEXGRAM_BACKEND_URL", "http://127.0.0.1:0")
        .args(["list", "--account-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn an_overlong_account_line_cannot_authenticate_with_a_truncated_prefix() {
    let input = format!("0123456789012345{}extra\n", " ".repeat(112));
    let output = list_from_pipe(input.as_bytes());
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("too long"), "{error}");
    assert!(!error.contains("0123456789012345"));
    assert!(!error.contains("/v1/auth"));
}

#[test]
fn invalid_account_is_not_echoed() {
    let output = list_from_pipe(b"private-input\n");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("16 digits"));
    assert!(!error.contains("private-input"));
}

#[test]
fn unsafe_backend_fails_before_login() {
    let output = client()
        .env("DEXGRAM_BACKEND_URL", "http://api.example.invalid")
        .args(["list", "--account-stdin"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr).unwrap().contains("HTTPS"));
}

#[test]
fn private_profile_is_bound_to_the_api_and_stdin_is_an_explicit_override() {
    let temp = TempDir::new();
    let root = &temp.0;
    let dir = root.join("dexgram-vpn");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let file = dir.join("config.toml");
    let profile =
        "storage = 'file'\norigin = 'https://other.invalid'\naccount_id = '0123456789012345'\n";
    fs::write(&file, profile).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let run = |args: &[&str]| {
        let out = client()
            .args(args)
            .env("XDG_CONFIG_HOME", root)
            .env("XDG_STATE_HOME", root)
            .output()
            .unwrap();
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains("0123456789012345"));
        }
        out
    };
    let other = run(&["list", "--personal"]);
    assert!(!other.status.success());
    assert!(String::from_utf8_lossy(&other.stderr).contains("different API"));
    for args in [
        vec!["list", "--account-stdin"],
        vec!["login", "--file", "--account-stdin"],
    ] {
        let out = run(&args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("16 digits"));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("different API"));
        assert_eq!(fs::read_to_string(&file).unwrap(), profile);
    }
    let out = run(&["internal-account", "https://other.invalid"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(run(&["logout"]).status.success());
    assert!(!file.exists());
    assert!(!dir.join("device-id").exists());
    assert!(run(&["logout"]).status.success());
}

#[test]
fn closing_a_command_pipe_preserves_the_result_without_a_panic() {
    let temp = TempDir::new();
    let path = temp.0.join("config.toml");
    fs::write(&path, "mode = 'tun'\naccount_id = '0123456789012345'\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let result = client()
        .args(["service", "--check-config", "--config"])
        .arg(&path)
        .stdout(writer)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty());

    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let result = client()
        .args(["list", "--server", "bad..test", "--account-stdin"])
        .stderr(writer)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
}

#[test]
fn service_check_is_private_offline_and_independent_of_personal_settings() {
    let temp = TempDir::new();
    let root = &temp.0;
    let path = root.join("config.toml");
    let profile = "mode = 'tun'\naccount_id = '0123456789012345'\n";
    let run = |args: &[&str]| {
        let out = client()
            .args(["service", "--config"])
            .arg(&path)
            .args(args)
            .env("DEXGRAM_BACKEND_URL", "https://other.invalid")
            .env("XDG_CONFIG_HOME", root.join("personal"))
            .env("XDG_STATE_HOME", root.join("personal"))
            .env("SUDO_UID", "bad")
            .env("SUDO_GID", "bad")
            .output()
            .unwrap();
        for stream in [&out.stdout, &out.stderr] {
            let msg = String::from_utf8_lossy(stream);
            assert!(!msg.contains("0123456789012345"));
            assert!(!msg.contains("https://"));
            assert!(!msg.contains("16 digits):"));
        }
        assert!(!root.join("personal").exists());
        out
    };
    let check = ["--check-config"];
    assert_eq!(run(&[]).status.code(), Some(78));
    fs::write(&path, profile).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let valid = run(&check);
    assert!(valid.status.success());
    assert!(String::from_utf8_lossy(&valid.stdout).contains("valid"));
    assert!(valid.stderr.is_empty());
    assert!(!run(&["--account-stdin", "--check-config"]).status.success());
    // A real service never sends this account to an overridden origin.
    let rejected = run(&[]);
    assert!(!rejected.status.success());
    if rustix::process::geteuid().is_root() {
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("built-in API"));
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), profile);
    for protocol in ["auto", "http2", "http3", "unexpected"] {
        fs::write(&path, format!("{profile}protocol = '{protocol}'\n")).unwrap();
        let expected = if protocol == "unexpected" { 78 } else { 0 };
        assert_eq!(run(&check).status.code(), Some(expected));
    }
    let protected = format!(
        "{profile}[killswitch]\nallow_lan=false\nlockdown=true\n[dns]\nupstreams=['tls://dns.example']"
    );
    fs::write(&path, &protected).unwrap();
    assert!(run(&check).status.success());
    fs::write(
        &path,
        protected.replace("lockdown=true", "lockdown=true\nenabled=false"),
    )
    .unwrap();
    assert_eq!(run(&check).status.code(), Some(78));
    fs::write(&path, "account_id = '0123456789012345").unwrap();
    let malformed = run(&check);
    assert_eq!(malformed.status.code(), Some(78));
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("line 1"));
    fs::write(&path, profile).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(run(&check).status.code(), Some(78));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(run(&check).status.code(), Some(78));
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let other = root.join("original");
    fs::rename(&path, &other).unwrap();
    symlink(&other, &path).unwrap();
    assert_eq!(run(&check).status.code(), Some(78));
    fs::remove_file(&path).unwrap();
    fs::hard_link(&other, &path).unwrap();
    assert_eq!(run(&check).status.code(), Some(78));
}

#[test]
fn protocol_is_validated_before_preparing_the_engine() {
    for command in ["connect", "check"] {
        for protocol in ["auto", "http2", "http3", "http1"] {
            let result = client()
                .args([
                    command,
                    "FR",
                    "--protocol",
                    protocol,
                    "--client",
                    "/missing-engine",
                ])
                .output()
                .unwrap();
            let error = String::from_utf8(result.stderr).unwrap();
            assert!(!result.status.success());
            if protocol == "http1" {
                assert!(
                    error.contains("invalid value") && error.contains("http3"),
                    "{error}"
                );
            } else {
                assert!(error.contains("specified by --client"), "{error}");
            }
        }
    }
}
