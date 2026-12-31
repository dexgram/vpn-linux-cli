//! Exercise the real command parsers on every build host without a backend.
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

fn binary() -> &'static Path {
    Path::new(
        option_env!("CARGO_BIN_EXE_dexgram-vpn-windows")
            .or(option_env!("CARGO_BIN_EXE_dexgram-vpn-macos"))
            .unwrap(),
    )
}

fn run(home: &Path, args: &[&str], input: &[u8]) -> Output {
    run_binary(binary(), home, args, input)
}

fn run_binary(binary: &Path, home: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(binary)
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env("DEXGRAM_BACKEND_URL", "http://127.0.0.1:1")
        .env_remove("DEXGRAM_PIN_PRIMARY")
        .env_remove("DEXGRAM_PIN_BACKUP")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn command_contract_and_json_guide() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["--help"][..],
        &["--version"],
        &["list", "--help"],
        &["servers", "--help"],
        &["connect", "--help"],
        &["check", "--help"],
        &["status", "--help"],
        &["disconnect", "--help"],
        &["json"],
    ] {
        let reply = run(home.path(), args, &[]);
        assert!(reply.status.success(), "{args:?}");
        assert!(!reply.stdout.is_empty());
        assert!(reply.stderr.is_empty());
    }
    assert_eq!(
        run(home.path(), &["--version"], &[]).stdout,
        format!("dexgram-vpn {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
}

#[test]
fn missing_state_is_disconnected_and_unreadable_state_is_unknown() {
    let home = tempfile::tempdir().unwrap();
    let query = |path| run(path, &["status", "--json"], &[]);
    let status = query(home.path());
    assert!(status.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&status.stdout).unwrap(),
        json!({"version":1,"state":"disconnected"})
    );
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    let status = query(Path::new("relative"));
    assert_eq!(status.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&status.stdout).unwrap(),
        json!({"version":1,"state":"unavailable","reason":"control"})
    );
}

#[test]
fn filters_and_account_errors_do_not_prompt_disclose_input_or_create_a_profile() {
    let home = tempfile::tempdir().unwrap();
    for (args, code) in [
        (&["servers", "--server", "bad domain", "--json"][..], 1),
        (&["list", "--city", " ", "--json"], 1),
        (&["list", "FR", "--json"], 1),
        (&["connect", "Paris", "--city", "Paris"], 1),
        (&["check", "France"], 2),
        (&["connect", "--port", "0"], 2),
        (&["connect", "--port", "1081"], 2),
        (&["connect", "--client", "custom"], 2),
        (&["connect", "--tun", "--socks5"], 2),
        (&["connect", "--socks5", "--port", "0"], 2),
        (&["connect", "--tun", "--port", "1081"], 2),
        (&["connect", "--tun", "--client", "untrusted"], 2),
        (&["check", "--tun"], 2),
    ] {
        let reply = run(home.path(), args, &[]);
        assert_eq!(reply.status.code(), Some(code), "{args:?}");
        assert!(reply.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&reply.stderr).contains("Hidden input"));
    }
    let reply = run(
        home.path(),
        &["--account-stdin", "list", "--json"],
        b"private-test-value\n",
    );
    assert_eq!(reply.status.code(), Some(1));
    assert!(reply.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&reply.stderr).contains("private-test-value"));
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn tun_is_the_default_and_requires_the_bundled_engine_before_login() {
    let home = tempfile::tempdir().unwrap();
    let help = run(home.path(), &["connect", "--help"], &[]);
    let text = std::str::from_utf8(&help.stdout).unwrap();
    assert!(text.contains("--tun") && text.contains("--socks5") && text.contains("default"));

    let bundle = tempfile::tempdir().unwrap();
    let cli = bundle.path().join(binary().file_name().unwrap());
    std::fs::copy(binary(), &cli).unwrap();
    let reply = run_binary(&cli, home.path(), &["connect", "CA", "--ipv4-only"], &[]);
    assert_eq!(reply.status.code(), Some(1));
    assert!(reply.stdout.is_empty());
    let error = String::from_utf8_lossy(&reply.stderr);
    assert!(error.contains("TrustTunnel"), "{error}");
    assert!(error.contains("--tun"), "{error}");
    assert!(!error.contains("Hidden input"));
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}
