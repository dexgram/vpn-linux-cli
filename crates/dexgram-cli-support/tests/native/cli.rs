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
        &["--uninstall", "--help"],
        &["--version"],
        &["login", "--help"],
        &["logout", "--help"],
        &["profile", "--help"],
        &["list", "--help"],
        &["servers", "--help"],
        &["connect", "--help"],
        &["check", "--help"],
        &["status", "--help"],
        &["disconnect", "--help"],
        &["json"],
        &["json", "--help"],
        &["help", "json"],
    ] {
        let reply = run(home.path(), args, &[]);
        assert!(reply.status.success(), "{args:?}");
        assert!(!reply.stdout.is_empty());
        assert!(reply.stderr.is_empty());
        if args.contains(&"json") {
            let text = std::str::from_utf8(&reply.stdout).unwrap();
            for example in ["status --json", "list FR --json", "--account-stdin"] {
                assert!(text.contains(example), "{args:?} missing {example}");
            }
        }
    }
    assert_eq!(
        run(home.path(), &["--version"], &[]).stdout,
        format!("dexgram-vpn {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
}

#[test]
fn help_matches_the_linux_command_order_and_explains_the_native_workflow() {
    let home = tempfile::tempdir().unwrap();
    let help = |args: &[&str]| {
        let reply = run(home.path(), args, &[]);
        assert!(reply.status.success());
        String::from_utf8(reply.stdout).unwrap()
    };
    let text = help(&["--help"]);
    assert!(text.contains("--uninstall"));
    let commands = text
        .lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_whitespace().next());
    let windows = option_env!("CARGO_BIN_EXE_dexgram-vpn-windows").is_some();
    assert!(
        commands.eq([
            "login",
            "logout",
            "profile",
            "status",
            "exit-ip",
            "list",
            "check",
            "connect",
            "disconnect",
            "json"
        ]
        .into_iter()
        .chain(windows.then_some("service"))
        .chain(["help"])),
        "{text}"
    );
    let (program, store, privileges) = if windows {
        let service = help(&["service", "--help"]);
        for action in ["install", "status", "start", "stop", "uninstall"] {
            assert!(service.contains(action));
        }
        assert!(text.contains("service install") && !text.contains("service-host"));
        (
            r".\dexgram-vpn.exe",
            "Windows Credential Manager",
            "administrator",
        )
    } else {
        ("./dexgram-vpn", "Keychain", "sudo -v")
    };
    assert!(text.contains("[alias: servers]") && text.contains(privileges));
    for example in ["login", "connect FR", "connect FR --socks5"] {
        assert!(text.contains(&format!("{program} {example}")), "{text}");
    }
    let login = help(&["help", "login"]);
    for hint in [store, "16", "--account-stdin", "logout"] {
        assert!(login.contains(hint), "Missing {hint} from login help");
    }
    let connect = help(&["connect", "--help"]);
    for action in ["connect", "check"] {
        let text = help(&[action, "--help"]);
        for hint in ["--protocol", "auto", "http2", "http3", "QUIC"] {
            assert!(text.contains(hint), "Missing {hint} from {action} help");
        }
        let invalid = run(home.path(), &[action, "FR", "--protocol", "unknown"], &[]);
        assert_eq!(invalid.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("--protocol"));
    }
    assert_eq!(connect.contains("--foreground"), windows && cfg!(windows));
    #[cfg(any(windows, target_os = "macos"))]
    for flag in ["--require-service", "--replace-server"] {
        assert!(connect.contains(flag), "Missing {flag} from connect help");
    }
    if windows && cfg!(windows) {
        assert!(connect.contains("returns to PowerShell"));
        assert!(help(&["connect", "--foreground", "--help"]).contains("--foreground"));
    }
    for hint in ["login", "Paris", "Connection mode", "SOCKS5 options"] {
        assert!(connect.contains(hint), "Missing {hint} from connect help");
    }
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
fn protected_connections_reject_conflicting_modes_before_opening_a_profile() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["connect", "--socks5", "--require-service"][..],
        &["connect", "--replace-server", "current.test"],
        #[cfg(windows)]
        &["connect", "--foreground", "--require-service"],
    ] {
        let reply = run(home.path(), args, &[]);
        assert_eq!(reply.status.code(), Some(2), "{args:?}");
        assert!(reply.stdout.is_empty());
        assert!(String::from_utf8_lossy(&reply.stderr).contains("--require-service"));
    }
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn uninstall_cannot_be_combined_with_other_commands_or_account_input() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["--uninstall", "login"][..],
        &["--uninstall", "status", "--json"],
        &["--uninstall", "--account-stdin"],
        &["connect", "--uninstall"],
    ] {
        let reply = run(home.path(), args, &[]);
        assert!(!reply.status.success(), "{args:?}");
        assert!(reply.stdout.is_empty(), "{args:?}");
    }
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn login_accepts_a_private_pipe_and_does_not_wait_on_redirected_input() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["login", "--account-stdin"][..],
        &["--account-stdin", "login"],
    ] {
        let reply = run(home.path(), args, b"private-test-value\r\n");
        assert_eq!(reply.status.code(), Some(1));
        assert!(reply.stdout.is_empty());
        let text = String::from_utf8_lossy(&reply.stderr);
        assert!(!text.contains("private-test-value"));
        assert!(text.contains("16 digits"));
    }
    for args in [&["login"][..], &["list", "--json"], &["servers"]] {
        let reply = run(home.path(), args, b"");
        assert_eq!(reply.status.code(), Some(1));
        assert!(reply.stdout.is_empty());
        let text = String::from_utf8_lossy(&reply.stderr);
        assert!(text.contains("--account-stdin") && !text.contains("DexGram account number"));
    }
    for args in [
        &["login", "0123456789012345"][..],
        &["--account-stdin", "0123456789012345", "login"],
        &["--account-stdin=0123456789012345", "login"],
        &["login", "--account-id", "0123456789012345"],
        &["login", "--file"],
        &["login", "--system"],
        &["login", "--json"],
        &["logout", "--json"],
    ] {
        let reply = run(home.path(), args, &[]);
        assert_eq!(reply.status.code(), Some(2));
        assert!(reply.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&reply.stderr).contains("0123456789012345"));
    }
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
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

    // On Linux a concurrent spawn can briefly inherit a writable copy's
    // descriptor and make exec fail with ETXTBSY. Link inside the build tree
    // to keep the bundle isolated without ever opening the executable for write.
    #[cfg(target_os = "linux")]
    let bundle = tempfile::tempdir_in(binary().parent().unwrap()).unwrap();
    #[cfg(not(target_os = "linux"))]
    let bundle = tempfile::tempdir().unwrap();
    let cli = bundle.path().join(binary().file_name().unwrap());
    #[cfg(target_os = "linux")]
    std::fs::hard_link(binary(), &cli).unwrap();
    #[cfg(not(target_os = "linux"))]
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

#[test]
fn exit_ip_without_a_tunnel_returns_an_unavailable_document() {
    let home = tempfile::tempdir().unwrap();
    let reply = run(home.path(), &["exit-ip", "--json"], &[]);
    assert_eq!(reply.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reply.stdout).unwrap(),
        serde_json::json!({"version":1,"state":"unavailable"})
    );
}

#[test]
fn profile_rejects_account_input_without_creating_state() {
    let home = tempfile::tempdir().unwrap();
    let reply = run(
        home.path(),
        &["profile", "--json", "--account-stdin"],
        b"0123456789012345\n",
    );
    assert_eq!(reply.status.code(), Some(2));
    assert!(reply.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&reply.stderr).contains("0123456789012345"));
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn missing_native_store_is_unavailable_not_an_empty_profile() {
    let home = tempfile::tempdir().unwrap();
    let reply = run(home.path(), &["profile", "--json"], b"");
    assert_eq!(reply.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.stdout).unwrap(),
        json!({"version":1,"scope":"personal","account":"unavailable"})
    );
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}
