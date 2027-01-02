#![cfg_attr(windows, windows_subsystem = "windows")]
//! The desktop always runs as the login user. Only the installed CLI controls a VPN.
mod app;
mod cli;
mod directory;
#[cfg_attr(not(target_os = "linux"), path = "native_instance.rs")]
mod instance;
mod language;
mod logo;
mod model;
mod preferences;
mod tray;
#[cfg(not(target_os = "linux"))]
mod uninstall;
mod view;

// A child inherits even CLOEXEC descriptors until exec. Allow concurrent child
// launches, but keep them out of the socket test's bind/drop/rebind sequence.
#[cfg(all(test, target_os = "linux"))]
static TEST_PROCESS_SPAWNS: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        run()
    }
    #[cfg(not(target_os = "linux"))]
    run().inspect_err(|error| {
        // A launch from the Start menu or Finder has no visible terminal.
        if let Err(dialog) = show_error(&error.to_string()) {
            eprintln!("Cannot display the desktop error: {dialog}");
        }
    })
}

#[cfg(windows)]
fn show_error(message: &str) -> Result<(), Box<dyn std::error::Error>> {
    use winsafe::{HWND, co, prelude::Handle};
    HWND::NULL.MessageBox(message, "DexGram VPN", co::MB::ICONERROR)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn show_error(message: &str) -> Result<(), Box<dyn std::error::Error>> {
    if rustix::process::geteuid().is_root() {
        // An elevated terminal launch already receives the error on stderr.
        return Ok(());
    }
    let dialog = std::process::Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "display alert \"DexGram VPN\" message (item 1 of argv) as critical",
            "-e",
            "end run",
        ])
        .arg(message)
        .status()?;
    if !dialog.success() {
        return Err(format!("The error dialog exited with {dialog}.").into());
    }
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, geteuid, setrlimit};

        if geteuid().is_root() {
            return Err("Run the desktop as a regular user, without sudo.".into());
        }
        setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )?;
    }
    #[cfg(windows)]
    {
        use winsafe::{self as win, prelude::Handle};
        let admins = win::ConvertStringSidToSid("S-1-5-32-544")?;
        if win::HACCESSTOKEN::NULL.CheckTokenMembership(&admins)? {
            return Err("Run the desktop as a regular user.".into());
        }
    }
    let Some(listener) = instance::acquire()? else {
        return Ok(());
    };
    let icons = tray::Icons::load()?;
    iced::daemon(
        move || {
            let (app, startup) = app::App::new(icons.clone());
            (
                app,
                iced::Task::batch([startup, instance::activations(listener.clone())]),
            )
        },
        app::App::update,
        view::window,
    )
    .title("DexGram VPN")
    .theme(|app: &app::App, _| app.theme())
    .subscription(app::App::subscription)
    .run()?;
    Ok(())
}
