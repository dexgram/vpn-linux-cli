//! The desktop always runs as the login user. Only the installed CLI controls a VPN.
#[cfg(target_os = "linux")]
mod app;
#[cfg(target_os = "linux")]
mod cli;
#[cfg(target_os = "linux")]
mod directory;
#[cfg(target_os = "linux")]
mod instance;
#[cfg(target_os = "linux")]
mod language;
#[cfg(target_os = "linux")]
mod model;
#[cfg(target_os = "linux")]
mod tray;
#[cfg(target_os = "linux")]
mod view;

// A child inherits even CLOEXEC descriptors until exec. Allow concurrent child
// launches, but keep them out of the socket test's bind/drop/rebind sequence.
#[cfg(all(test, target_os = "linux"))]
static TEST_PROCESS_SPAWNS: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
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

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("The DexGram desktop currently supports Linux.");
    std::process::ExitCode::FAILURE
}
