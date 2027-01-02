use anyhow::{Result, bail};

#[test]
fn check_and_foreground_connect_reject_a_busy_service_before_reading_an_account() -> Result<()> {
    use crate::{Cli, CommandLine, HOST};
    use clap::Parser;
    use dexgram_cli_support::foreground::Platform;

    let host = Platform {
        check_service_idle: Some(|| bail!("Service busy.")),
        ..HOST
    };
    for args in [
        &["dexgram-vpn", "check", "CA"][..],
        &["dexgram-vpn", "connect", "CA", "--socks5"],
        #[cfg(windows)]
        &["dexgram-vpn", "connect", "CA", "--foreground"],
    ] {
        let Some(CommandLine::Native(action)) = Cli::try_parse_from(args)?.action else {
            bail!("Expected a native command.");
        };
        let error = action.run(&host, true).unwrap_err();
        assert_eq!(error.to_string(), "Service busy.", "{args:?}");
    }
    Ok(())
}
