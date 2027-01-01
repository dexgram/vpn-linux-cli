//! Offline peer used only by tests/native.py. It never forwards traffic.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::time::Duration;

use anyhow::{Context, Result, ensure};

fn emit(message: &str) -> Result<()> {
    writeln!(io::stdout(), "{message}")?;
    io::stdout().flush()?;
    Ok(())
}

// The test driver advances recovery only after it has observed the prior state.
fn advance(listener: &TcpListener) -> Result<()> {
    let (mut socket, peer) = listener.accept()?;
    ensure!(peer.ip().is_loopback());
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut command = [0; 4];
    socket.read_exact(&mut command)?;
    ensure!(&command == b"next");
    Ok(())
}

fn health(listener: &TcpListener, host: &str) -> Result<()> {
    let (mut socket, peer) = listener.accept()?;
    ensure!(peer.ip().is_loopback());
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting)?;
    ensure!(greeting == [5, 1, 0]);
    socket.write_all(&[5, 0])?;
    let mut request = [0; 4];
    socket.read_exact(&mut request)?;
    ensure!(request[..3] == [5, 1, 0]);
    match request[3] {
        1 => {
            let mut ip = [0; 4];
            socket.read_exact(&mut ip)?;
            ensure!(ip == Ipv4Addr::LOCALHOST.octets());
        }
        3 => {
            let mut name = [0; 10];
            socket.read_exact(&mut name)?;
            ensure!(&name == b"\x09127.0.0.1");
        }
        _ => anyhow::bail!("Expected a loopback health request."),
    }
    let mut port = [0; 2];
    socket.read_exact(&mut port)?;
    socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
    let mut http = BufReader::new((&socket).take(8192));
    let mut request = String::new();
    loop {
        let start = request.len();
        ensure!(http.read_line(&mut request)? > 0);
        if &request[start..] == "\r\n" {
            break;
        }
    }
    ensure!(request.starts_with("GET /health HTTP/1.1\r\n"));
    ensure!(!request.to_ascii_lowercase().contains("authorization:"));
    if host == "auth.test" {
        emit("STOP 5")?;
    }
    let body = if matches!(host, "unhealthy.test" | "late-auth.test") {
        r#"{"status":"error"}"#
    } else {
        r#"{"status":"ok"}"#
    };
    write!(
        socket,
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    Ok(())
}

fn main() -> Result<()> {
    ensure!(std::env::args().skip(1).eq(["--dexgram-stdin"]));
    emit("DGTT/2")?;
    let mut input = io::stdin().lock();
    let mut size = [0; 4];
    if input.read(&mut size[..1])? == 0 {
        return Ok(());
    }
    input.read_exact(&mut size[1..])?;
    let size = u32::from_be_bytes(size) as usize;
    ensure!((1..=4 * 1024 * 1024).contains(&size));
    let mut body = vec![0; size];
    input.read_exact(&mut body)?;
    let doc: toml::Table = std::str::from_utf8(&body)?.parse()?;
    let endpoint = &doc["endpoint"];
    ensure!(endpoint["username"].as_str() == Some("fixture-user"));
    ensure!(endpoint["password"].as_str() == Some("fixture-\"password\\é"));
    ensure!(endpoint["skip_verification"].as_bool() == Some(false));
    let transport = endpoint["upstream_protocol"]
        .as_str()
        .context("Missing protocol")?;
    let host = endpoint["hostname"].as_str().context("Missing hostname")?;
    match host {
        "tcp-only.test" | "unreachable.test" => ensure!(matches!(transport, "http2" | "http3")),
        "forced-tcp.test" => ensure!(transport == "http2"),
        _ => ensure!(transport == "http3"),
    }
    let address: SocketAddr = doc["listener"]["socks"]["address"]
        .as_str()
        .context("Missing listener")?
        .parse()?;
    ensure!(address.ip() == Ipv4Addr::LOCALHOST && address.port() != 0);
    ensure!(doc["listener"].get("tun").is_none());
    eprintln!("fixture-private-log");
    emit("ACCEPTED")?;
    // Keep the port open until the supervising CLI closes its pipe. Tests
    // check that the listener also goes away after an abrupt parent exit.
    let listener;
    match host {
        "tcp-only.test" if transport == "http3" => emit("STOP 6")?,
        "unreachable.test" => emit("STOP 6")?,
        "certificate.test" => emit("STOP 7")?,
        "malformed.test" => emit("fixture-private-value")?,
        _ => {
            let addresses = endpoint["addresses"]
                .as_array()
                .context("Missing addresses")?;
            ensure!(addresses.len() == if host == "ipv4.test" { 1 } else { 2 });
            listener = TcpListener::bind(address)?;
            emit("WAIT")?;
            emit("CONNECTED")?;
            health(&listener, host)?;
            if host == "recovery.test" {
                advance(&listener)?;
                emit("WAIT")?;
                advance(&listener)?;
                emit("CONNECTED")?;
                health(&listener, host)?;
            }
        }
    }
    ensure!(input.read(&mut [0])? == 0);
    if host == "late-auth.test" {
        emit("STOP 5")?;
    }
    Ok(())
}
