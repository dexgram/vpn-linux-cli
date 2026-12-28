//! Exercise the client contract without a network stack or a host profile.
use std::cell::{Cell, RefCell};
use std::io::Read;

use anyhow::Result;
use dexgram_core::{Account, Catalog, DeviceFingerprint, Request, Selection, Session, Transport};

const DEVICE: &str = "ffa81a79-4059-4a56-a4bc-1a66e9bd73fd";

const PROVISION_CALLS: [&str; 4] = [
    "/v1/auth/account-id",
    "/v1/vpn/servers",
    "/v1/vpn/token",
    "/v1/auth/logout",
];

#[derive(Default)]
struct Api {
    calls: RefCell<Vec<&'static str>>,
    fail_logout: bool,
}

impl Transport for Api {
    fn send(&self, request: &Request<'_>) -> Result<(u16, impl Read)> {
        self.calls.borrow_mut().push(request.path());
        let reply = match request {
            Request::Login(account) => {
                assert_eq!(account.expose_number(), "0123456789012345");
                r#"{"token":"test.session"}"#
            }
            Request::Servers { bearer } => {
                assert_eq!(*bearer, "test.session");
                r#"{"servers":[
                    {"country":"FR","city":"Paris","domain":"fr.test","ipv4":"192.0.2.1","loadRate":1},
                    {"country":"US","city":"Silicon Valley","domain":"us.test","ipv4":"192.0.2.2","loadRate":5},
                    {"country":"US","city":"Dallas","domain":"other.test","ipv4":"192.0.2.3","loadRate":2}
                ]}"#
            }
            Request::Token { bearer, device } => {
                assert_eq!(*bearer, "test.session");
                assert_eq!(device.as_str(), DEVICE);
                r#"{"status":"active","plan":"full","credentials":{"username":"vpn-user","password":"vpn-pass"}}"#
            }
            Request::Logout { bearer } => {
                assert_eq!(*bearer, "test.session");
                if self.fail_logout {
                    return Ok((503, b"private response".as_slice()));
                }
                r#"{"success":true}"#
            }
            Request::Health => panic!("a login must not probe the tunnel"),
        };
        Ok((200, reply.as_bytes()))
    }
}

#[test]
fn malformed_filters_stop_before_catalog_access_and_logout_failure_is_reported() {
    let api = Api {
        fail_logout: true,
        ..Api::default()
    };
    let warnings = RefCell::new(Vec::new());
    let warn = |message: &str| warnings.borrow_mut().push(message.to_owned());
    let account = Account::parse("0123456789012345").unwrap();
    let session = Session::login(&api, &account, &warn).unwrap();
    let invalid = Selection {
        server: Some("example.org:443".into()),
        ..Selection::default()
    };
    let result = session.provision(&invalid, || panic!("unexpected device lookup"));
    assert!(result.err().unwrap().to_string().contains("domain"));
    assert_eq!(
        *api.calls.borrow(),
        ["/v1/auth/account-id", "/v1/auth/logout"]
    );
    assert_eq!(*warnings.borrow(), ["API logout was not confirmed."]);
}

#[test]
fn provisioning_returns_the_full_catalog_and_only_the_selected_gateway() {
    let api = Api::default();
    let account = Account::parse("0123-4567 8901-2345").unwrap();
    let warned = Cell::new(false);
    let warn = |_: &str| warned.set(true);
    let session = Session::login(&api, &account, &warn).unwrap();
    drop(account);
    let selection = Selection {
        city: Some("silicon valley".into()),
        ..Selection::default()
    };
    let (catalog, mut access) = session
        .provision(&selection, || {
            assert_eq!(
                *api.calls.borrow(),
                ["/v1/auth/account-id", "/v1/vpn/servers"]
            );
            DeviceFingerprint::parse(DEVICE)
        })
        .unwrap();

    assert_eq!(*api.calls.borrow(), PROVISION_CALLS);
    assert!(!warned.get());
    assert!(!access.switch_to_alternate());
    assert_eq!(access.server().domain, "us.test");
    let snapshot = serde_json::to_string(&catalog).unwrap();
    for secret in [
        "0123456789012345",
        "test.session",
        DEVICE,
        "vpn-user",
        "vpn-pass",
    ] {
        assert!(!snapshot.contains(secret));
    }
    let servers = Catalog::from_snapshot(snapshot.as_bytes())
        .unwrap()
        .into_servers();
    let domains: Vec<_> = servers
        .iter()
        .map(|server| server.domain.as_str())
        .collect();
    assert_eq!(domains, ["fr.test", "other.test", "us.test"]);
}

#[test]
fn an_eligible_alternate_reuses_the_credentials_once_without_a_second_login() {
    let api = Api::default();
    let account = Account::parse("0123456789012345").unwrap();
    let warned = Cell::new(false);
    let warn = |_: &str| warned.set(true);
    let session = Session::login(&api, &account, &warn).unwrap();
    let us = Selection {
        country: Some("US".into()),
        ..Selection::default()
    };
    let (_, mut access) = session
        .provision(&us, || DeviceFingerprint::parse(DEVICE))
        .unwrap();
    assert_eq!(access.server().domain, "other.test");
    assert!(access.switch_to_alternate());
    assert_eq!(access.server().domain, "us.test");
    assert!(!access.switch_to_alternate());
    assert_eq!(access.server().domain, "us.test");
    assert_eq!(access.username(), "vpn-user");
    assert_eq!(access.password(), "vpn-pass");
    assert_eq!(*api.calls.borrow(), PROVISION_CALLS);
    assert!(!warned.get());
}
