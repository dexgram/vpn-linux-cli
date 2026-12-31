//! Linux service policy and firewall-aware DNS resolution for the DexGram API.

use std::io::Read;

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::http::HttpTransport;
use dexgram_core::{Request, Transport};

pub(crate) use dexgram_cli_support::http::{DEFAULT_ORIGIN, http_builder};

use crate::dns::bootstrap;
use crate::firewall::Protection;

#[derive(Clone)]
pub struct Backend(HttpTransport);

impl Backend {
    /// Only the root-owned, protected TUN path needs a pinned resolution.
    /// No API request can use this transport until the firewall allows its peers.
    pub(crate) fn protected(&self, guard: &mut Protection, ipv4_only: bool) -> Result<Self> {
        let origin = self.0.url();
        let host = origin.host_str().context("Missing API hostname.")?;
        let port = origin
            .port_or_known_default()
            .context("Missing API port.")?;
        let peers = bootstrap::resolve(guard, host, port, ipv4_only)?;
        let pinned = self.0.pinned(&peers)?;
        guard.api(peers)?;
        Ok(Self(pinned))
    }

    /// Validate the service environment without creating an HTTP client.
    ///
    /// # Errors
    /// Rejects a custom service origin, malformed configuration or legacy pin
    /// settings.
    pub fn check_service_env() -> Result<()> {
        let origin = HttpTransport::configured_origin()?;
        ensure!(
            origin.origin().ascii_serialization() == DEFAULT_ORIGIN,
            "The service only uses the built-in API. Unset DEXGRAM_BACKEND_URL."
        );
        Ok(())
    }

    /// Use the built-in origin for the system service.
    ///
    /// # Errors
    /// Propagates [`Self::check_service_env`] and HTTP client initialization
    /// errors.
    pub fn for_service() -> Result<Self> {
        Self::check_service_env()?;
        HttpTransport::built_in().map(Self)
    }

    /// Use `DEXGRAM_BACKEND_URL` if set. Only the loopback address `127.0.0.1`
    /// may use HTTP.
    ///
    /// # Errors
    /// Fails on legacy pin settings, an invalid origin or HTTP client
    /// initialization failure.
    pub fn from_env() -> Result<Self> {
        HttpTransport::from_env().map(Self)
    }

    pub fn origin(&self) -> String {
        self.0.origin()
    }

    pub fn is_default_origin(&self) -> bool {
        self.0.is_default_origin()
    }

    pub(crate) fn check_proxy(&self, port: u16) -> Result<()> {
        self.0.check_proxy(port)
    }
}

impl Transport for Backend {
    fn send(&self, request: &Request<'_>) -> Result<(u16, impl Read)> {
        self.0.send(request)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::device::tests::StateDir;
    use dexgram_core::{Access, DeviceFingerprint, Selection, Session};
    use serde_json::{Value, json};

    const LOGIN: &str = "/v1/auth/account-id";
    const SERVERS: &str = "/v1/vpn/servers";
    const TOKEN: &str = "/v1/vpn/token";
    const LOGOUT: &str = "/v1/auth/logout";

    const ACCOUNT: &str = "0123456789012345";
    const JWT: &str = "demo.fake.signature";

    struct Mock {
        history: RefCell<Vec<String>>,
        devices: RefCell<Vec<String>>,
        servers: Value,
        token: Value,
    }

    impl Default for Mock {
        fn default() -> Self {
            Self {
                history: RefCell::default(),
                devices: RefCell::default(),
                servers: json!([{
                    "country":"FR","city":"Paris","domain":"paris.test",
                    "ipv4":"192.0.2.1","ipv6":null,"loadRate":7,"premiumOnly":true
                }]),
                token: json!({
                    "status": "active", "plan": "full", "tokenId": 1,
                    "credentials": {"username":"test-user","password":"test-pass","hash":"sdk-only"}
                }),
            }
        }
    }

    impl Transport for Mock {
        fn send(&self, request: &Request<'_>) -> Result<(u16, impl Read)> {
            let path = request.path();
            let bearer = request.bearer();
            let body = request.body().map(serde_json::to_value).transpose()?;
            self.history.borrow_mut().push(path.into());
            assert_eq!(bearer, (path != LOGIN).then_some(JWT));
            let reply = match path {
                LOGIN => {
                    assert_eq!(body, Some(json!({"accountId": ACCOUNT})));
                    json!({"token":JWT, "expiresInSeconds":86400,"tokenType":"Bearer"})
                }
                SERVERS => {
                    assert!(body.is_none());
                    json!({"servers": self.servers})
                }
                TOKEN => {
                    let body = body.unwrap();
                    let device = body["deviceFingerprint"].as_str().unwrap();
                    assert_eq!(body.as_object().unwrap().len(), 1);
                    assert_eq!(device.len(), 36);
                    self.devices.borrow_mut().push(device.to_owned());
                    self.token.clone()
                }
                LOGOUT => {
                    assert_eq!(body, Some(json!({})));
                    json!({"success":true})
                }
                _ => panic!("Unexpected route {path}"),
            };
            Ok((200, std::io::Cursor::new(serde_json::to_vec(&reply)?)))
        }
    }

    fn login(api: &Mock) -> Session<'_, Mock> {
        crate::Account::parse(ACCOUNT).unwrap().login(api).unwrap()
    }

    pub(crate) fn offline_backend() -> Backend {
        // Never contact the production origin, even on a validation regression.
        Backend(
            HttpTransport::built_in()
                .unwrap()
                .pinned(&["127.0.0.1:0".parse().unwrap()])
                .unwrap(),
        )
    }

    #[test]
    fn catalog_operations_reject_malformed_filters_before_login() {
        let client = offline_backend();
        let account = crate::Account::parse(ACCOUNT).unwrap();
        let invalid = Selection {
            server: Some("example.org:443".into()),
            ..Selection::default()
        };
        let check = client.check_destination(&account, &invalid).unwrap_err();
        let list = client.list(account, &invalid).err().unwrap();
        for error in [check, list] {
            assert_eq!(
                error.to_string(),
                "server must be a domain from the catalog."
            );
        }
    }

    pub(crate) fn test_access() -> Access {
        let api = Mock {
            servers: json!([
                {"country":"FR", "city":"Paris", "domain":"paris.test",
                 "ipv4":"192.0.2.1", "ipv6":"2001:db8::1", "loadRate":1},
                {"country":"FR", "city":"Lyon", "domain":"lyon.test",
                 "ipv4":"192.0.2.2", "loadRate":2}
            ]),
            token: json!({
                "status": "active", "plan": "full",
                "credentials": {"username":"user-example","password":"p@ss\"word\\#_test"}
            }),
            ..Mock::default()
        };
        let (_, access) = login(&api)
            .provision(&Selection::default(), || {
                DeviceFingerprint::parse("ffa81a79-4059-4a56-a4bc-1a66e9bd73fd")
            })
            .unwrap();
        access
    }

    fn provision(api: &Mock, state: &StateDir) -> Result<Access> {
        let (_, access) = login(api).provision(&Selection::default(), || Ok(state.load()?.0))?;
        Ok(access)
    }

    #[test]
    fn list_and_empty_selection_never_issue_credentials() {
        for country in ["FR", "DE"] {
            let api = Mock::default();
            let session = login(&api);
            let selection = Selection {
                country: Some(country.into()),
                ..Default::default()
            };
            assert_eq!(session.catalog(&selection).is_ok(), country == "FR");
            drop(session);
            assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, LOGOUT]);
            assert!(api.devices.borrow().is_empty());
        }
    }

    #[test]
    fn vpn_reuses_the_installation_across_two_api_sessions() {
        let api = Mock::default();
        let state = StateDir::new();
        let access = provision(&api, &state).unwrap();
        assert_eq!(access.server().domain, "paris.test");
        assert_eq!(access.username(), "test-user");
        assert_eq!(access.password(), "test-pass");
        assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, TOKEN, LOGOUT]);
        provision(&api, &state).unwrap();
        assert_eq!(
            *api.history.borrow(),
            [LOGIN, SERVERS, TOKEN, LOGOUT, LOGIN, SERVERS, TOKEN, LOGOUT]
        );
        let ids = api.devices.borrow();
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], ids[1]);
        assert_eq!(ids[0], state.load().unwrap().as_str());
    }

    #[test]
    fn no_device_lookup_or_token_request_for_a_missing_destination() {
        let api = Mock::default();
        let session = login(&api);
        let absent = Selection {
            country: Some("DE".into()),
            ..Default::default()
        };
        let result = session.provision(&absent, || panic!("unexpected device lookup"));
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("No matching servers")
        );
        assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, LOGOUT]);
    }

    #[test]
    fn a_failed_preflight_closes_the_session_before_device_registration() {
        let api = Mock::default();
        let session = login(&api);
        let all = Selection::default();
        let result = session.provision(&all, || Err(crate::StopRequested.into()));
        assert!(result.err().unwrap().is::<crate::StopRequested>());
        assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, LOGOUT]);
        assert!(api.devices.borrow().is_empty());
    }

    #[test]
    fn damaged_state_never_registers_a_replacement_device() {
        let api = Mock::default();
        let state = StateDir::new();
        state.load().unwrap();
        std::fs::write(state.file(), "private-bad-id").unwrap();
        let err = provision(&api, &state).err().unwrap();
        assert!(!format!("{err:#}").contains("private-bad-id"));
        assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, LOGOUT]);
        assert!(api.devices.borrow().is_empty());
    }

    #[test]
    fn bad_vpn_reply_still_logs_out_and_does_not_disclose_values() {
        for (field, value) in [
            ("status", json!("revoked")),
            ("plan", json!(null)),
            ("plan", json!("limited")),
            (
                "credentials",
                json!({"username":"secret","password":"\nsecret"}),
            ),
            ("credentials", json!("secret")),
        ] {
            let mut api = Mock::default();
            api.token[field] = value;
            let err = provision(&api, &StateDir::new()).err().unwrap();
            assert!(!format!("{err:#}").contains("secret"));
            assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, TOKEN, LOGOUT]);
        }
    }
}
