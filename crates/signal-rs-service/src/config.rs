//! Signal service configuration.
//!
//! Contains the URLs, keys and parameters needed to talk to the Signal
//! service, for production and for staging. The values come from
//! Signal-Android's `app/build.gradle.kts` (URLs, sealed-sender trust roots,
//! zkgroup parameters) and libsignal's `rust/attest/src/constants.rs`
//! (enclave measurements), as of December 2026. Enclave measurements change
//! a few times a year; check them against libsignal before relying on them.

use std::collections::HashMap;
use std::time::Duration;

use base64::Engine as _;

/// The Signal service environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceEnvironment {
    /// The production Signal service.
    Production,
    /// The staging Signal service (for testing).
    Staging,
}

/// zkgroup server public parameters, production.
const ZKGROUP_PARAMS_PRODUCTION: &str = "AMhf5ywVwITZMsff/eCyudZx9JDmkkkbV6PInzG4p8x3VqVJSFiMvnvlEKWuRob/1eaIetR31IYeAbm0NdOuHH8Qi+Rexi1wLlpzIo1gstHWBfZzy1+qHRV5A4TqPp15YzBPm0WSggW6PbSn+F4lf57VCnHF7p8SvzAA2ZZJPYJURt8X7bbg+H3i+PEjH9DXItNEqs2sNcug37xZQDLm7X36nOoGPs54XsEGzPdEV+itQNGUFEjY6X9Uv+Acuks7NpyGvCoKxGwgKgE5XyJ+nNKlyHHOLb6N1NuHyBrZrgtY/JYJHRooo5CEqYKBqdFnmbTVGEkCvJKxLnjwKWf+fEPoWeQFj5ObDjcKMZf2Jm2Ae69x+ikU5gBXsRmoF94GXTLfN0/vLt98KDPnxwAQL9j5V1jGOY8jQl6MLxEs56cwXN0dqCnImzVH3TZT1cJ8SW1BRX6qIVxEzjsSGx3yxF3suAilPMqGRp4ffyopjMD1JXiKR2RwLKzizUe5e8XyGOy9fplzhw3jVzTRyUZTRSZKkMLWcQ/gv0E4aONNqs4P+NameAZYOD12qRkxosQQP5uux6B2nRyZ7sAV54DgFyLiRcq1FvwKw2EPQdk4HDoePrO/RNUbyNddnM/mMgj4FW65xCoT1LmjrIjsv/Ggdlx46ueczhMgtBunx1/w8k8V+l8LVZ8gAT6wkU5J+DPQalQguMg12Jzug3q4TbdHiGCmD9EunCwOmsLuLJkz6EcSYXtrlDEnAM+hicw7iergYLLlMXpfTdGxJCWJmP4zqUFeTTmsmhsjGBt7NiEB/9pFFEB3pSbf4iiUukw63Eo8Aqnf4iwob6X1QviCWuc8t0LUlT9vALgh/f2DPVOOmR0RW6bgRvc7DSF20V/omg+YBw==";

/// zkgroup server public parameters, staging.
const ZKGROUP_PARAMS_STAGING: &str = "ABSY21VckQcbSXVNCGRYJcfWHiAMZmpTtTELcDmxgdFbtp/bWsSxZdMKzfCp8rvIs8ocCU3B37fT3r4Mi5qAemeGeR2X+/YmOGR5ofui7tD5mDQfstAI9i+4WpMtIe8KC3wU5w3Inq3uNWVmoGtpKndsNfwJrCg0Hd9zmObhypUnSkfYn2ooMOOnBpfdanRtrvetZUayDMSC5iSRcXKpdlukrpzzsCIvEwjwQlJYVPOQPj4V0F4UXXBdHSLK05uoPBCQG8G9rYIGedYsClJXnbrgGYG3eMTG5hnx4X4ntARBgELuMWWUEEfSK0mjXg+/2lPmWcTZWR9nkqgQQP0tbzuiPm74H2wMO4u1Wafe+UwyIlIT9L7KLS19Aw8r4sPrXZSSsOZ6s7M1+rTJN0bI5CKY2PX29y5Ok3jSWufIKcgKOnWoP67d5b2du2ZVJjpjfibNIHbT/cegy/sBLoFwtHogVYUewANUAXIaMPyCLRArsKhfJ5wBtTminG/PAvuBdJ70Z/bXVPf8TVsR292zQ65xwvWTejROW6AZX6aqucUjlENAErBme1YHmOSpU6tr6doJ66dPzVAWIanmO/5mgjNEDeK7DDqQdB1xd03HT2Qs2TxY3kCK8aAb/0iM0HQiXjxZ9HIgYhbtvGEnDKW5ILSUydqH/KBhW4Pb0jZWnqN/YgbWDKeJxnDbYcUob5ZY5Lt5ZCMKuaGUvCJRrCtuugSMaqjowCGRempsDdJEt+cMaalhZ6gczklJB/IbdwENW9KeVFPoFNFzhxWUIS5ML9riVYhAtE6JE5jX0xiHNVIIPthb458cfA8daR0nYfYAUKogQArm0iBezOO+mPk5vCNWI+wwkyFCqNDXz/qxl1gAntuCJtSfq9OC3NkdhQlgYQ==";

fn base64(encoded: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("a valid built-in base64 constant")
}

/// Configuration for connecting to a Signal service instance.
///
/// This holds all the URLs, trust roots, and public parameters needed
/// to communicate with the Signal servers.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// The base URL of the Signal service REST API.
    pub service_url: String,

    /// CDN URLs keyed by CDN number (e.g., 0 => cdn.signal.org, 2 => cdn2.signal.org).
    pub cdn_urls: HashMap<u32, String>,

    /// The URL for the storage service (encrypted contacts/groups backup).
    pub storage_url: String,

    /// The URL for the Contact Discovery Service Integrated (CDSI).
    pub cdsi_url: String,

    /// The URL for Secure Value Recovery v2 (SVR2).
    pub svr2_url: String,

    /// DER-encoded trust roots for unidentified sender (sealed sender) certificates.
    pub unidentified_sender_trust_roots: Vec<Vec<u8>>,

    /// Serialized zkgroup server public params for Groups v2 operations.
    pub zkgroup_server_public_params: Vec<u8>,

    /// The measurement (MRENCLAVE, hex) of the CDSI enclave: attestation
    /// proves the service runs this code.
    pub cdsi_mrenclave: String,

    /// The measurements of the SVR2 enclaves, current first; an older one
    /// stays while data migrates from it.
    pub svr2_mrenclaves: Vec<String>,

    /// Certificate authorities (PEM) trusted next to Signal's own roots, for
    /// a self-hosted or test server. `None` for Signal's service: its hosts
    /// are checked against Signal's roots only, never the system's.
    pub extra_root_certificates: Option<String>,

    /// Network timeouts.
    pub timeouts: Timeouts,
}

/// Network timeouts. There is deliberately no limit on a whole request: a
/// large transfer on a slow link may take as long as it needs while data
/// keeps moving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Establishing a connection (TCP and TLS).
    pub connect: Duration,
    /// Silence: a request fails when no response, or no further response
    /// bytes, arrive for this long (Signal-Android's read timeout).
    pub idle: Duration,
    /// An upload fails when, after `idle` of grace, it has averaged less
    /// than this many bytes per second, response included.
    pub min_upload_bytes_per_second: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            min_upload_bytes_per_second: 16 * 1024,
        }
    }
}

impl Timeouts {
    /// How long an upload of `len` bytes may take, response included.
    pub fn upload_deadline(&self, len: u64) -> Duration {
        let rate = self.min_upload_bytes_per_second.max(1);
        self.idle + Duration::from_secs(len.div_ceil(rate))
    }
}

impl ServiceConfig {
    /// Create a configuration for the production Signal service.
    pub fn production() -> Self {
        let mut cdn_urls = HashMap::new();
        cdn_urls.insert(0, "https://cdn.signal.org".to_string());
        cdn_urls.insert(2, "https://cdn2.signal.org".to_string());
        cdn_urls.insert(3, "https://cdn3.signal.org".to_string());

        Self {
            service_url: "https://chat.signal.org".to_string(),
            cdn_urls,
            storage_url: "https://storage.signal.org".to_string(),
            cdsi_url: "https://cdsi.signal.org".to_string(),
            svr2_url: "https://svr2.signal.org".to_string(),
            // The server's keys for sealed-sender certificates: a certificate
            // is rejected unless it chains to one of these.
            unidentified_sender_trust_roots: vec![
                base64("BXu6QIKVz5MA8gstzfOgRQGqyLqOwNKHL6INkv3IHWMF"),
                base64("BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6"),
            ],
            zkgroup_server_public_params: base64(ZKGROUP_PARAMS_PRODUCTION),
            cdsi_mrenclave: "15637fa1e54fe655176d3df1a9f94b87c01ed377acaa570682dc5d72c95ef07b"
                .to_string(),
            svr2_mrenclaves: vec![
                // 2026Q3, then 2026Q2.
                "fdbbacdc0c043d0d53fe1440f62728de0386f45ab0a275bd8f99e03a02af355e".to_string(),
                "ced8217b26228e4b210c985786999d095c4958a94faf37b14acaf25c4cbb02a4".to_string(),
            ],
            extra_root_certificates: None,
            timeouts: Timeouts::default(),
        }
    }

    /// Create a configuration for Signal's staging service, which the
    /// official clients' staging builds use: accounts there are separate
    /// from production ones.
    pub fn staging() -> Self {
        let mut cdn_urls = HashMap::new();
        cdn_urls.insert(0, "https://cdn-staging.signal.org".to_string());
        cdn_urls.insert(2, "https://cdn2-staging.signal.org".to_string());
        cdn_urls.insert(3, "https://cdn3-staging.signal.org".to_string());

        Self {
            service_url: "https://chat.staging.signal.org".to_string(),
            cdn_urls,
            storage_url: "https://storage-staging.signal.org".to_string(),
            cdsi_url: "https://cdsi.staging.signal.org".to_string(),
            svr2_url: "https://svr2.staging.signal.org".to_string(),
            unidentified_sender_trust_roots: vec![
                base64("BbqY1DzohE4NUZoVF+L18oUPrK3kILllLEJh2UnPSsEx"),
                base64("BYhU6tPjqP46KGZEzRs1OL4U39V5dlPJ/X09ha4rErkm"),
            ],
            zkgroup_server_public_params: base64(ZKGROUP_PARAMS_STAGING),
            cdsi_mrenclave: "6d9b9649fa3a337754a98059c66d48ac77aaca5299d3b27d6ed1e646c7c81c0a"
                .to_string(),
            svr2_mrenclaves: vec![
                "0ff2d7d4efbe7cfc24ac069a16fba898928dbe6c40d500c8b6da55733c727d6e".to_string(),
            ],
            extra_root_certificates: None,
            timeouts: Timeouts::default(),
        }
    }

    /// Create a config from the given environment.
    pub fn from_env(env: ServiceEnvironment) -> Self {
        match env {
            ServiceEnvironment::Production => Self::production(),
            ServiceEnvironment::Staging => Self::staging(),
        }
    }

    /// Return the WebSocket URL derived from the service URL.
    ///
    /// Converts `https://` to `wss://` (and `http://`, as a local test
    /// server uses, to `ws://`) and appends the provisioning or message path.
    pub fn ws_url(&self, path: &str) -> String {
        let base = match self.service_url.strip_prefix("http://") {
            Some(rest) => format!("ws://{rest}"),
            None => self.service_url.replace("https://", "wss://"),
        };
        format!("{base}{path}")
    }

    /// Return the CDSI WebSocket URL for a given username.
    ///
    /// The CDSI endpoint is `wss://cdsi.signal.org/v1/{mrenclave}/discovery/{username}`.
    pub fn cdsi_ws_url(&self, username: &str) -> String {
        let base = self.cdsi_url.replace("https://", "wss://");
        format!("{base}/v1/{}/discovery/{username}", self.cdsi_mrenclave)
    }

    /// Return the SVR2 WebSocket URL for a given MREnclave.
    ///
    /// The SVR2 endpoint is `wss://svr2.signal.org/v1/{mrenclave}`.
    pub fn svr2_ws_url(&self, mrenclave: &str) -> String {
        let base = self.svr2_url.replace("https://", "wss://");
        format!("{base}/v1/{mrenclave}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_sender_trust_roots_are_public_keys() {
        for config in [ServiceConfig::production(), ServiceConfig::staging()] {
            assert_eq!(config.unidentified_sender_trust_roots.len(), 2);
            for root in &config.unidentified_sender_trust_roots {
                // A serialized Curve25519 public key: type byte 0x05 + 32 bytes.
                assert_eq!(root.len(), 33);
                assert_eq!(root[0], 0x05);
            }
        }
    }

    #[test]
    fn zkgroup_parameters_parse() {
        for config in [ServiceConfig::production(), ServiceConfig::staging()] {
            let params: zkgroup::ServerPublicParams =
                zkgroup::deserialize(&config.zkgroup_server_public_params).unwrap();
            let _ = params;
        }
    }

    #[test]
    fn enclave_measurements_are_32_bytes_of_hex() {
        for config in [ServiceConfig::production(), ServiceConfig::staging()] {
            assert!(!config.svr2_mrenclaves.is_empty());
            for m in std::iter::once(&config.cdsi_mrenclave).chain(&config.svr2_mrenclaves) {
                assert_eq!(m.len(), 64, "{m}");
                assert!(m.bytes().all(|b| b.is_ascii_hexdigit()), "{m}");
            }
        }
    }

    #[test]
    fn staging_is_not_production() {
        let (production, staging) = (ServiceConfig::production(), ServiceConfig::staging());
        assert_eq!(staging.service_url, "https://chat.staging.signal.org");
        assert_eq!(production.cdn_urls.len(), staging.cdn_urls.len());
        assert_ne!(
            production.zkgroup_server_public_params,
            staging.zkgroup_server_public_params
        );
        assert_ne!(
            production.unidentified_sender_trust_roots,
            staging.unidentified_sender_trust_roots
        );
        assert_ne!(production.cdsi_mrenclave, staging.cdsi_mrenclave);
    }

    #[test]
    fn production_config_has_expected_urls() {
        let config = ServiceConfig::production();
        assert_eq!(config.service_url, "https://chat.signal.org");
        assert!(config.cdn_urls.contains_key(&0));
        assert!(config.cdn_urls.contains_key(&2));
    }

    #[test]
    fn ws_url_converts_scheme() {
        let config = ServiceConfig::production();
        let ws = config.ws_url("/v1/websocket/");
        assert!(ws.starts_with("wss://"));
        assert!(ws.ends_with("/v1/websocket/"));
    }

    #[test]
    fn an_upload_deadline_grows_with_its_size() {
        let timeouts = Timeouts::default();
        assert_eq!(timeouts.upload_deadline(0), Duration::from_secs(30));
        // 100 MiB at 16 KiB a second: 6,400 seconds, plus the grace.
        assert_eq!(
            timeouts.upload_deadline(100 * 1024 * 1024),
            Duration::from_secs(30 + 6_400)
        );
        // A partial second rounds up; a zero rate does not divide by zero.
        let odd = Timeouts {
            min_upload_bytes_per_second: 0,
            ..timeouts
        };
        assert_eq!(odd.upload_deadline(1), Duration::from_secs(31));
    }

    #[test]
    fn ws_url_maps_plain_http_to_ws() {
        let config = ServiceConfig {
            service_url: "http://127.0.0.1:8080".into(),
            ..ServiceConfig::production()
        };
        assert_eq!(
            config.ws_url("/v1/websocket/"),
            "ws://127.0.0.1:8080/v1/websocket/"
        );
    }
}
