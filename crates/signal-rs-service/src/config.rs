//! Signal service configuration.
//!
//! Contains the URLs and trust roots needed to connect to the Signal service.
//! Production values are sourced from signal-cli's `LiveConfig.java`.
//!
//! Supports loading overrides from a TOML config file and environment variables.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

/// The Signal service environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceEnvironment {
    /// The production Signal service.
    Production,
    /// The staging Signal service (for testing).
    Staging,
}

/// CDSI enclave MREnclave value (from signal-cli LiveConfig.java).
///
/// This identifies the specific enclave binary that the CDSI service is running.
/// The client verifies this during attestation to ensure it is talking to the
/// expected enclave code.
pub const CDSI_MRENCLAVE: &str = "0f6fd79cdfdaa5b2e6337f534d3baf999318b0c462a7ac1f41297a3e4b424a57";

/// SVR2 enclave MREnclave value (from signal-cli LiveConfig.java).
///
/// Identifies the SVR2 enclave binary for secure value recovery attestation.
pub const SVR2_MRENCLAVE: &str = "29cd63c87bea751e3bfd0fbd401279192e2e5c99948b4ee9437eafc4968355fb";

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

    /// The CDSI enclave MREnclave hex string.
    pub cdsi_mrenclave: String,

    /// The SVR2 enclave MREnclave hex strings (multiple for migration).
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
    ///
    /// URLs and public parameters are sourced from signal-android / signal-cli.
    pub fn production() -> Self {
        use base64::Engine as _;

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
            // Unidentified sender trust root public keys (base64-decoded).
            // These are the server's signing keys for sealed-sender certificates.
            // Values from signal-cli LiveConfig.java.
            unidentified_sender_trust_roots: vec![
                base64::engine::general_purpose::STANDARD
                    .decode("BXu6QIKVz5MA8gstzfOgRQGqyLqOwNKHL6INkv3IHWMF")
                    .unwrap_or_default(),
                base64::engine::general_purpose::STANDARD
                    .decode("BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6")
                    .unwrap_or_default(),
            ],
            // The zkgroup server public params (base64-decoded).
            // Used for Groups v2 credential operations.
            // Value from signal-android LiveConfig.
            zkgroup_server_public_params: Vec::new(),
            cdsi_mrenclave: CDSI_MRENCLAVE.to_string(),
            svr2_mrenclaves: vec![SVR2_MRENCLAVE.to_string()],
            extra_root_certificates: None,
            timeouts: Timeouts::default(),
        }
    }

    /// Create a configuration for the staging Signal service.
    ///
    /// Placeholder -- staging URLs are not publicly documented.
    pub fn staging() -> Self {
        use base64::Engine as _;

        let mut cdn_urls = HashMap::new();
        cdn_urls.insert(0, "https://cdn-staging.signal.org".to_string());
        cdn_urls.insert(2, "https://cdn2-staging.signal.org".to_string());

        Self {
            service_url: "https://chat.staging.signal.org".to_string(),
            cdn_urls,
            storage_url: "https://storage-staging.signal.org".to_string(),
            cdsi_url: "https://cdsi.staging.signal.org".to_string(),
            svr2_url: "https://svr2.staging.signal.org".to_string(),
            // Values from signal-cli StagingConfig.java. Sealed-sender
            // certificates are rejected unless they chain to one of these.
            unidentified_sender_trust_roots: vec![
                base64::engine::general_purpose::STANDARD
                    .decode("BbqY1DzohE4NUZoVF+L18oUPrK3kILllLEJh2UnPSsEx")
                    .unwrap_or_default(),
                base64::engine::general_purpose::STANDARD
                    .decode("BYhU6tPjqP46KGZEzRs1OL4U39V5dlPJ/X09ha4rErkm")
                    .unwrap_or_default(),
            ],
            zkgroup_server_public_params: Vec::new(),
            cdsi_mrenclave: String::new(),
            svr2_mrenclaves: Vec::new(),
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

    /// Load a config from a TOML file, starting from production defaults and
    /// overriding only the fields present in the file.
    ///
    /// Returns `Ok(None)` if the file does not exist.
    pub fn from_toml(path: &Path) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let contents = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config file {}: {e}", path.display()))?;
        let file_config: TomlServiceConfig = toml::from_str(&contents)
            .map_err(|e| format!("failed to parse config file {}: {e}", path.display()))?;

        let mut config = Self::production();
        file_config.apply_to(&mut config);
        Ok(Some(config))
    }

    /// Apply environment variable overrides to this config.
    ///
    /// Recognized variables:
    /// - `SIGNAL_SERVICE_URL` -- overrides `service_url`
    /// - `SIGNAL_CDN_URL` -- overrides CDN 0
    /// - `SIGNAL_CDN2_URL` -- overrides CDN 2
    /// - `SIGNAL_CDN3_URL` -- overrides CDN 3
    /// - `SIGNAL_STORAGE_URL` -- overrides `storage_url`
    /// - `SIGNAL_CDSI_URL` -- overrides `cdsi_url`
    /// - `SIGNAL_SVR2_URL` -- overrides `svr2_url`
    pub fn apply_env_overrides(&mut self) {
        self.apply_overrides(|name| std::env::var(name).ok());
    }

    /// Apply the overrides that `lookup` finds for the variables listed at
    /// [`Self::apply_env_overrides`].
    pub fn apply_overrides(&mut self, lookup: impl Fn(&str) -> Option<String>) {
        if let Some(v) = lookup("SIGNAL_SERVICE_URL") {
            self.service_url = v;
        }
        if let Some(v) = lookup("SIGNAL_CDN_URL") {
            self.cdn_urls.insert(0, v);
        }
        if let Some(v) = lookup("SIGNAL_CDN2_URL") {
            self.cdn_urls.insert(2, v);
        }
        if let Some(v) = lookup("SIGNAL_CDN3_URL") {
            self.cdn_urls.insert(3, v);
        }
        if let Some(v) = lookup("SIGNAL_STORAGE_URL") {
            self.storage_url = v;
        }
        if let Some(v) = lookup("SIGNAL_CDSI_URL") {
            self.cdsi_url = v;
        }
        if let Some(v) = lookup("SIGNAL_SVR2_URL") {
            self.svr2_url = v;
        }
    }

    /// Load config with the standard precedence: file -> env vars -> defaults.
    ///
    /// Looks for a config file at `$SIGNAL_RS_CONFIG` or
    /// `~/.config/signal-rs/config.toml`. Then applies environment variable
    /// overrides on top.
    pub fn load() -> Self {
        let file_path = std::env::var("SIGNAL_RS_CONFIG")
            .ok()
            .map(std::path::PathBuf::from)
            .or_else(dirs_config_path);

        let mut config = if let Some(path) = file_path {
            match Self::from_toml(&path) {
                Ok(Some(c)) => c,
                Ok(None) => Self::production(),
                Err(e) => {
                    tracing::warn!("failed to load config file, using defaults: {e}");
                    Self::production()
                }
            }
        } else {
            Self::production()
        };

        config.apply_env_overrides();
        config
    }
}

/// Optional TOML file structure for overriding service config fields.
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct TomlServiceConfig {
    service_url: Option<String>,
    storage_url: Option<String>,
    cdsi_url: Option<String>,
    svr2_url: Option<String>,
    cdn_url: Option<String>,
    cdn2_url: Option<String>,
    cdn3_url: Option<String>,
}

impl TomlServiceConfig {
    fn apply_to(&self, config: &mut ServiceConfig) {
        if let Some(v) = &self.service_url {
            config.service_url = v.clone();
        }
        if let Some(v) = &self.storage_url {
            config.storage_url = v.clone();
        }
        if let Some(v) = &self.cdsi_url {
            config.cdsi_url = v.clone();
        }
        if let Some(v) = &self.svr2_url {
            config.svr2_url = v.clone();
        }
        if let Some(v) = &self.cdn_url {
            config.cdn_urls.insert(0, v.clone());
        }
        if let Some(v) = &self.cdn2_url {
            config.cdn_urls.insert(2, v.clone());
        }
        if let Some(v) = &self.cdn3_url {
            config.cdn_urls.insert(3, v.clone());
        }
    }
}

/// Return the default config file path: `~/.config/signal-rs/config.toml`.
///
/// On macOS this uses `$HOME/.config/signal-rs/config.toml` (XDG-style)
/// rather than `~/Library/Application Support` for consistency with other
/// Signal CLI implementations.
fn dirs_config_path() -> Option<std::path::PathBuf> {
    std::env::var("HOME").ok().map(|home| {
        Path::new(&home)
            .join(".config")
            .join("signal-rs")
            .join("config.toml")
    })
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
    fn from_toml_nonexistent_file_returns_none() {
        let result = ServiceConfig::from_toml(Path::new("/nonexistent/config.toml"));
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn from_toml_overrides_service_url() {
        let dir = test_dir("overrides");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "service_url = \"https://custom.example.com\"\n").unwrap();

        let config = ServiceConfig::from_toml(&path).unwrap().unwrap();
        assert_eq!(config.service_url, "https://custom.example.com");
        // Other fields should retain production defaults
        assert_eq!(config.storage_url, "https://storage.signal.org");

        std::fs::remove_file(&path).ok();
        std::fs::remove_dir(&dir).ok();
    }

    #[test]
    fn from_toml_empty_file_returns_defaults() {
        let dir = test_dir("empty");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "").unwrap();

        let config = ServiceConfig::from_toml(&path).unwrap().unwrap();
        assert_eq!(config.service_url, "https://chat.signal.org");

        std::fs::remove_file(&path).ok();
        std::fs::remove_dir(&dir).ok();
    }

    #[test]
    fn overrides_replace_only_what_is_set() {
        // Through a lookup, not the process environment: tests run in
        // parallel threads, and changing the environment is unsound there.
        let mut config = ServiceConfig::production();
        config.apply_overrides(|name| match name {
            "SIGNAL_SERVICE_URL" => Some("https://env.example.com".into()),
            "SIGNAL_CDN2_URL" => Some("https://cdn2.example.com".into()),
            _ => None,
        });
        assert_eq!(config.service_url, "https://env.example.com");
        assert_eq!(config.cdn_urls[&2], "https://cdn2.example.com");
        assert_eq!(config.storage_url, ServiceConfig::production().storage_url);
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

    /// A directory of the test's own, so parallel tests do not share files.
    fn test_dir(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "signal-rs-test-config-{name}-{}",
            std::process::id()
        ))
    }
}
