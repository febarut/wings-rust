//! Egg configuration file parsers (file/regex, YAML, JSON, INI, Properties, XML).

mod formats;
mod helpers;

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tracing::warn;

/// Maximum single line size buffered by the `file` parser (64 MiB).
pub const MAX_TEXT_SCAN_TOKEN_SIZE: usize = 64 * 1024 * 1024;

/// Maximum configuration file size we will read or write (64 MiB).
pub const MAX_CONFIG_FILE_SIZE: usize = 64 * 1024 * 1024;

/// Maximum XML element nesting depth allowed during rewriting.
pub const MAX_XML_DEPTH: usize = 512;

#[derive(Debug, Error)]
pub enum ParserError {
    #[error("parser: refusing to parse/write configuration file {file:?}: size {size} exceeds limit of {limit} bytes")]
    SizeLimitExceeded {
        file: String,
        size: usize,
        limit: usize,
    },

    #[error("parser: refusing to parse configuration file {file:?}: element nesting depth exceeds limit of {limit}")]
    XmlDepthExceeded { file: String, limit: usize },

    #[error("parser: invalid path: {0}")]
    InvalidPath(String),

    #[error("parser: key path not found")]
    NotFound,

    #[error("parser: {0}")]
    Parse(String),

    #[error("parser: {0}")]
    Serialize(String),

    #[error("parser: I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParserType {
    File,
    #[serde(alias = "yml")]
    Yaml,
    Json,
    Ini,
    Properties,
    Xml,
}

impl std::fmt::Display for ParserType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::File => "file",
            Self::Yaml => "yaml",
            Self::Json => "json",
            Self::Ini => "ini",
            Self::Properties => "properties",
            Self::Xml => "xml",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceValueType {
    String,
    Number,
    Boolean,
    Null,
    Other,
}

/// Represents a scalar replacement value from the Panel configuration JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ReplaceValue {
    raw: Value,
}

impl ReplaceValue {
    pub fn from_value(raw: Value) -> Self {
        Self { raw }
    }

    pub fn value_type(&self) -> ReplaceValueType {
        match &self.raw {
            Value::String(_) => ReplaceValueType::String,
            Value::Number(_) => ReplaceValueType::Number,
            Value::Bool(_) => ReplaceValueType::Boolean,
            Value::Null => ReplaceValueType::Null,
            _ => ReplaceValueType::Other,
        }
    }

    /// String representation matching Go's `ReplaceValue.String()`.
    pub fn as_str_value(&self) -> String {
        match &self.raw {
            Value::String(s) => s.clone(),
            Value::Null => "<nil>".to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            _ => "<invalid>".to_string(),
        }
    }

    /// Byte representation matching Go's `ReplaceValue.Bytes()`.
    pub fn as_bytes(&self) -> Vec<u8> {
        self.as_str_value().into_bytes()
    }
}

impl<'de> Deserialize<'de> for ReplaceValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Value::deserialize(deserializer)?;
        Ok(Self { raw })
    }
}

fn value_to_scalar_string(val: &Value, field: &str) -> Result<String, String> {
    match val {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Null => Ok(String::new()),
        _ => Err(format!("parser: {field} must be a string, number, or boolean")),
    }
}

/// Defines a single find/replace rule for a server configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigurationFileReplacement {
    #[serde(rename = "match")]
    pub match_key: String,
    #[serde(default)]
    pub if_value: String,
    pub replace_with: ReplaceValue,
}

impl<'de> Deserialize<'de> for ConfigurationFileReplacement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut map = serde_json::Map::deserialize(deserializer)?;

        let match_val = map
            .remove("match")
            .ok_or_else(|| de::Error::missing_field("match"))?;
        let match_key = value_to_scalar_string(&match_val, "match").map_err(de::Error::custom)?;

        let if_value = match map.remove("if_value") {
            Some(v) => value_to_scalar_string(&v, "if_value").map_err(de::Error::custom)?,
            None => String::new(),
        };

        let rw_val = map
            .remove("replace_with")
            .or_else(|| map.remove("value"))
            .ok_or_else(|| de::Error::missing_field("replace_with"))?;

        Ok(Self {
            match_key,
            if_value,
            replace_with: ReplaceValue::from_value(rw_val),
        })
    }
}

/// Daemon configuration subset exposed to `{{config.*}}` template placeholders.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TemplatableConfig {
    #[serde(default)]
    pub docker: TemplatableDockerConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TemplatableDockerConfig {
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub network: TemplatableNetworkConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TemplatableNetworkConfig {
    #[serde(default)]
    pub interface: String,
}

impl TemplatableConfig {
    pub fn with_docker_interface(interface: impl Into<String>) -> Self {
        let iface = interface.into();
        Self {
            docker: TemplatableDockerConfig {
                interface: iface.clone(),
                network: TemplatableNetworkConfig { interface: iface },
            },
        }
    }
}

impl From<&crate::config::Configuration> for TemplatableConfig {
    fn from(c: &crate::config::Configuration) -> Self {
        Self::with_docker_interface(&c.docker.network.interface)
    }
}

/// Defines a configuration file for server startup.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigurationFile {
    #[serde(rename = "file")]
    pub file_name: String,
    pub parser: ParserType,
    pub replace: Vec<ConfigurationFileReplacement>,

    #[serde(skip)]
    configuration: Value,
}

impl<'de> Deserialize<'de> for ConfigurationFile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ConfigFileVisitor;

        impl<'de> Visitor<'de> for ConfigFileVisitor {
            type Value = ConfigurationFile;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a configuration file object with file, parser, and replace")
            }

            fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut file_name: Option<String> = None;
                let mut parser: Option<ParserType> = None;
                let mut replace_raw: Option<Value> = None;

                while let Some(key) = access.next_key::<String>()? {
                    match key.as_str() {
                        "file" => file_name = Some(access.next_value()?),
                        "parser" => parser = Some(access.next_value()?),
                        "replace" => replace_raw = Some(access.next_value()?),
                        _ => {
                            let _: de::IgnoredAny = access.next_value()?;
                        }
                    }
                }

                let file_name = file_name.ok_or_else(|| {
                    de::Error::custom(r#"parser: configuration file is missing the "file" field"#)
                })?;
                let parser = parser.ok_or_else(|| {
                    de::Error::custom(r#"parser: configuration file is missing the "parser" field"#)
                })?;
                let replace_val = replace_raw.ok_or_else(|| {
                    de::Error::custom(r#"parser: configuration file is missing the "replace" field"#)
                })?;

                let replace = match serde_json::from_value::<Vec<ConfigurationFileReplacement>>(replace_val) {
                    Ok(r) => r,
                    Err(err) => {
                        warn!(file = %file_name, error = %err, "failed to unmarshal configuration file replacement");
                        Vec::new()
                    }
                };

                Ok(ConfigurationFile {
                    file_name,
                    parser,
                    replace,
                    configuration: Value::Object(serde_json::Map::new()),
                })
            }
        }

        deserializer.deserialize_map(ConfigFileVisitor)
    }
}

impl ConfigurationFile {
    /// Set the daemon configuration JSON used for `{{config.*}}` lookups.
    pub fn set_configuration(&mut self, config: &TemplatableConfig) {
        self.configuration =
            serde_json::to_value(config).unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
    }

    /// Set raw JSON configuration value directly (useful for tests or custom configs).
    pub fn set_configuration_value(&mut self, config: Value) {
        self.configuration = config;
    }

    /// Parse `input` bytes according to `self.parser` and return the rewritten bytes.
    pub fn parse_bytes(&self, input: &[u8]) -> Result<Vec<u8>, ParserError> {
        if input.len() > MAX_CONFIG_FILE_SIZE {
            return Err(ParserError::SizeLimitExceeded {
                file: self.file_name.clone(),
                size: input.len(),
                limit: MAX_CONFIG_FILE_SIZE,
            });
        }

        match self.parser {
            ParserType::Properties => formats::parse_properties_bytes(self, input, &self.configuration),
            ParserType::File => formats::parse_text_bytes(self, input),
            ParserType::Yaml => formats::parse_yaml_bytes(self, input, &self.configuration),
            ParserType::Json => formats::parse_json_bytes(self, input, &self.configuration),
            ParserType::Ini => formats::parse_ini_bytes(self, input, &self.configuration),
            ParserType::Xml => formats::parse_xml_bytes(self, input, &self.configuration),
        }
    }

    /// Read a configuration file from disk, apply replacements, and rewrite it in place.
    /// For `ParserType::File`, missing files are skipped cleanly (matching Go Wings).
    /// For structured parsers (`yaml`, `json`, `ini`, `properties`, `xml`), missing parent
    /// directories and files are created automatically.
    pub fn parse_file(&mut self, path: impl AsRef<Path>, config: &TemplatableConfig) -> Result<(), ParserError> {
        self.set_configuration(config);
        let path = path.as_ref();

        if self.parser == ParserType::File && !path.exists() {
            return Ok(());
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(self.parser != ParserType::File)
            .open(path)?;
        let meta = file.metadata()?;
        let size = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if size > MAX_CONFIG_FILE_SIZE {
            return Err(ParserError::SizeLimitExceeded {
                file: self.file_name.clone(),
                size,
                limit: MAX_CONFIG_FILE_SIZE,
            });
        }

        let mut buf = Vec::with_capacity(size.min(64 * 1024));
        Read::by_ref(&mut file)
            .take((MAX_CONFIG_FILE_SIZE + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_CONFIG_FILE_SIZE {
            return Err(ParserError::SizeLimitExceeded {
                file: self.file_name.clone(),
                size: buf.len(),
                limit: MAX_CONFIG_FILE_SIZE,
            });
        }

        let rewritten = self.parse_bytes(&buf)?;
        if rewritten.len() > MAX_CONFIG_FILE_SIZE {
            return Err(ParserError::SizeLimitExceeded {
                file: self.file_name.clone(),
                size: rewritten.len(),
                limit: MAX_CONFIG_FILE_SIZE,
            });
        }

        file.seek(SeekFrom::Start(0))?;
        file.set_len(0)?;
        file.write_all(&rewritten)?;
        file.flush()?;
        Ok(())
    }

    /// Safely parse and rewrite this configuration file inside a sandboxed `Filesystem`,
    /// creating missing files/directories for structured parsers, skipping missing `file`
    /// parser targets, enforcing disk quotas (leaving the original file unchanged if over
    /// quota), and applying server user ownership (`lchown`).
    pub fn parse_and_write_with_fs(
        &mut self,
        fs: &crate::server::filesystem::Filesystem,
        config: &TemplatableConfig,
    ) -> Result<(), ParserError> {
        self.set_configuration(config);

        if self.parser == ParserType::File {
            match fs.lstat_file(&self.file_name) {
                Ok(_) => {}
                Err(e) if e.code == crate::server::errors::FilesystemErrorCode::NotExist => {
                    return Ok(());
                }
                Err(e) => return Err(ParserError::Parse(e.to_string())),
            }
        }

        let mut file = fs
            .touch_file(&self.file_name)
            .map_err(|e| ParserError::Parse(e.to_string()))?;
        let meta = file.metadata()?;
        let size = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if size > MAX_CONFIG_FILE_SIZE {
            return Err(ParserError::SizeLimitExceeded {
                file: self.file_name.clone(),
                size,
                limit: MAX_CONFIG_FILE_SIZE,
            });
        }

        let mut buf = Vec::with_capacity(size.min(64 * 1024));
        Read::by_ref(&mut file)
            .take((MAX_CONFIG_FILE_SIZE + 1) as u64)
            .read_to_end(&mut buf)?;
        drop(file);
        if buf.len() > MAX_CONFIG_FILE_SIZE {
            return Err(ParserError::SizeLimitExceeded {
                file: self.file_name.clone(),
                size: buf.len(),
                limit: MAX_CONFIG_FILE_SIZE,
            });
        }

        let rewritten = self.parse_bytes(&buf)?;
        if rewritten.len() > MAX_CONFIG_FILE_SIZE {
            return Err(ParserError::SizeLimitExceeded {
                file: self.file_name.clone(),
                size: rewritten.len(),
                limit: MAX_CONFIG_FILE_SIZE,
            });
        }

        fs.rewrite_file_for_config(&self.file_name, &rewritten)
            .map_err(|e| ParserError::Parse(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helpers::{lookup_configuration_value, set_at_pathway};
    use std::time::Instant;
    use tempfile::TempDir;

    fn replacement(raw: &str) -> ConfigurationFileReplacement {
        serde_json::from_str(raw).unwrap_or_else(|e| panic!("unmarshal {raw}: {e}"))
    }

    // --- Ported from helpers_test.go ---

    #[test]
    fn test_set_at_pathway() {
        struct Case {
            name: &'static str,
            document: &'static str,
            replacement: &'static str,
            value: &'static str,
            path: &'static str,
            want: &'static str,
        }

        let cases = [
            Case {
                name: "no if_value replaces",
                document: r#"{"server":{"port":25565}}"#,
                replacement: r#"{"match":"server.port","replace_with":"25566"}"#,
                value: "25566",
                path: "server.port",
                want: "25566",
            },
            Case {
                name: "if_value matches the key's value",
                document: r#"{"listeners":{"host":"0.0.0.0:25577","motd":"hi"}}"#,
                replacement: r#"{"match":"listeners.host","if_value":"0.0.0.0:25577","replace_with":"0.0.0.0:30000"}"#,
                value: "0.0.0.0:30000",
                path: "listeners.host",
                want: r#""0.0.0.0:30000""#,
            },
            Case {
                name: "if_value does not match",
                document: r#"{"listeners":{"host":"127.0.0.1:25577"}}"#,
                replacement: r#"{"match":"listeners.host","if_value":"0.0.0.0:25577","replace_with":"0.0.0.0:30000"}"#,
                value: "0.0.0.0:30000",
                path: "listeners.host",
                want: r#""127.0.0.1:25577""#,
            },
            Case {
                name: "numeric if_value matches a numeric value",
                document: r#"{"server":{"port":25565}}"#,
                replacement: r#"{"match":"server.port","if_value":25565,"replace_with":"30000"}"#,
                value: "30000",
                path: "server.port",
                want: "30000",
            },
            Case {
                name: "regex if_value rewrites an existing value",
                document: r#"{"servers":{"lobby":{"address":"localhost:25565"}}}"#,
                replacement: r#"{"match":"servers.lobby.address","if_value":"regex:^(127\\.0\\.0\\.1|localhost)(:\\d{1,5})?$","replace_with":"10.0.0.5$2"}"#,
                value: "10.0.0.5$2",
                path: "servers.lobby.address",
                want: r#""10.0.0.5:25565""#,
            },
            Case {
                name: "regex if_value leaves a non-matching value",
                document: r#"{"servers":{"lobby":{"address":"play.example.com:25565"}}}"#,
                replacement: r#"{"match":"servers.lobby.address","if_value":"regex:^(127\\.0\\.0\\.1|localhost)(:\\d{1,5})?$","replace_with":"10.0.0.5$2"}"#,
                value: "10.0.0.5$2",
                path: "servers.lobby.address",
                want: r#""play.example.com:25565""#,
            },
        ];

        for tc in cases {
            let mut doc: Value = serde_json::from_str(tc.document).expect("valid json");
            let cfr = replacement(tc.replacement);
            set_at_pathway(&mut doc, &cfr.match_key, &cfr, tc.value)
                .unwrap_or_else(|e| panic!("{}: set_at_pathway failed: {e}", tc.name));

            let mut cur = &doc;
            for seg in tc.path.split('.') {
                cur = cur.get(seg).unwrap_or_else(|| panic!("{}: missing {seg}", tc.name));
            }
            assert_eq!(cur.to_string(), tc.want, "case {}", tc.name);
        }
    }

    #[test]
    fn test_set_at_pathway_regex_on_missing_key() {
        let mut doc: Value = serde_json::from_str(r#"{"servers":{}}"#).unwrap();
        let cfr = replacement(
            r#"{"match":"servers.lobby.address","if_value":"regex:^localhost","replace_with":"10.0.0.5"}"#,
        );
        let err = set_at_pathway(&mut doc, &cfr.match_key, &cfr, "10.0.0.5").unwrap_err();
        assert!(matches!(err, ParserError::NotFound));
        assert!(doc["servers"].get("lobby").is_none());
    }

    #[test]
    fn test_replacement_accepts_numeric_keys() {
        let cfr = replacement(
            r#"{"match":25565,"if_value":true,"replace_with":"{{server.build.default.port}}"}"#,
        );
        assert_eq!(cfr.match_key, "25565");
        assert_eq!(cfr.if_value, "true");
        assert_eq!(cfr.replace_with.value_type(), ReplaceValueType::String);
    }

    #[test]
    fn test_configuration_file_keeps_replacements_with_numeric_match() {
        let raw = r#"{"file":"server.properties","parser":"properties","replace":[{"match":25565,"replace_with":"a"},{"match":"motd","replace_with":"b"}]}"#;
        let cf: ConfigurationFile = serde_json::from_str(raw).unwrap();
        assert_eq!(cf.replace.len(), 2);
    }

    // --- Ported from parser_fields_test.go ---

    #[test]
    fn test_present_configuration_key_substitutes() {
        let mut cf: ConfigurationFile =
            serde_json::from_str(r#"{"file":"f","parser":"file","replace":[]}"#).unwrap();
        cf.set_configuration_value(serde_json::json!({"docker": {"interface": "eth0"}}));
        let cfr = replacement(r#"{"match":"bind-address","replace_with":"{{config.docker.interface}}"}"#);
        let got = lookup_configuration_value(&cfr, &cf.configuration, &cf.file_name);
        assert_eq!(got, "eth0");
    }

    #[test]
    fn test_missing_configuration_key_keeps_placeholder() {
        let mut cf: ConfigurationFile =
            serde_json::from_str(r#"{"file":"f","parser":"file","replace":[]}"#).unwrap();
        cf.set_configuration_value(serde_json::json!({"docker": {"interface": "eth0"}}));
        let cfr = replacement(r#"{"match":"bind-address","replace_with":"{{config.docker.missing}}"}"#);
        let got = lookup_configuration_value(&cfr, &cf.configuration, &cf.file_name);
        assert_eq!(got, "{{config.docker.missing}}");
    }

    #[test]
    fn test_configuration_file_without_required_keys_returns_error() {
        for raw in [
            r#"{"file":"server.properties","replace":[]}"#,
            r#"{"parser":"file","replace":[]}"#,
            r#"{"file":"a","parser":"file"}"#,
        ] {
            let res: Result<ConfigurationFile, _> = serde_json::from_str(raw);
            assert!(res.is_err(), "expected error for {raw}");
        }
    }

    // --- Ported from parser_properties_test.go ---

    fn parse_properties_helper(content: &str, replace_json: &str) -> String {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("server.properties");
        std::fs::write(&path, content).unwrap();

        let raw = format!(
            r#"{{"file":"server.properties","parser":"properties","replace":{replace_json}}}"#
        );
        let mut cf: ConfigurationFile = serde_json::from_str(&raw).unwrap();
        cf.parse_file(&path, &TemplatableConfig::default()).unwrap();
        std::fs::read_to_string(&path).unwrap()
    }

    #[test]
    fn test_properties_reference_in_file_is_not_expanded() {
        let got = parse_properties_helper(
            "motd=${WINGS_PROPERTIES_CANARY}\nlevel-name=${level-seed}\nlevel-seed=1\n",
            "[]",
        );
        assert!(got.contains("motd=${WINGS_PROPERTIES_CANARY}\n"));
        assert!(got.contains("level-name=${level-seed}\n"));
    }

    #[test]
    fn test_properties_reference_in_replacement_is_not_expanded() {
        let got = parse_properties_helper(
            "motd=hello\n",
            r#"[{"match":"motd","replace_with":"${WINGS_PROPERTIES_CANARY}"}]"#,
        );
        assert!(got.contains("motd=${WINGS_PROPERTIES_CANARY}\n"));
    }

    #[test]
    fn test_properties_malformed_reference_is_kept() {
        let got = parse_properties_helper(
            "a=${b}\nb=${a}\nc=${unclosed\n",
            r#"[{"match":"server-port","replace_with":"25565"}]"#,
        );
        assert!(got.contains("a=${b}\n"));
        assert!(got.contains("b=${a}\n"));
        assert!(got.contains("c=${unclosed\n"));
        assert!(got.contains("server-port=25565\n"));
    }

    #[test]
    fn test_properties_utf8_is_escaped_and_header_comments_kept() {
        let got = parse_properties_helper(
            "#Minecraft server properties\n#Thu Jan 01\nmotd=old\n",
            r#"[{"match":"motd","replace_with":"§Foo"}]"#,
        );
        assert!(got.starts_with("#Minecraft server properties\n#Thu Jan 01\n"));
        assert!(got.contains(r"motd=\u00a7Foo"));
    }

    // --- Ported from parser_xml_test.go ---

    #[test]
    fn test_nested_xml_over_depth_limit_is_not_rewritten() {
        const DEPTH: usize = 10000;
        let content = format!("{}{}", "<a>".repeat(DEPTH), "</a>".repeat(DEPTH));
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.xml");
        std::fs::write(&path, &content).unwrap();

        let mut cf: ConfigurationFile = serde_json::from_str(
            r#"{"file":"config.xml","parser":"xml","replace":[{"match":"a","replace_with":"value"}]}"#,
        )
        .unwrap();

        let start = Instant::now();
        let err = cf.parse_file(&path, &TemplatableConfig::default()).unwrap_err();
        assert!(matches!(err, ParserError::XmlDepthExceeded { .. }));
        assert!(start.elapsed().as_secs() < 5);

        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(after, content);
    }

    #[test]
    fn test_invalid_xml_match_path_returns_error() {
        for bad_match in ["a.b[", "a.b[]"] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("config.xml");
            std::fs::write(&path, "<a/>").unwrap();

            let raw = serde_json::json!({
                "file": "config.xml",
                "parser": "xml",
                "replace": [{"match": bad_match, "replace_with": "value"}]
            });
            let mut cf: ConfigurationFile = serde_json::from_value(raw).unwrap();
            let res = cf.parse_file(&path, &TemplatableConfig::default());
            assert!(res.is_err(), "expected error for match={bad_match}");
        }
    }

    // --- Additional format coverage tests ---

    #[test]
    fn test_xml_creates_elements_and_attributes() {
        let mut cf: ConfigurationFile = serde_json::from_str(
            r#"{"file":"config.xml","parser":"xml","replace":[
                {"match":"Root.Property","replace_with":"[value='testing']"},
                {"match":"Root.Nested.Item","replace_with":"hello"}
            ]}"#,
        )
        .unwrap();
        cf.set_configuration(&TemplatableConfig::default());

        let out = String::from_utf8(cf.parse_bytes(b"").unwrap()).unwrap();
        assert!(out.contains(r#"<Property value="testing"/>"#));
        assert!(out.contains("<Item>hello</Item>"));
    }

    #[test]
    fn test_file_text_parser_replaces_prefix_lines() {
        let cf: ConfigurationFile = serde_json::from_str(
            r#"{"file":"server.cfg","parser":"file","replace":[
                {"match":"port=","replace_with":"port=25565"}
            ]}"#,
        )
        .unwrap();
        let out = String::from_utf8(cf.parse_bytes(b"name=test\nport=1234\nother=ok\n").unwrap()).unwrap();
        assert_eq!(out, "name=test\nport=25565\nother=ok\n");
    }

    #[test]
    fn test_json_parser_wildcards_and_arrays() {
        let mut cf: ConfigurationFile = serde_json::from_str(
            r#"{"file":"config.json","parser":"json","replace":[
                {"match":"listeners.*.host","replace_with":"{{config.docker.interface}}:25565"},
                {"match":"items[0].enabled","replace_with":true}
            ]}"#,
        )
        .unwrap();
        cf.set_configuration(&TemplatableConfig::with_docker_interface("172.18.0.1"));

        let input = br#"{"listeners":[{"host":"0.0.0.0:25577"},{"host":"127.0.0.1:25577"}],"items":[{"enabled":false}]}"#;
        let out = cf.parse_bytes(input).unwrap();
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["listeners"][0]["host"], "172.18.0.1:25565");
        assert_eq!(parsed["listeners"][1]["host"], "172.18.0.1:25565");
        assert_eq!(parsed["items"][0]["enabled"], true);
    }

    #[test]
    fn test_yaml_parser_yml_alias_and_replacement() {
        let mut cf: ConfigurationFile = serde_json::from_str(
            r#"{"file":"config.yml","parser":"yml","replace":[
                {"match":"listeners.*.host","replace_with":"0.0.0.0:25577"}
            ]}"#,
        )
        .unwrap();
        cf.set_configuration(&TemplatableConfig::default());

        let input = b"listeners:\n- host: 127.0.0.1:25565\n  motd: hi\n";
        let out = cf.parse_bytes(input).unwrap();
        let parsed: Value = serde_yaml::from_slice(&out).unwrap();
        assert_eq!(parsed["listeners"][0]["host"], "0.0.0.0:25577");
        assert_eq!(parsed["listeners"][0]["motd"], "hi");
    }

    #[test]
    fn test_ini_parser_sections_and_brackets() {
        let mut cf: ConfigurationFile = serde_json::from_str(
            r#"{"file":"Game.ini","parser":"ini","replace":[
                {"match":"[/Script/Engine.GameSession].MaxPlayers","replace_with":32},
                {"match":"Port","replace_with":7777}
            ]}"#,
        )
        .unwrap();
        cf.set_configuration(&TemplatableConfig::default());

        let input = b"Port=1111\n[/Script/Engine.GameSession]\nMaxPlayers=10\n";
        let out = String::from_utf8(cf.parse_bytes(input).unwrap()).unwrap();
        assert!(out.contains("Port=7777"));
        assert!(out.contains("[/Script/Engine.GameSession]"));
        assert!(!out.contains("[["), "must not create double-bracketed section: {out}");
        assert!(out.contains("MaxPlayers=32"));
        assert!(!out.contains("MaxPlayers=10"), "original MaxPlayers=10 should be replaced: {out}");
    }

    #[test]
    fn test_legacy_value_key_fallback() {
        let cfr = replacement(r#"{"match":"motd","value":"legacy"}"#);
        assert_eq!(cfr.replace_with.as_str_value(), "legacy");
    }

    #[test]
    fn test_xml_predicates_and_preserves_comments_cdata_pi_decl() {
        let input = br#"<?xml version="1.0" encoding="ISO-8859-1" standalone="yes"?>
<!-- top comment -->
<?custom-pi data="1"?>
<ServerSettings>
  <!-- port comment -->
  <Property name="ServerPort" value="26900"/>
  <Property name="ServerName" value="Old"/>
  <Items>
    <Item>first</Item>
    <Item>second</Item>
  </Items>
  <Raw><![CDATA[keep <raw> & text]]></Raw>
</ServerSettings>"#;

        let mut cf: ConfigurationFile = serde_json::from_str(
            r#"{"file":"serverconfig.xml","parser":"xml","replace":[
                {"match":"ServerSettings.Property[@name='ServerPort']","replace_with":"[value='27015']"},
                {"match":"ServerSettings.Items.Item[0]","replace_with":"first-updated"},
                {"match":"ServerSettings.Items.Item[1]","replace_with":"second-updated"}
            ]}"#,
        )
        .unwrap();
        cf.set_configuration(&TemplatableConfig::default());

        let out = String::from_utf8(cf.parse_bytes(input).unwrap()).unwrap();
        assert!(out.contains(r#"encoding="ISO-8859-1""#), "decl encoding lost: {out}");
        assert!(out.contains(r#"standalone="yes""#), "decl standalone lost: {out}");
        assert!(out.contains("<!-- top comment -->"), "top comment lost: {out}");
        assert!(out.contains("<!-- port comment -->"), "inner comment lost: {out}");
        assert!(out.contains(r#"<?custom-pi data="1"?>"#), "PI lost: {out}");
        assert!(out.contains("<![CDATA[keep <raw> & text]]>"), "CDATA lost: {out}");
        assert!(out.contains(r#"<Property name="ServerPort" value="27015"/>"#), "attr predicate failed: {out}");
        assert!(!out.contains("26900"), "old port still present: {out}");
        assert!(out.contains("<Item>first-updated</Item>"), "index[0] failed: {out}");
        assert!(out.contains("<Item>second-updated</Item>"), "index[1] failed: {out}");
    }

    #[test]
    fn test_properties_idempotent_no_double_escaping_and_continuations() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("server.properties");
        std::fs::write(
            &path,
            "#Header\nmotd=\\u00a7Foo\npath=C:\\\\dir\\\\file\nmulti=hello \\\n   world\nspacekey spaceval\n",
        )
        .unwrap();

        let raw = r#"{"file":"server.properties","parser":"properties","replace":[{"match":"server-port","replace_with":"25565"}]}"#;
        let mut cf: ConfigurationFile = serde_json::from_str(raw).unwrap();
        // Run twice to ensure zero double-escaping across boots
        cf.parse_file(&path, &TemplatableConfig::default()).unwrap();
        let after_first = std::fs::read_to_string(&path).unwrap();
        cf.parse_file(&path, &TemplatableConfig::default()).unwrap();
        let after_second = std::fs::read_to_string(&path).unwrap();

        assert_eq!(after_first, after_second, "properties rewrite must be idempotent");
        assert!(after_second.contains(r"motd=\u00a7Foo"), "unexpected motd: {after_second}");
        assert!(after_second.contains(r"path=C:\\dir\\file"), "unexpected path: {after_second}");
        assert!(after_second.contains("multi=hello world\n"), "continuation failed: {after_second}");
        assert!(after_second.contains("spacekey=spaceval\n"), "space separator failed: {after_second}");
        assert!(after_second.contains("server-port=25565\n"));
    }

    #[test]
    fn test_properties_control_char_escaped_as_hex() {
        let got = parse_properties_helper(
            "motd=old\n",
            r#"[{"match":"motd","replace_with":"a\u0001b"}]"#,
        );
        assert!(got.contains(r"motd=a\x01b"), "expected \\x01 escape, got: {got}");
    }

    #[test]
    fn test_yaml_non_string_mapping_keys() {
        let mut cf: ConfigurationFile = serde_json::from_str(
            r#"{"file":"config.yml","parser":"yaml","replace":[
                {"match":"ports.25565","replace_with":"updated"},
                {"match":"flags.true","replace_with":"yes"}
            ]}"#,
        )
        .unwrap();
        cf.set_configuration(&TemplatableConfig::default());

        let input = b"ports:\n  25565: original\nflags:\n  true: no\n";
        let out = cf.parse_bytes(input).unwrap();
        let parsed: Value = serde_yaml::from_slice(&out).unwrap();
        assert_eq!(parsed["ports"]["25565"], "updated");
        assert_eq!(parsed["flags"]["true"], "yes");
    }

    #[test]
    fn test_parse_file_creates_missing_structured_and_skips_missing_file_parser() {
        let dir = TempDir::new().unwrap();

        // ParserType::File skips missing file
        let txt_path = dir.path().join("nested/missing.cfg");
        let mut cf_file: ConfigurationFile = serde_json::from_str(
            r#"{"file":"nested/missing.cfg","parser":"file","replace":[{"match":"a=","replace_with":"a=1"}]}"#,
        )
        .unwrap();
        cf_file.parse_file(&txt_path, &TemplatableConfig::default()).unwrap();
        assert!(!txt_path.exists());

        // Structured parser creates missing parent dirs & file
        let props_path = dir.path().join("cfg/server.properties");
        let mut cf_props: ConfigurationFile = serde_json::from_str(
            r#"{"file":"cfg/server.properties","parser":"properties","replace":[{"match":"server-port","replace_with":"25565"}]}"#,
        )
        .unwrap();
        cf_props.parse_file(&props_path, &TemplatableConfig::default()).unwrap();
        assert!(props_path.exists());
        assert_eq!(std::fs::read_to_string(&props_path).unwrap(), "server-port=25565\n");
    }

    #[test]
    fn test_parse_and_write_with_fs_enforces_disk_quota_and_creates_missing() {
        let dir = TempDir::new().unwrap();
        let fs = crate::server::filesystem::Filesystem::new(dir.path(), 50, &[]).unwrap();

        // Create missing properties file within quota
        let mut cf_create: ConfigurationFile = serde_json::from_str(
            r#"{"file":"sub/server.properties","parser":"properties","replace":[{"match":"port","replace_with":"25565"}]}"#,
        )
        .unwrap();
        cf_create
            .parse_and_write_with_fs(&fs, &TemplatableConfig::default())
            .unwrap();
        assert_eq!(fs.read_file("sub/server.properties").unwrap(), b"port=25565\n");

        // Attempt rewrite that exceeds quota: must fail and leave original file intact
        let big = "x".repeat(200);
        let raw = format!(
            r#"{{"file":"sub/server.properties","parser":"properties","replace":[{{"match":"port","replace_with":"{big}"}}]}}"#
        );
        let mut cf_big: ConfigurationFile = serde_json::from_str(&raw).unwrap();
        assert!(
            cf_big
                .parse_and_write_with_fs(&fs, &TemplatableConfig::default())
                .is_err()
        );
        assert_eq!(fs.read_file("sub/server.properties").unwrap(), b"port=25565\n");
    }

    #[test]
    fn test_boolean_helper_accepts_t_and_f() {
        let cfr_t = replacement(r#"{"match":"enabled","replace_with":true}"#);
        assert_eq!(helpers::get_key_value(&cfr_t, "t"), Value::Bool(true));
        assert_eq!(helpers::get_key_value(&cfr_t, "T"), Value::Bool(true));
        assert_eq!(helpers::get_key_value(&cfr_t, "f"), Value::Bool(false));
        assert_eq!(helpers::get_key_value(&cfr_t, "F"), Value::Bool(false));
    }
}
