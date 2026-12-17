use std::io::Cursor;
use std::sync::LazyLock;

use ini::Ini;
use quick_xml::events::{BytesCData, BytesDecl, BytesEnd, BytesPI, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Number, Value};

use super::helpers::{iterate_over_json, lookup_configuration_value};
use super::{
    ConfigurationFile, MAX_CONFIG_FILE_SIZE, MAX_TEXT_SCAN_TOKEN_SIZE, MAX_XML_DEPTH, ParserError,
};

static XML_VALUE_MATCH_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[([\w]+)='(.*)'\]$").expect("valid xml attr regex"));

/// Parse and rewrite a plain text (`file`) configuration using line-prefix matching.
pub(crate) fn parse_text_bytes(cf: &ConfigurationFile, input: &[u8]) -> Result<Vec<u8>, ParserError> {
    let mut out = Vec::with_capacity(input.len());

    // Split on '\n' (stripping optional trailing '\r', matching Go's bufio.ScanLines).
    // If input is empty, there are 0 lines to scan.
    if !input.is_empty() {
        let mut start = 0;
        let len = input.len();
        while start < len {
            let end = match input[start..].iter().position(|&b| b == b'\n') {
                Some(pos) => start + pos,
                None => len,
            };
            let mut line = &input[start..end];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            if line.len() > MAX_TEXT_SCAN_TOKEN_SIZE {
                return Err(ParserError::SizeLimitExceeded {
                    file: cf.file_name.clone(),
                    size: line.len(),
                    limit: MAX_TEXT_SCAN_TOKEN_SIZE,
                });
            }

            let mut replaced = false;
            for rep in &cf.replace {
                if line.starts_with(rep.match_key.as_bytes()) {
                    out.extend_from_slice(&rep.replace_with.as_bytes());
                    replaced = true;
                }
            }
            if !replaced {
                out.extend_from_slice(line);
            }
            out.push(b'\n');

            if out.len() > MAX_CONFIG_FILE_SIZE {
                return Err(ParserError::SizeLimitExceeded {
                    file: cf.file_name.clone(),
                    size: out.len(),
                    limit: MAX_CONFIG_FILE_SIZE,
                });
            }

            start = end + 1;
        }
    }

    Ok(out)
}

/// Parse and rewrite a JSON configuration file with 4-space indentation.
pub(crate) fn parse_json_bytes(
    cf: &ConfigurationFile,
    input: &[u8],
    configuration: &Value,
) -> Result<Vec<u8>, ParserError> {
    let mut data: Value = if input.iter().all(|b| b.is_ascii_whitespace()) {
        Value::Object(Map::new())
    } else {
        serde_json::from_slice(input)
            .map_err(|e| ParserError::Parse(format!("invalid JSON: {e}")))?
    };

    iterate_over_json(&mut data, &cf.replace, configuration, &cf.file_name)?;

    let mut buf = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    data.serialize(&mut ser)
        .map_err(|e| ParserError::Serialize(format!("failed to serialize JSON: {e}")))?;

    if buf.len() > MAX_CONFIG_FILE_SIZE {
        return Err(ParserError::SizeLimitExceeded {
            file: cf.file_name.clone(),
            size: buf.len(),
            limit: MAX_CONFIG_FILE_SIZE,
        });
    }
    Ok(buf)
}

fn yaml_key_to_string(key: serde_yaml::Value) -> String {
    match key {
        serde_yaml::Value::String(s) => s,
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Null => "null".to_string(),
        serde_yaml::Value::Tagged(t) => yaml_key_to_string(t.value),
        other => serde_yaml::to_string(&other)
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

/// Recursively convert `serde_yaml::Value` to `serde_json::Value`, coercing non-string
/// YAML mapping keys (integers, booleans, etc.) to strings like Go's `dyno.ConvertMapI2MapS`.
fn yaml_to_json_value(val: serde_yaml::Value) -> Value {
    match val {
        serde_yaml::Value::Null => Value::Null,
        serde_yaml::Value::Bool(b) => Value::Bool(b),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Number(Number::from(i))
            } else if let Some(u) = n.as_u64() {
                Value::Number(Number::from(u))
            } else if let Some(f) = n.as_f64().and_then(Number::from_f64) {
                Value::Number(f)
            } else {
                Value::String(n.to_string())
            }
        }
        serde_yaml::Value::String(s) => Value::String(s),
        serde_yaml::Value::Sequence(seq) => {
            Value::Array(seq.into_iter().map(yaml_to_json_value).collect())
        }
        serde_yaml::Value::Mapping(map) => {
            let mut obj = Map::with_capacity(map.len());
            for (k, v) in map {
                obj.insert(yaml_key_to_string(k), yaml_to_json_value(v));
            }
            Value::Object(obj)
        }
        serde_yaml::Value::Tagged(tagged) => yaml_to_json_value(tagged.value),
    }
}

/// Parse and rewrite a YAML configuration file.
pub(crate) fn parse_yaml_bytes(
    cf: &ConfigurationFile,
    input: &[u8],
    configuration: &Value,
) -> Result<Vec<u8>, ParserError> {
    let mut data: Value = if input.is_empty() {
        Value::Object(Map::new())
    } else {
        let yv: serde_yaml::Value = serde_yaml::from_slice(input)
            .map_err(|e| ParserError::Parse(format!("invalid YAML: {e}")))?;
        let v = yaml_to_json_value(yv);
        if v.is_null() {
            Value::Object(Map::new())
        } else {
            v
        }
    };

    iterate_over_json(&mut data, &cf.replace, configuration, &cf.file_name)?;

    let out = serde_yaml::to_string(&data)
        .map_err(|e| ParserError::Serialize(format!("failed to serialize YAML: {e}")))?;
    let bytes = out.into_bytes();

    if bytes.len() > MAX_CONFIG_FILE_SIZE {
        return Err(ParserError::SizeLimitExceeded {
            file: cf.file_name.clone(),
            size: bytes.len(),
            limit: MAX_CONFIG_FILE_SIZE,
        });
    }
    Ok(bytes)
}

/// Split an INI match key into `(Option<section>, key)` using Go's bracket-depth rule.
/// Brackets `[` and `]` delimit section names containing dots (e.g.
/// `[/Script/Engine.GameSession].MaxPlayers` -> section `"/Script/Engine.GameSession"`,
/// key `"MaxPlayers"`) and are NOT included in the resulting section name.
fn split_ini_match_path(match_key: &str) -> (Option<String>, String) {
    let mut path = Vec::new();
    let mut bracket_depth: i32 = 0;
    let mut cur = String::new();

    for c in match_key.chars() {
        match c {
            '[' => {
                bracket_depth += 1;
            }
            ']' => {
                bracket_depth -= 1;
            }
            '.' => {
                if bracket_depth > 0 || path.len() == 1 {
                    cur.push(c);
                } else {
                    path.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    path.push(cur);

    if path.len() == 2 {
        (Some(path[0].clone()), path[1].clone())
    } else {
        (None, path[0].clone())
    }
}

/// Parse and rewrite an INI configuration file.
pub(crate) fn parse_ini_bytes(
    cf: &ConfigurationFile,
    input: &[u8],
    configuration: &Value,
) -> Result<Vec<u8>, ParserError> {
    let input_str = std::str::from_utf8(input)
        .map_err(|e| ParserError::Parse(format!("invalid UTF-8 in INI file: {e}")))?;
    let mut cfg = Ini::load_from_str(input_str)
        .map_err(|e| ParserError::Parse(format!("failed to parse INI: {e}")))?;

    for rep in &cf.replace {
        let (section, key) = split_ini_match_path(&rep.match_key);
        let value = lookup_configuration_value(rep, configuration, &cf.file_name);
        cfg.with_section(section.as_deref()).set(key, value);
    }

    let mut out = Vec::new();
    cfg.write_to(&mut out)
        .map_err(|e| ParserError::Serialize(format!("failed to write INI: {e}")))?;

    if out.len() > MAX_CONFIG_FILE_SIZE {
        return Err(ParserError::SizeLimitExceeded {
            file: cf.file_name.clone(),
            size: out.len(),
            limit: MAX_CONFIG_FILE_SIZE,
        });
    }
    Ok(out)
}

/// Escape a string like Go's `strings.Trim(strconv.QuoteToASCII(value), "\"")`.
fn quote_to_ascii_unquoted(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c if c.is_ascii() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if (c as u32) < 0x10000 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08x}", c as u32);
            }
        }
    }
    out
}

/// Unescape a Java `.properties` / Go `QuoteToASCII` string without expanding `${...}`.
fn unescape_property_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' || i + 1 >= chars.len() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let next = chars[i + 1];
        match next {
            '\\' => {
                out.push('\\');
                i += 2;
            }
            '"' => {
                out.push('"');
                i += 2;
            }
            '\'' => {
                out.push('\'');
                i += 2;
            }
            'n' => {
                out.push('\n');
                i += 2;
            }
            'r' => {
                out.push('\r');
                i += 2;
            }
            't' => {
                out.push('\t');
                i += 2;
            }
            'a' => {
                out.push('\x07');
                i += 2;
            }
            'b' => {
                out.push('\x08');
                i += 2;
            }
            'v' => {
                out.push('\x0b');
                i += 2;
            }
            'f' => {
                out.push('\x0c');
                i += 2;
            }
            'x' if i + 3 < chars.len() => {
                let hex: String = chars[i + 2..i + 4].iter().collect();
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    out.push(byte as char);
                    i += 4;
                } else {
                    out.push(next);
                    i += 2;
                }
            }
            'u' if i + 5 < chars.len() => {
                let hex: String = chars[i + 2..i + 6].iter().collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(c) = char::from_u32(code)
                {
                    out.push(c);
                    i += 6;
                } else {
                    out.push(next);
                    i += 2;
                }
            }
            'U' if i + 9 < chars.len() => {
                let hex: String = chars[i + 2..i + 10].iter().collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(c) = char::from_u32(code)
                {
                    out.push(c);
                    i += 10;
                } else {
                    out.push(next);
                    i += 2;
                }
            }
            other => {
                // Java .properties escapes like \:, \=, \ , \#, \! reduce to the literal char.
                out.push(other);
                i += 2;
            }
        }
    }
    out
}

/// Returns true if `line` ends with an odd number of consecutive backslashes (line continuation).
fn has_trailing_continuation(line: &str) -> bool {
    let mut backslashes = 0usize;
    for b in line.bytes().rev() {
        if b == b'\\' {
            backslashes += 1;
        } else {
            break;
        }
    }
    backslashes % 2 == 1
}

/// Collect logical `.properties` lines, joining lines terminated by an unescaped `\`.
fn logical_property_lines(input: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut iter = input.lines();
    while let Some(raw_line) = iter.next() {
        let trimmed_start = raw_line.trim_start_matches([' ', '\t', '\x0c']);
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') || trimmed_start.starts_with('!') {
            continue;
        }
        let mut combined = trimmed_start.to_string();
        while has_trailing_continuation(&combined) {
            combined.pop(); // remove the continuation backslash
            if let Some(next_line) = iter.next() {
                combined.push_str(next_line.trim_start_matches([' ', '\t', '\x0c']));
            } else {
                break;
            }
        }
        result.push(combined);
    }
    result
}

/// Split a logical `.properties` line into unescaped `(key, value)` on the first unescaped
/// `=`, `:`, or whitespace separator (` `, `\t`, `\x0c`).
fn split_property_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim_start_matches([' ', '\t', '\x0c']);
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let mut key_end = bytes.len();
    let mut val_start = bytes.len();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'=' || bytes[i] == b':' {
            key_end = i;
            val_start = i + 1;
            break;
        }
        if matches!(bytes[i], b' ' | b'\t' | b'\x0c') {
            key_end = i;
            let mut j = i + 1;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\x0c') {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                j += 1;
            }
            val_start = j;
            break;
        }
        i += 1;
    }

    let raw_key = &trimmed[..key_end];
    let raw_val = if val_start <= trimmed.len() {
        trimmed[val_start..].trim_start_matches([' ', '\t', '\x0c'])
    } else {
        ""
    };

    Some((unescape_property_str(raw_key), unescape_property_str(raw_val)))
}

/// Parse and rewrite a `.properties` file without variable expansion (`${...}` preserved literally).
pub(crate) fn parse_properties_bytes(
    cf: &ConfigurationFile,
    input: &[u8],
    configuration: &Value,
) -> Result<Vec<u8>, ParserError> {
    let input_str = std::str::from_utf8(input)
        .map_err(|e| ParserError::Parse(format!("invalid UTF-8 in properties file: {e}")))?;

    let mut out = String::new();
    for line in input_str.lines() {
        if !line.is_empty() && !line.starts_with('#') {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }

    let mut entries: Vec<(String, String)> = Vec::new();
    for line in logical_property_lines(input_str) {
        if let Some((k, v)) = split_property_line(&line) {
            if let Some(existing) = entries.iter_mut().find(|(ek, _)| ek == &k) {
                existing.1 = v;
            } else {
                entries.push((k, v));
            }
        }
    }

    for rep in &cf.replace {
        let data = lookup_configuration_value(rep, configuration, &cf.file_name);
        let existing_val = entries.iter().find(|(k, _)| k == &rep.match_key).map(|(_, v)| v.as_str());

        if !rep.if_value.is_empty() && existing_val != Some(rep.if_value.as_str()) {
            continue;
        }

        if let Some(entry) = entries.iter_mut().find(|(k, _)| k == &rep.match_key) {
            entry.1 = data;
        } else {
            entries.push((rep.match_key.clone(), data));
        }
    }

    for (key, value) in entries {
        out.push_str(&key);
        out.push('=');
        out.push_str(&quote_to_ascii_unquoted(&value));
        out.push('\n');
    }

    let bytes = out.into_bytes();
    if bytes.len() > MAX_CONFIG_FILE_SIZE {
        return Err(ParserError::SizeLimitExceeded {
            file: cf.file_name.clone(),
            size: bytes.len(),
            limit: MAX_CONFIG_FILE_SIZE,
        });
    }
    Ok(bytes)
}

// ============================================================================
// XML Parser (preserving comments, CDATA, PIs, declaration, and predicates)
// ============================================================================

#[derive(Debug, Clone)]
enum XmlNode {
    Element(XmlElement),
    Text(String),
    Comment(String),
    CData(String),
    PI(String),
}

#[derive(Debug, Clone)]
struct XmlElement {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
}

impl XmlElement {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }

    fn set_attr(&mut self, key: String, val: String) {
        if let Some(existing) = self.attrs.iter_mut().find(|(k, _)| k == &key) {
            existing.1 = val;
        } else {
            self.attrs.push((key, val));
        }
    }

    fn get_attr(&self, key: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    fn set_text(&mut self, value: String) {
        // Replace existing text node if present, otherwise prepend/insert text.
        if let Some(node) = self.children.iter_mut().find(|n| matches!(n, XmlNode::Text(_))) {
            *node = XmlNode::Text(value);
        } else {
            self.children.insert(0, XmlNode::Text(value));
        }
    }
}

#[derive(Debug, Clone)]
struct XmlDeclInfo {
    version: String,
    encoding: Option<String>,
    standalone: Option<String>,
}

struct XmlDocument {
    decl: Option<XmlDeclInfo>,
    preamble: Vec<XmlNode>,
    root: Option<XmlElement>,
    epilogue: Vec<XmlNode>,
}

fn parse_xml_tree(input: &[u8], file_name: &str) -> Result<XmlDocument, ParserError> {
    let mut reader = Reader::from_reader(input);
    reader.config_mut().trim_text(true);

    let mut stack: Vec<XmlElement> = Vec::new();
    let mut decl: Option<XmlDeclInfo> = None;
    let mut preamble: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlElement> = None;
    let mut epilogue: Vec<XmlNode> = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Decl(d)) => {
                let version = d
                    .version()
                    .map(|v| String::from_utf8_lossy(v.as_ref()).into_owned())
                    .unwrap_or_else(|_| "1.0".to_string());
                let encoding = d
                    .encoding()
                    .transpose()
                    .ok()
                    .flatten()
                    .map(|e| String::from_utf8_lossy(e.as_ref()).into_owned());
                let standalone = d
                    .standalone()
                    .transpose()
                    .ok()
                    .flatten()
                    .map(|s| String::from_utf8_lossy(s.as_ref()).into_owned());
                decl = Some(XmlDeclInfo {
                    version,
                    encoding,
                    standalone,
                });
            }
            Ok(Event::Start(e)) => {
                if stack.len() + 1 > MAX_XML_DEPTH {
                    return Err(ParserError::XmlDepthExceeded {
                        file: file_name.to_string(),
                        limit: MAX_XML_DEPTH,
                    });
                }
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let mut elem = XmlElement::new(name);
                for attr in e.attributes() {
                    let attr = attr.map_err(|err| ParserError::Parse(format!("XML attribute error: {err}")))?;
                    let k = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                    let v = attr
                        .unescape_value()
                        .map_err(|err| ParserError::Parse(format!("XML attribute value error: {err}")))?
                        .into_owned();
                    elem.attrs.push((k, v));
                }
                stack.push(elem);
            }
            Ok(Event::Empty(e)) => {
                if stack.len() + 1 > MAX_XML_DEPTH {
                    return Err(ParserError::XmlDepthExceeded {
                        file: file_name.to_string(),
                        limit: MAX_XML_DEPTH,
                    });
                }
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let mut elem = XmlElement::new(name);
                for attr in e.attributes() {
                    let attr = attr.map_err(|err| ParserError::Parse(format!("XML attribute error: {err}")))?;
                    let k = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                    let v = attr
                        .unescape_value()
                        .map_err(|err| ParserError::Parse(format!("XML attribute value error: {err}")))?
                        .into_owned();
                    elem.attrs.push((k, v));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(XmlNode::Element(elem));
                } else {
                    root = Some(elem);
                }
            }
            Ok(Event::Text(e)) => {
                let txt = e
                    .unescape()
                    .map_err(|err| ParserError::Parse(format!("XML text error: {err}")))?
                    .into_owned();
                if !txt.is_empty()
                    && let Some(top) = stack.last_mut()
                {
                    if let Some(XmlNode::Text(prev)) = top.children.last_mut() {
                        prev.push_str(&txt);
                    } else {
                        top.children.push(XmlNode::Text(txt));
                    }
                }
            }
            Ok(Event::Comment(e)) => {
                let text = String::from_utf8_lossy(e.as_ref()).into_owned();
                let node = XmlNode::Comment(text);
                if let Some(top) = stack.last_mut() {
                    top.children.push(node);
                } else if root.is_none() {
                    preamble.push(node);
                } else {
                    epilogue.push(node);
                }
            }
            Ok(Event::CData(e)) => {
                let text = String::from_utf8_lossy(e.as_ref()).into_owned();
                if let Some(top) = stack.last_mut() {
                    top.children.push(XmlNode::CData(text));
                }
            }
            Ok(Event::PI(e)) => {
                let text = String::from_utf8_lossy(e.as_ref()).into_owned();
                let node = XmlNode::PI(text);
                if let Some(top) = stack.last_mut() {
                    top.children.push(node);
                } else if root.is_none() {
                    preamble.push(node);
                } else {
                    epilogue.push(node);
                }
            }
            Ok(Event::End(_)) => {
                if let Some(elem) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(XmlNode::Element(elem));
                    } else {
                        root = Some(elem);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(ParserError::Parse(format!("invalid XML: {e}"))),
        }
    }

    Ok(XmlDocument {
        decl,
        preamble,
        root,
        epilogue,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum XmlPredicate {
    AttrEquals { name: String, value: String },
    AttrExists(String),
    Index(usize),
}

#[derive(Debug, Clone)]
struct XmlSegment {
    tag: String,
    predicate: Option<XmlPredicate>,
}

impl XmlSegment {
    fn matches_element_ignoring_index(&self, elem: &XmlElement) -> bool {
        if self.tag != "*" && elem.name != self.tag {
            return false;
        }
        match &self.predicate {
            None | Some(XmlPredicate::Index(_)) => true,
            Some(XmlPredicate::AttrExists(attr)) => elem.get_attr(attr).is_some(),
            Some(XmlPredicate::AttrEquals { name, value }) => elem.get_attr(name) == Some(value.as_str()),
        }
    }
}

/// Split an XML match path on `.` while respecting `[...]` predicates that may contain dots.
fn split_xml_match_segments(match_key: &str) -> Result<Vec<String>, ParserError> {
    if match_key.is_empty() {
        return Err(ParserError::InvalidPath("empty XML match path".to_string()));
    }
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut bracket_depth: i32 = 0;
    let mut quote: Option<char> = None;

    for ch in match_key.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' if bracket_depth > 0 => {
                quote = Some(ch);
                cur.push(ch);
            }
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth -= 1;
                if bracket_depth < 0 {
                    return Err(ParserError::InvalidPath(format!(
                        "unmatched ']' in XML match path: {match_key}"
                    )));
                }
                cur.push(ch);
            }
            '.' if bracket_depth == 0 => {
                if cur.is_empty() {
                    return Err(ParserError::InvalidPath(format!(
                        "invalid empty segment in XML match path: {match_key}"
                    )));
                }
                segments.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if bracket_depth != 0 || quote.is_some() {
        return Err(ParserError::InvalidPath(format!(
            "unclosed bracket or quote in XML match path: {match_key}"
        )));
    }
    if cur.is_empty() {
        return Err(ParserError::InvalidPath(format!(
            "invalid empty segment in XML match path: {match_key}"
        )));
    }
    segments.push(cur);
    Ok(segments)
}

fn parse_xml_match_path(match_key: &str) -> Result<Vec<XmlSegment>, ParserError> {
    let raw_parts = split_xml_match_segments(match_key)?;
    let mut out = Vec::with_capacity(raw_parts.len());

    for part in raw_parts {
        if let Some(open) = part.find('[') {
            if !part.ends_with(']') {
                return Err(ParserError::InvalidPath(format!(
                    "invalid XML match path segment: {part}"
                )));
            }
            let tag = part[..open].to_string();
            let pred_str = &part[open + 1..part.len() - 1];
            if tag.is_empty() || pred_str.is_empty() {
                return Err(ParserError::InvalidPath(format!(
                    "invalid XML match path segment: {part}"
                )));
            }
            let predicate = if let Some(rest) = pred_str.strip_prefix('@') {
                if let Some((attr, raw_val)) = rest.split_once('=') {
                    let attr = attr.trim();
                    let raw_val = raw_val.trim();
                    let unquoted = raw_val
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''))
                        .or_else(|| raw_val.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                        .ok_or_else(|| {
                            ParserError::InvalidPath(format!(
                                "invalid attribute predicate value in XML segment: {part}"
                            ))
                        })?;
                    if attr.is_empty() {
                        return Err(ParserError::InvalidPath(format!(
                            "empty attribute name in XML segment: {part}"
                        )));
                    }
                    XmlPredicate::AttrEquals {
                        name: attr.to_string(),
                        value: unquoted.to_string(),
                    }
                } else {
                    let attr = rest.trim();
                    if attr.is_empty() {
                        return Err(ParserError::InvalidPath(format!(
                            "empty attribute name in XML segment: {part}"
                        )));
                    }
                    XmlPredicate::AttrExists(attr.to_string())
                }
            } else if let Ok(idx) = pred_str.parse::<usize>() {
                XmlPredicate::Index(idx)
            } else {
                return Err(ParserError::InvalidPath(format!(
                    "unsupported XML predicate in segment: {part}"
                )));
            };
            out.push(XmlSegment {
                tag,
                predicate: Some(predicate),
            });
        } else {
            if part.contains(']') {
                return Err(ParserError::InvalidPath(format!(
                    "invalid XML match path segment: {part}"
                )));
            }
            out.push(XmlSegment {
                tag: part,
                predicate: None,
            });
        }
    }

    Ok(out)
}

fn ensure_xml_path(root: &mut XmlElement, parts: &[XmlSegment]) {
    if parts.is_empty() || !parts[0].matches_element_ignoring_index(root) {
        return;
    }
    let mut cur = root;
    for seg in &parts[1..] {
        if seg.tag == "*" {
            return;
        }
        let found_idx = if let Some(XmlPredicate::Index(target_idx)) = seg.predicate {
            let mut match_count = 0usize;
            cur.children.iter().position(|n| {
                if let XmlNode::Element(el) = n
                    && el.name == seg.tag
                {
                    let hit = match_count == target_idx;
                    match_count += 1;
                    hit
                } else {
                    false
                }
            })
        } else {
            cur.children.iter().position(|n| {
                matches!(n, XmlNode::Element(el) if seg.matches_element_ignoring_index(el))
            })
        };

        let next_idx = if let Some(i) = found_idx {
            i
        } else if matches!(seg.predicate, Some(XmlPredicate::Index(_))) {
            // Do not fabricate missing indexed elements out of bounds.
            return;
        } else {
            let mut new_el = XmlElement::new(&seg.tag);
            if let Some(XmlPredicate::AttrEquals { name, value }) = &seg.predicate {
                new_el.set_attr(name.clone(), value.clone());
            }
            cur.children.push(XmlNode::Element(new_el));
            cur.children.len() - 1
        };

        cur = match &mut cur.children[next_idx] {
            XmlNode::Element(el) => el,
            _ => return,
        };
    }
}

fn apply_xml_value_to_element(elem: &mut XmlElement, value: &str) {
    if let Some(caps) = XML_VALUE_MATCH_REGEX.captures(value) {
        elem.set_attr(caps[1].to_string(), caps[2].to_string());
    } else {
        elem.set_text(value.to_string());
    }
}

fn apply_xml_value_to_matching(elem: &mut XmlElement, parts: &[XmlSegment], value: &str) {
    if parts.is_empty() || !parts[0].matches_element_ignoring_index(elem) {
        return;
    }
    if parts.len() == 1 {
        apply_xml_value_to_element(elem, value);
        return;
    }
    let next_seg = &parts[1];
    let mut match_index = 0usize;
    for child in &mut elem.children {
        if let XmlNode::Element(child_el) = child {
            if !next_seg.matches_element_ignoring_index(child_el) {
                continue;
            }
            if let Some(XmlPredicate::Index(want)) = next_seg.predicate {
                let current = match_index;
                match_index += 1;
                if current != want {
                    continue;
                }
            }
            apply_xml_value_to_matching(child_el, &parts[1..], value);
        }
    }
}

fn write_xml_node(writer: &mut Writer<Cursor<Vec<u8>>>, node: &XmlNode) -> Result<(), ParserError> {
    match node {
        XmlNode::Element(el) => write_xml_element(writer, el),
        XmlNode::Text(t) => {
            if !t.is_empty() {
                writer
                    .write_event(Event::Text(BytesText::new(t)))
                    .map_err(|e| ParserError::Serialize(format!("XML write error: {e}")))?;
            }
            Ok(())
        }
        XmlNode::Comment(c) => writer
            .write_event(Event::Comment(BytesText::from_escaped(c)))
            .map_err(|e| ParserError::Serialize(format!("XML write error: {e}"))),
        XmlNode::CData(c) => writer
            .write_event(Event::CData(BytesCData::new(c)))
            .map_err(|e| ParserError::Serialize(format!("XML write error: {e}"))),
        XmlNode::PI(p) => writer
            .write_event(Event::PI(BytesPI::new(p)))
            .map_err(|e| ParserError::Serialize(format!("XML write error: {e}"))),
    }
}

fn write_xml_element(writer: &mut Writer<Cursor<Vec<u8>>>, elem: &XmlElement) -> Result<(), ParserError> {
    let mut start = BytesStart::new(&elem.name);
    for (k, v) in &elem.attrs {
        start.push_attribute((k.as_str(), v.as_str()));
    }

    if elem.children.is_empty() {
        writer
            .write_event(Event::Empty(start))
            .map_err(|e| ParserError::Serialize(format!("XML write error: {e}")))?;
        return Ok(());
    }

    writer
        .write_event(Event::Start(start))
        .map_err(|e| ParserError::Serialize(format!("XML write error: {e}")))?;

    for child in &elem.children {
        write_xml_node(writer, child)?;
    }

    writer
        .write_event(Event::End(BytesEnd::new(&elem.name)))
        .map_err(|e| ParserError::Serialize(format!("XML write error: {e}")))?;

    Ok(())
}

/// Parse and rewrite an XML configuration file.
pub(crate) fn parse_xml_bytes(
    cf: &ConfigurationFile,
    input: &[u8],
    configuration: &Value,
) -> Result<Vec<u8>, ParserError> {
    let mut doc = parse_xml_tree(input, &cf.file_name)?;
    if doc.root.is_none() && doc.decl.is_none() {
        doc.decl = Some(XmlDeclInfo {
            version: "1.0".to_string(),
            encoding: Some("utf-8".to_string()),
            standalone: None,
        });
    }

    for (i, rep) in cf.replace.iter().enumerate() {
        let value = lookup_configuration_value(rep, configuration, &cf.file_name);
        let parts = parse_xml_match_path(&rep.match_key)?;

        if i == 0 && doc.root.is_none() {
            let mut root_el = XmlElement::new(&parts[0].tag);
            if let Some(XmlPredicate::AttrEquals { name, value }) = &parts[0].predicate {
                root_el.set_attr(name.clone(), value.clone());
            }
            doc.root = Some(root_el);
        }

        if let Some(root) = doc.root.as_mut() {
            if !rep.match_key.contains('*') {
                ensure_xml_path(root, &parts);
            }
            apply_xml_value_to_matching(root, &parts, &value);
        }
    }

    let mut writer = Writer::new_with_indent(Cursor::new(Vec::new()), b' ', 2);
    if let Some(d) = &doc.decl {
        writer
            .write_event(Event::Decl(BytesDecl::new(
                &d.version,
                d.encoding.as_deref(),
                d.standalone.as_deref(),
            )))
            .map_err(|e| ParserError::Serialize(format!("XML write error: {e}")))?;
    }
    for node in &doc.preamble {
        write_xml_node(&mut writer, node)?;
    }
    if let Some(root) = &doc.root {
        write_xml_element(&mut writer, root)?;
    }
    for node in &doc.epilogue {
        write_xml_node(&mut writer, node)?;
    }

    let bytes = writer.into_inner().into_inner();
    if bytes.len() > MAX_CONFIG_FILE_SIZE {
        return Err(ParserError::SizeLimitExceeded {
            file: cf.file_name.clone(),
            size: bytes.len(),
            limit: MAX_CONFIG_FILE_SIZE,
        });
    }
    Ok(bytes)
}
