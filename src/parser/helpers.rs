use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};
use tracing::warn;

use super::{ConfigurationFileReplacement, ParserError, ReplaceValueType};

/// Regex to match `{{ config.foo.bar }}` or `{{config.foo.bar}}`.
static CONFIG_MATCH_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{\s?config\.([\w.-]+)\s?\}\}").expect("valid config regex"));

/// Regex to check if a path contains an array index, e.g. `something[1]` or `something[1].nested`.
static ARRAY_ELEMENT_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([^\[\]]+)\[(\d+)\](\..+)?$").expect("valid array regex"));

/// Convert a string to snake_case, matching Go's `strcase.ToSnake` for config keys.
pub(crate) fn to_snake_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() {
            let prev_is_lower_or_digit = i > 0 && (chars[i - 1].is_lowercase() || chars[i - 1].is_ascii_digit());
            let next_is_lower = i + 1 < chars.len() && chars[i + 1].is_lowercase();
            if i > 0 && (prev_is_lower_or_digit || (chars[i - 1].is_uppercase() && next_is_lower)) {
                out.push('_');
            }
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        } else if c == '-' || c == ' ' {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    out
}

/// Look up a `{{config.<path>}}` placeholder in `configuration` JSON.
/// If the value is not a string, doesn't match the placeholder, or the key is missing / non-scalar,
/// returns the original string representation unchanged.
pub(crate) fn lookup_configuration_value(
    cfr: &ConfigurationFileReplacement,
    configuration: &Value,
    file_name: &str,
) -> String {
    let raw_str = cfr.replace_with.as_str_value();
    if cfr.replace_with.value_type() != ReplaceValueType::String || !CONFIG_MATCH_REGEX.is_match(&raw_str) {
        return raw_str;
    }

    let Some(caps) = CONFIG_MATCH_REGEX.captures(&raw_str) else {
        return raw_str;
    };
    let hunt_path = &caps[1];

    let mut cursor = configuration;
    for segment in hunt_path.split('.') {
        let snake = to_snake_case(segment);
        match cursor.get(&snake) {
            Some(next) => cursor = next,
            None => {
                tracing::debug!(
                    path = hunt_path,
                    filename = file_name,
                    "attempted to load a configuration value that does not exist"
                );
                return raw_str;
            }
        }
    }

    let replacement = match cursor {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        Value::Object(_) | Value::Array(_) => return raw_str,
    };

    CONFIG_MATCH_REGEX
        .replace_all(&raw_str, replacement.as_str())
        .into_owned()
}

/// Convert a string replacement value into a typed `serde_json::Value` based on `ReplaceWith` type.
pub(crate) fn get_key_value(cfr: &ConfigurationFileReplacement, value: &str) -> Value {
    if cfr.replace_with.value_type() == ReplaceValueType::Boolean {
        let b = matches!(value, "1" | "t" | "T" | "TRUE" | "true" | "True");
        return Value::Bool(b);
    }

    if let Ok(n) = value.parse::<i64>() {
        return Value::Number(n.into());
    }

    Value::String(value.to_string())
}

/// Iterate over an unstructured JSON/YAML `Value` and apply all replacements.
pub(crate) fn iterate_over_json(
    parsed: &mut Value,
    replacements: &[ConfigurationFileReplacement],
    configuration: &Value,
    file_name: &str,
) -> Result<(), ParserError> {
    for cfr in replacements {
        let value = lookup_configuration_value(cfr, configuration, file_name);

        if let Some((prefix, suffix)) = cfr.match_key.split_once(".*") {
            let prefix = prefix.trim_matches('.');
            let suffix = suffix.trim_matches('.');

            let target = get_path_mut(parsed, prefix);
            if let Some(node) = target {
                match node {
                    Value::Array(arr) => {
                        for child in arr.iter_mut() {
                            match set_at_pathway(child, suffix, cfr, &value) {
                                Ok(()) | Err(ParserError::NotFound) => {}
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    Value::Object(map) => {
                        for child in map.values_mut() {
                            match set_at_pathway(child, suffix, cfr, &value) {
                                Ok(()) | Err(ParserError::NotFound) => {}
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }

        match set_at_pathway(parsed, &cfr.match_key, cfr, &value) {
            Ok(()) | Err(ParserError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }

    Ok(())
}

/// Set the value at `path`, honoring `if_value` exact or `regex:` conditions.
pub(crate) fn set_at_pathway(
    root: &mut Value,
    path: &str,
    cfr: &ConfigurationFileReplacement,
    value: &str,
) -> Result<(), ParserError> {
    if cfr.if_value.is_empty() {
        return set_value_at_path(root, path, get_key_value(cfr, value));
    }

    if let Some(pattern) = cfr.if_value.strip_prefix("regex:") {
        let Some(existing) = get_path(root, path) else {
            return Err(ParserError::NotFound);
        };

        let re = match Regex::new(pattern) {
            Ok(r) => r,
            Err(err) => {
                warn!(if_value = pattern, error = %err, "configuration if_value using invalid regexp, cannot perform replacement");
                return Ok(());
            }
        };

        let v = value_as_plain_text(existing);
        if re.is_match(&v) {
            let replaced = re.replace_all(&v, value).into_owned();
            return set_value_at_path(root, path, Value::String(replaced));
        }
        return Ok(());
    }

    if let Some(existing) = get_path(root, path) {
        if value_as_plain_text(existing) != cfr.if_value {
            return Ok(());
        }
    }

    set_value_at_path(root, path, get_key_value(cfr, value))
}

fn value_as_plain_text(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

fn get_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(root);
    }
    let mut cur = root;
    for part in path.split('.') {
        cur = cur.as_object()?.get(part)?;
    }
    Some(cur)
}

fn get_path_mut<'a>(root: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    if path.is_empty() {
        return Some(root);
    }
    let mut cur = root;
    for part in path.split('.') {
        cur = cur.as_object_mut()?.get_mut(part)?;
    }
    Some(cur)
}

fn set_p(root: &mut Value, path: &str, value: Value) -> Result<(), ParserError> {
    if path.is_empty() {
        *root = value;
        return Ok(());
    }

    let parts: Vec<&str> = path.split('.').collect();
    let mut cur = root;
    for &part in &parts[..parts.len() - 1] {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let map = cur.as_object_mut().expect("object");
        cur = map
            .entry(part.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }

    if !cur.is_object() {
        *cur = Value::Object(Map::new());
    }
    let map = cur.as_object_mut().expect("object");
    map.insert(parts[parts.len() - 1].to_string(), value);
    Ok(())
}

/// Set a value at `path`, supporting `arr[0]` and `arr[0].nested` syntax.
pub(crate) fn set_value_at_path(root: &mut Value, path: &str, value: Value) -> Result<(), ParserError> {
    let Some(caps) = ARRAY_ELEMENT_REGEX.captures(path) else {
        return set_p(root, path, value);
    };

    let arr_path = &caps[1];
    let idx: usize = caps[2]
        .parse()
        .map_err(|e| ParserError::InvalidPath(format!("invalid array index in {path}: {e}")))?;
    let trailing = caps.get(3).map(|m| m.as_str().trim_start_matches('.'));

    let needs_create = match get_path(root, arr_path) {
        Some(Value::Array(_)) => false,
        Some(_) | None => true,
    };

    if needs_create {
        if idx != 0 {
            return Err(ParserError::InvalidPath(format!(
                "array element index {idx} out of bounds for missing/non-array path {arr_path}"
            )));
        }
        let init_elem = if trailing.is_some() {
            Value::Object(Map::new())
        } else {
            Value::Null
        };
        set_p(root, arr_path, Value::Array(vec![init_elem]))?;
    }

    let arr = get_path_mut(root, arr_path)
        .and_then(|v| v.as_array_mut())
        .ok_or_else(|| ParserError::InvalidPath(format!("path {arr_path} is not an array")))?;

    if idx >= arr.len() {
        return Err(ParserError::InvalidPath(format!(
            "array index {idx} out of bounds (len {}) at {arr_path}",
            arr.len()
        )));
    }

    if let Some(subpath) = trailing {
        set_p(&mut arr[idx], subpath, value)
    } else {
        arr[idx] = value;
        Ok(())
    }
}
