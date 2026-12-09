use std::fmt;

use serde::{
    de::{self, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{map::Entry, Map, Value};
use xml::reader::{ParserConfig, XmlEvent};

use super::{CallbackError, CallbackFormat};

use crate::webhook::MAX_BODY_BYTES;
const MAX_XML_DEPTH: usize = 64;

pub(super) fn parse(body: &[u8]) -> Result<(CallbackFormat, Value), CallbackError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(CallbackError::InvalidMessage);
    }
    let text = std::str::from_utf8(body).map_err(|_| CallbackError::InvalidMessage)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let (format, fields) = if text.trim_start_matches(xml_whitespace).starts_with('<') {
        (CallbackFormat::Xml, parse_xml(text)?)
    } else {
        let JsonObject(fields) =
            serde_json::from_str(text).map_err(|_| CallbackError::InvalidMessage)?;
        (CallbackFormat::Json, fields)
    };
    if fields.is_empty() {
        return Err(CallbackError::InvalidMessage);
    }
    Ok((format, Value::Object(fields)))
}

// Refuse duplicate top-level fields rather than letting one overwrite another.
struct JsonObject(Map<String, Value>);

impl<'de> Deserialize<'de> for JsonObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = JsonObject;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object with unique top-level fields")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = Map::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    match fields.entry(key) {
                        Entry::Vacant(entry) => {
                            entry.insert(value);
                        }
                        Entry::Occupied(_) => {
                            return Err(de::Error::custom("duplicate callback field"))
                        }
                    }
                }
                Ok(JsonObject(fields))
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }
}

#[derive(Default)]
struct Element {
    name: String,
    text: String,
    children: Map<String, Value>,
}

impl Element {
    fn add_child(&mut self, child: Element) -> Result<(), CallbackError> {
        let value = if child.children.is_empty() {
            Value::String(child.text)
        } else if child.text.chars().all(xml_whitespace) {
            Value::Object(child.children)
        } else {
            return Err(CallbackError::InvalidMessage);
        };
        match self.children.entry(child.name) {
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
            Entry::Occupied(mut entry) => match entry.get_mut() {
                Value::Array(values) => values.push(value),
                first => *first = Value::Array(vec![std::mem::take(first), value]),
            },
        }
        Ok(())
    }
}

fn parse_xml(text: &str) -> Result<Map<String, Value>, CallbackError> {
    let events = ParserConfig::new()
        .allow_multiple_root_elements(false)
        .create_reader(text.as_bytes());
    let mut stack: Vec<Element> = Vec::new();
    let mut root = None;
    for event in events {
        match event.map_err(|_| CallbackError::InvalidMessage)? {
            XmlEvent::StartDocument { encoding, .. } if !encoding.eq_ignore_ascii_case("UTF-8") => {
                return Err(CallbackError::InvalidMessage);
            }
            XmlEvent::Doctype { .. } => return Err(CallbackError::InvalidMessage),
            XmlEvent::StartElement {
                name, attributes, ..
            } => {
                if name.namespace.is_some()
                    || name.prefix.is_some()
                    || !attributes.is_empty()
                    || stack.len() == MAX_XML_DEPTH
                    || (stack.is_empty() && name.local_name != "xml")
                {
                    return Err(CallbackError::InvalidMessage);
                }
                stack.push(Element {
                    name: name.local_name,
                    ..Element::default()
                });
            }
            XmlEvent::Characters(text) | XmlEvent::CData(text) | XmlEvent::Whitespace(text) => {
                if !text.chars().all(xml_char) {
                    return Err(CallbackError::InvalidMessage);
                }
                if let Some(current) = stack.last_mut() {
                    current.text.push_str(&text);
                } else if !text.chars().all(xml_whitespace) {
                    return Err(CallbackError::InvalidMessage);
                }
            }
            XmlEvent::EndElement { .. } => {
                let current = stack.pop().ok_or(CallbackError::InvalidMessage)?;
                if let Some(parent) = stack.last_mut() {
                    parent.add_child(current)?;
                } else if root.is_none() && current.text.chars().all(xml_whitespace) {
                    root = Some(current.children);
                } else {
                    return Err(CallbackError::InvalidMessage);
                }
            }
            _ => {}
        }
    }
    root.ok_or(CallbackError::InvalidMessage)
}

pub(super) fn serialize(
    format: CallbackFormat,
    fields: &Map<String, Value>,
) -> Result<String, CallbackError> {
    match format {
        CallbackFormat::Json => {
            serde_json::to_string(fields).map_err(|_| CallbackError::InvalidReply)
        }
        CallbackFormat::Xml => {
            let mut xml = String::from("<xml>");
            write_fields(&mut xml, fields, 1)?;
            xml.push_str("</xml>");
            Ok(xml)
        }
    }
}

fn write_fields(
    xml: &mut String,
    fields: &Map<String, Value>,
    depth: usize,
) -> Result<(), CallbackError> {
    for (name, value) in fields {
        if !valid_field_name(name) || depth >= MAX_XML_DEPTH {
            return Err(CallbackError::InvalidReply);
        }
        if let Value::Array(values) = value {
            for item in values {
                write_element(xml, name, item, depth)?;
            }
        } else {
            write_element(xml, name, value, depth)?;
        }
    }
    Ok(())
}

fn write_element(
    xml: &mut String,
    name: &str,
    value: &Value,
    depth: usize,
) -> Result<(), CallbackError> {
    xml.push('<');
    xml.push_str(name);
    xml.push('>');
    match value {
        Value::Object(fields) => write_fields(xml, fields, depth + 1)?,
        Value::String(text) => {
            for ch in text.chars() {
                match ch {
                    '&' => xml.push_str("&amp;"),
                    '<' => xml.push_str("&lt;"),
                    '>' => xml.push_str("&gt;"),
                    '\r' => xml.push_str("&#13;"),
                    ch if xml_char(ch) => xml.push(ch),
                    _ => return Err(CallbackError::InvalidReply),
                }
            }
        }
        Value::Number(number) => xml.push_str(&number.to_string()),
        Value::Bool(value) => xml.push_str(if *value { "true" } else { "false" }),
        Value::Null => {}
        Value::Array(_) => return Err(CallbackError::InvalidReply),
    }
    xml.push_str("</");
    xml.push_str(name);
    xml.push('>');
    Ok(())
}

fn valid_field_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn xml_char(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

fn xml_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}
