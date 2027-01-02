//! How YAML from elsewhere is read: as `serde_yaml` does it, but a small file cannot take much time or
//! memory.

use serde::Deserializer;
use serde::de::{DeserializeSeed, EnumAccess, Error, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde_yaml::value::{Tag, TaggedValue};
use serde_yaml::{Mapping, Value};
use std::cell::Cell;
use std::mem::MaybeUninit;
use unsafe_libyaml::{
    YAML_FLOW_MAPPING_END_TOKEN, YAML_FLOW_MAPPING_START_TOKEN, YAML_FLOW_SEQUENCE_END_TOKEN,
    YAML_FLOW_SEQUENCE_START_TOKEN, YAML_NO_TOKEN, YAML_STREAM_END_TOKEN, YAML_TAG_DIRECTIVE_TOKEN,
    YAML_UTF8_ENCODING, yaml_parser_delete, yaml_parser_initialize, yaml_parser_scan,
    yaml_parser_set_encoding, yaml_parser_set_input_string, yaml_parser_t, yaml_token_delete,
    yaml_token_t,
};

/// Aliases count with all that they stand for: with them, 120 kB can be billions of values. A file of
/// 4 MB with nothing but the shortest nodes has 900,000.
const MAX_VALUES: usize = 1_000_000;

/// How deeply lists and maps can nest. `serde_yaml` has the same limit, but checks it only after a
/// scan that takes time with the square of the depth.
const MAX_DEPTH: usize = 128;

#[derive(Debug, PartialEq)]
pub(crate) enum YamlError {
    Syntax,
    /// More than `MAX_VALUES` or `MAX_DEPTH`
    TooLarge,
}

#[derive(Debug)]
pub(crate) struct Document {
    pub value: Value,
    /// Whether a whole number of more than 64 bits was read as a float. `serde_yaml::Value` has no
    /// other place for it, and fails there.
    pub has_long_number: bool,
}

pub(crate) fn parse(text: &str) -> Result<Document, YamlError> {
    if nests_too_deeply(text) {
        return Err(YamlError::TooLarge);
    }
    let reader = Reader {
        values_left: Cell::new(MAX_VALUES),
        has_long_number: Cell::new(false),
    };
    match reader.deserialize(serde_yaml::Deserializer::from_str(text)) {
        Ok(value) => Ok(Document {
            value,
            has_long_number: reader.has_long_number.get(),
        }),
        Err(_) if reader.values_left.get() == 0 => Err(YamlError::TooLarge),
        Err(_) => Err(YamlError::Syntax),
    }
}

/// Whether the brackets in a file nest too deeply, or it declares as many tags.
///
/// Only the scanner knows which ones are brackets and which ones text. This is the one of `serde_yaml`,
/// so that both always agree.
fn nests_too_deeply(text: &str) -> bool {
    let signs = text.bytes().filter(|b| matches!(b, b'[' | b'{' | b'%'));
    if signs.count() <= MAX_DEPTH {
        return false;
    }
    let mut parser = MaybeUninit::<yaml_parser_t>::uninit();
    let parser = parser.as_mut_ptr();
    let (mut depth, mut tags) = (0usize, 0usize);
    // SAFETY: `parser` is initialized before its first use, stays where it is, and is deleted once.
    // `text` outlives it. Each token is written by the scanner, which also does so when it fails, and
    // is deleted before the next one.
    unsafe {
        if yaml_parser_initialize(parser).fail {
            return true;
        }
        yaml_parser_set_encoding(parser, YAML_UTF8_ENCODING);
        yaml_parser_set_input_string(parser, text.as_ptr(), text.len() as u64);
        // At an error `serde_yaml` stops too.
        let mut token = MaybeUninit::<yaml_token_t>::uninit();
        while depth.max(tags) <= MAX_DEPTH && yaml_parser_scan(parser, token.as_mut_ptr()).ok {
            let kind = (*token.as_ptr()).type_;
            yaml_token_delete(token.as_mut_ptr());
            match kind {
                YAML_FLOW_SEQUENCE_START_TOKEN | YAML_FLOW_MAPPING_START_TOKEN => {
                    depth += 1;
                }
                YAML_FLOW_SEQUENCE_END_TOKEN | YAML_FLOW_MAPPING_END_TOKEN => {
                    depth = depth.saturating_sub(1);
                }
                YAML_TAG_DIRECTIVE_TOKEN => tags += 1,
                YAML_STREAM_END_TOKEN | YAML_NO_TOKEN => break,
                _ => {}
            }
        }
        yaml_parser_delete(parser);
    }
    depth.max(tags) > MAX_DEPTH
}

/// Builds the same `Value` as `serde_yaml`, and counts.
struct Reader {
    values_left: Cell<usize>,
    has_long_number: Cell<bool>,
}

impl Reader {
    /// A long text counts as more than one value, because an alias copies it.
    fn count<E: Error>(&self, text_length: usize) -> Result<(), E> {
        let left = self.values_left.get();
        self.values_left
            .set(left.saturating_sub(1 + text_length / 64));
        match self.values_left.get() {
            0 => Err(E::custom("too many values")),
            _ => Ok(()),
        }
    }

    fn scalar<E: Error>(&self, value: impl Into<Value>) -> Result<Value, E> {
        self.count(0)?;
        Ok(value.into())
    }

    fn long_number<E: Error>(&self, value: f64) -> Result<Value, E> {
        self.has_long_number.set(true);
        self.scalar(value)
    }
}

impl<'de> DeserializeSeed<'de> for &Reader {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Value, D::Error> {
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for &Reader {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any YAML value")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        self.scalar(Value::Null)
    }
    /// An empty file
    fn visit_none<E: Error>(self) -> Result<Value, E> {
        self.visit_unit()
    }
    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        self.scalar(value)
    }
    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        self.scalar(value)
    }
    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        self.scalar(value)
    }
    fn visit_i128<E: Error>(self, value: i128) -> Result<Value, E> {
        self.long_number(value as f64)
    }
    fn visit_u128<E: Error>(self, value: u128) -> Result<Value, E> {
        self.long_number(value as f64)
    }
    fn visit_f64<E: Error>(self, value: f64) -> Result<Value, E> {
        self.scalar(value)
    }
    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        self.count(value.len())?;
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        self.count(0)?;
        let mut list = Vec::new();
        while let Some(item) = items.next_element_seed(self)? {
            list.push(item);
        }
        Ok(list.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        self.count(0)?;
        let mut map = Mapping::new();
        while let Some(key) = entries.next_key_seed(self)? {
            if map.contains_key(&key) {
                return Err(A::Error::custom("duplicate key"));
            }
            let value = entries.next_value_seed(self)?;
            map.insert(key, value);
        }
        Ok(map.into())
    }

    /// A value with a tag of its own
    fn visit_enum<A: EnumAccess<'de>>(self, tagged: A) -> Result<Value, A::Error> {
        let (tag, content) = tagged.variant::<String>()?;
        if tag.is_empty() {
            return Err(A::Error::custom("empty tag"));
        }
        self.count(tag.len())?;
        let value = content.newtype_variant_seed(self)?;
        let tag = Tag::new(tag);
        Ok(Value::Tagged(Box::new(TaggedValue { tag, value })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_same_values_as_serde_yaml() {
        for text in [
            "",
            "a",
            "~",
            "{a: 1, b: [x, 'y', \"z\", 1.5, -3, 0x10, 0123, 1e3, .inf, yes, true, null, ~, '']}",
            "18446744073709551615",
            "-9223372036854775808",
            "340282366920938463463374607431768211456", // a float already
            "a: &x {b: 1}\nc: *x\nd: {<<: *x, e: 2}\n1: 2\n? [a, b]\n: {}\n",
            "a: !tag {b: 1}\nc: !!str 1\nd: !x\ne: !!int '3'\n",
            "a: |\n  [[[\n  {{\nb: >-\n  x\n  y\n",
            "- - - 1\n- {}\n- []\n",
            "{a: 1, a: 2}",
            "{[a]: 1, [a]: 2}",
            "a: 1\n---\nb: 2\n",
            "a: *nothing",
            "[1, 2",
            "a: b: c",
            "trojan://pw@a.example:443#[x]",
            "%YAML 1.1\n---\na",
            "\u{feff}a: 1",
        ] {
            let expected = serde_yaml::from_str::<Value>(text).ok();
            assert_eq!(parse(text).ok().map(|d| d.value), expected, "{text}");
        }
    }

    #[test]
    fn test_random_text_gives_the_same_values_as_serde_yaml() {
        const PARTS: [&str; 30] = [
            "a", "b: ", "- ", "\n", "\n  ", "[", "]", "{", "}", ", ", ": ", "? ", "&x ", "*x", "'",
            "\"", "#", " ", "1", "1e3", "~", "!t ", "!!str ", "|\n", "<<: ", "true", "\\", "%",
            "---\n", "é",
        ];
        let mut state = 1u64;
        let mut read = 0;
        for _ in 0..50_000 {
            let mut text = String::new();
            for _ in 0..12 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text += PARTS[(state >> 33) as usize % PARTS.len()];
            }
            let expected = serde_yaml::from_str::<Value>(&text).ok();
            read += usize::from(expected.is_some());
            assert_eq!(parse(&text).ok().map(|d| d.value), expected, "{text}");
        }
        assert!(read > 1_000, "{read}");
    }

    #[test]
    fn test_long_numbers() {
        for number in [
            "20240101123456789012",
            "-20240101123456789012",
            "0xffffffffffffffffff",
        ] {
            assert!(serde_yaml::from_str::<Value>(number).is_err());
            let document = parse(number).unwrap();
            assert!(document.has_long_number && document.value.is_number());
        }
        assert!(
            !parse("[1, 18446744073709551615, '20240101123456789012']")
                .unwrap()
                .has_long_number
        );
    }

    #[test]
    fn test_depth() {
        let nested = |open: &str, close: &str, depth: usize| {
            format!("x: {}{}", open.repeat(depth), close.repeat(depth))
        };
        for (open, close) in [("[", "]"), ("{a: ", "}"), ("[\n", "]\n"), ("[']', ", "]")] {
            // One level is the map around it.
            for (depth, works) in [(127, true), (128, false), (129, false)] {
                let text = nested(open, close, depth);
                assert_eq!(parse(&text).is_ok(), works, "{depth} {open}");
                assert_eq!(serde_yaml::from_str::<Value>(&text).is_ok(), works);
            }
            assert!(!nests_too_deeply(&nested(open, close, 128)));
            assert!(nests_too_deeply(&nested(open, close, 129)));
        }
        for text in [
            // Brackets that are text, or closed again
            "- a[[{\n- '[{['\n- \"[\"\n- |\n  [[\n- [a, {b: c}] # [[[\n".repeat(200),
            format!("x: [{}]", "[], ".repeat(100_000)),
            "vless://x@y?a=%20%20#[a {b\n".repeat(1_000),
        ] {
            assert!(!nests_too_deeply(&text), "{}", &text[..60]);
        }
        // These took minutes.
        for text in [
            "[".repeat(4_000_000),
            nested("{a: ", "}", 800_000),
            format!(
                "{}--- a",
                (0..300_000)
                    .map(|i| format!("%TAG !{i}! x\n"))
                    .collect::<String>()
            ),
        ] {
            assert_eq!(parse(&text).unwrap_err(), YamlError::TooLarge);
        }
    }

    #[test]
    fn test_aliases() {
        let list = |item: &str, count: usize| format!("[{}]", vec![item; count].join(", "));
        let text = format!("x: &x {}\ny: {}\n", list("1", 2_000), list("*x", 100));
        assert_eq!(parse(&text).unwrap().value["y"][99][1_999], 1);
        let long = "x".repeat(100_000);
        let mut laughs = "a0: &a0 [1, 1]\n".to_string();
        for i in 1..30 {
            laughs += &format!("a{i}: &a{i} [*a{0}, *a{0}]\n", i - 1);
        }
        for text in [
            format!("x: &x {}\ny: {}\n", list("1", 2_000), list("*x", 1_000)),
            format!("x: &x {long}\ny: {}\n", list("*x", 1_000)),
            format!("x: &x {{k: {long}}}\ny: {}\n", list("*x", 1_000)),
        ] {
            assert_eq!(parse(&text).unwrap_err(), YamlError::TooLarge);
        }
        // `serde_yaml` limits how often it follows an alias.
        assert!(parse(&laughs).is_err());
    }
}
