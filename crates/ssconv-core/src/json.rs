use crate::error::{Result, SsconvError};
use serde_json::Value;

/// Two-space indent, but arrays of plain values stay on one line, so that long domain lists do not
/// turn into 100,000 lines. Ends with a newline.
pub(crate) fn to_pretty(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_value(&mut out, value, 0)?;
    out.push('\n');
    Ok(out)
}

fn write_value(out: &mut String, value: &Value, depth: usize) -> Result<()> {
    match value {
        Value::Object(map) if !map.is_empty() => {
            out.push('{');
            for (index, (key, item)) in map.iter().enumerate() {
                start_line(out, index, depth + 1);
                write_plain(out, key)?;
                out.push_str(": ");
                write_value(out, item, depth + 1)?;
            }
            end_line(out, depth);
            out.push('}');
        }
        Value::Array(items) if items.iter().any(|v| v.is_object() || v.is_array()) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                start_line(out, index, depth + 1);
                write_value(out, item, depth + 1)?;
            }
            end_line(out, depth);
            out.push(']');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_plain(out, item)?;
            }
            out.push(']');
        }
        _ => write_plain(out, value)?,
    }
    Ok(())
}

fn start_line(out: &mut String, index: usize, depth: usize) {
    if index > 0 {
        out.push(',');
    }
    end_line(out, depth);
}

fn end_line(out: &mut String, depth: usize) {
    out.push('\n');
    out.extend(std::iter::repeat_n("  ", depth));
}

fn write_plain<T: serde::Serialize + ?Sized>(out: &mut String, value: &T) -> Result<()> {
    let text = serde_json::to_string(value)
        .map_err(|e| SsconvError::Generator(format!("json serialize: {e}")))?;
    out.push_str(&text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_to_pretty() {
        let value = json!({
            "z": [1, "a\"b", null, true],
            "a": {"empty": {}, "none": [], "deep": [{"k": 1}, [2, 3], 4]},
        });
        let text = to_pretty(&value).unwrap();
        assert_eq!(
            text,
            r#"{
  "z": [1, "a\"b", null, true],
  "a": {
    "empty": {},
    "none": [],
    "deep": [
      {
        "k": 1
      },
      [2, 3],
      4
    ]
  }
}
"#
        );
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), value);
        assert_eq!(to_pretty(&json!({})).unwrap(), "{}\n");
        assert_eq!(to_pretty(&json!("x")).unwrap(), "\"x\"\n");
    }
}
