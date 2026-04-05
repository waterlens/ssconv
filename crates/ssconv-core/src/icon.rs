//! Icon resolution for proxy groups using blackmatrix7/ios_rule_script icon assets.
//!
//! Available icon styles:
//! - `color` — color-themed PNG icons
//! - `mini` — smaller mini-style PNG icons
//! - `qure` — Qure icon set PNG icons

const ICON_BASE: &str = "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/icon";

/// Supported icon styles.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum IconStyle {
    #[default]
    Color,
    Mini,
    Qure,
}

impl IconStyle {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "color" => Some(Self::Color),
            "mini" => Some(Self::Mini),
            "qure" => Some(Self::Qure),
            _ => None,
        }
    }

    fn dir(&self) -> &'static str {
        match self {
            Self::Color => "color",
            Self::Mini => "mini",
            Self::Qure => "qure",
        }
    }
}

/// Resolve an icon URL for a service/group name.
///
/// Lookup order:
/// 1. If `explicit_override` is `Some`, return it directly.
/// 2. Try to infer from the name using the given style.
/// 3. Return `None` if no match — conversion must not fail.
pub fn resolve_icon_url(
    name: &str,
    style: &IconStyle,
    explicit_override: Option<&str>,
) -> Option<String> {
    if let Some(url) = explicit_override {
        return Some(url.to_string());
    }
    infer_icon(name, style)
}

/// Infer an icon URL from a well-known service name.
fn infer_icon(name: &str, style: &IconStyle) -> Option<String> {
    let icon_name = normalize_icon_name(name)?;
    let dir = style.dir();
    Some(format!("{ICON_BASE}/{dir}/{icon_name}.png"))
}

/// Normalize a group/service name to a likely icon filename.
fn normalize_icon_name(name: &str) -> Option<&str> {
    let lower = name.to_lowercase();
    KNOWN_ICONS
        .iter()
        .find(|(key, _)| *key == lower)
        .map(|(_, canonical)| *canonical)
}

/// Known service-name to icon-filename mappings.
static KNOWN_ICONS: &[(&str, &str)] = &[
    ("apple", "Apple"),
    ("google", "Google"),
    ("microsoft", "Microsoft"),
    ("amazon", "Amazon"),
    ("netflix", "Netflix"),
    ("spotify", "Spotify"),
    ("youtube", "YouTube"),
    ("telegram", "Telegram"),
    ("twitter", "Twitter"),
    ("facebook", "Facebook"),
    ("instagram", "Instagram"),
    ("whatsapp", "WhatsApp"),
    ("discord", "Discord"),
    ("github", "GitHub"),
    ("openai", "OpenAI"),
    ("tiktok", "TikTok"),
    ("bilibili", "bilibili"),
    ("bahamut", "Bahamut"),
    ("steam", "Steam"),
    ("paypal", "PayPal"),
    ("slack", "Slack"),
    ("zoom", "Zoom"),
    ("twitch", "Twitch"),
    ("reddit", "Reddit"),
    ("linkedin", "Linkedin"),
    ("pinterest", "Pinterest"),
    ("disney", "Disney"),
    ("hbo", "HBO"),
    ("globalmedia", "GlobalMedia"),
    ("proxy", "Proxy"),
    ("direct", "DIRECT"),
    ("reject", "Reject"),
    ("auto", "Auto"),
    ("domestic", "Domestic"),
    ("china", "China"),
    ("global", "Global"),
    ("adobe", "Adobe"),
    ("cloudflare", "Cloudflare"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_explicit_override() {
        let url = resolve_icon_url("Apple", &IconStyle::Color, Some("https://custom/icon.png"));
        assert_eq!(url.unwrap(), "https://custom/icon.png");
    }

    #[test]
    fn test_resolve_known_name() {
        let url = resolve_icon_url("Apple", &IconStyle::Color, None);
        assert_eq!(
            url.unwrap(),
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/icon/color/Apple.png"
        );
    }

    #[test]
    fn test_resolve_case_insensitive() {
        let url = resolve_icon_url("apple", &IconStyle::Mini, None);
        assert!(url.unwrap().contains("/mini/Apple.png"));
    }

    #[test]
    fn test_resolve_unknown_returns_none() {
        let url = resolve_icon_url("SomeRandomThing", &IconStyle::Color, None);
        assert!(url.is_none());
    }

    #[test]
    fn test_resolve_qure_style() {
        let url = resolve_icon_url("Netflix", &IconStyle::Qure, None);
        assert!(url.unwrap().contains("/qure/Netflix.png"));
    }
}
