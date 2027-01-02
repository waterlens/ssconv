//! End-to-end tests of hosted short links, over HTTP against a real server on loopback.

mod common;

use common::{Reply, Server, Upstream, request, ssconv};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const HK: &str = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@hk.example.com:8388#HK%201";
const JP: &str = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@jp.example.com:8388#JP%201";

/// Well-formed, but of no link.
const UNKNOWN_ID: &str = "abcdefghijkmnpqr";
const MAX_BODY: usize = 128 * 1024;

fn serve_command(home: &TempDir, args: &[&str]) -> Command {
    let mut command = ssconv(home.path());
    command.args(["serve", "--allow-private-ips"]).args(args);
    command
}

fn serve(home: &TempDir, args: &[&str]) -> Server {
    Server::start(|| serve_command(home, args))
}

/// Where links are without any setting, below the home directory.
fn default_dir(home: &TempDir) -> PathBuf {
    home.path().join(".local/share/ssconv/profiles")
}

fn get(server: &Server, path: &str) -> Reply {
    request("GET", &format!("{}{path}", server.base), &[], None)
}

/// A request to `/profiles/<id>` with an edit token.
fn manage(server: &Server, method: &str, id: &str, token: &str, body: Option<&Value>) -> Reply {
    request(
        method,
        &format!("{}/profiles/{id}", server.base),
        &[("Authorization", &format!("Bearer {token}"))],
        body.map(Value::to_string).as_deref(),
    )
}

fn post(server: &Server, body: &str) -> Reply {
    let headers = [("Content-Type", "application/json")];
    request(
        "POST",
        &format!("{}/profiles", server.base),
        &headers,
        Some(body),
    )
}

/// Store a request; returns the ID and the edit token.
#[track_caller]
fn create(server: &Server, body: &Value) -> (String, String) {
    let reply = post(server, &body.to_string());
    assert_eq!(reply.status, 201, "{}", reply.body);
    let answer = reply.json();
    let text = |key: &str| answer[key].as_str().unwrap().to_string();
    (text("id"), text("token"))
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).unwrap();
    entries.map(|entry| entry.unwrap().path()).collect()
}

// ---------------------------------------------------------------------------
// The life of a link
// ---------------------------------------------------------------------------

#[test]
fn a_link_lives_through_restart_update_and_delete() {
    let home = tempfile::tempdir().unwrap();
    let upstream = Upstream::start(&[("/sub", HK)]);
    let mut server = serve(&home, &[]);
    // `note` is no option of ours: what is stored is what was sent.
    let original = json!({
        "target": "clash",
        "subscriptions": [upstream.url("/sub")],
        "final_policy": "Proxy",
        "note": {"from": "a later version"},
    });
    let (id, token) = create(&server, &original);
    assert_eq!(id.len(), 16);
    assert!(
        id.chars()
            .all(|c| "abcdefghijkmnpqrstuvwxyz23456789".contains(c)),
        "{id}"
    );
    assert_eq!(token.len(), 43);
    assert!(
        token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "{token}"
    );
    assert_ne!(create(&server, &original).0, id);

    let stored = manage(&server, "GET", &id, &token, None);
    assert_eq!(stored.status, 200);
    let stored = stored.json();
    assert_eq!(stored["id"], *id);
    assert_eq!(stored["request"], original);
    let created_at = stored["created_at"].as_u64().unwrap();
    assert!(created_at > 1_700_000_000);
    assert_eq!(stored["updated_at"], created_at);

    let served = get(&server, &format!("/s/{id}"));
    assert_eq!(served.status, 200, "{}", served.body);
    assert_eq!(
        served.header("content-type"),
        Some("text/yaml; charset=utf-8")
    );
    assert_eq!(served.header("cache-control"), Some("no-store"));
    assert_eq!(
        served.header("subscription-userinfo"),
        Some("upload=1; download=2; total=3")
    );
    // The same as the request gives without a link
    let query = [("sub", upstream.url("/sub")), ("final", "Proxy".into())];
    let url = reqwest::Url::parse_with_params(&format!("{}/convert", server.base), &query).unwrap();
    let direct = request("GET", url.as_str(), &[], None);
    assert_eq!(served.body, direct.body);
    // Subscriptions are fetched every time.
    let fetched = upstream.requests().len();
    get(&server, &format!("/s/{id}"));
    assert_eq!(upstream.requests().len(), fetched + 1);
    // An edit link pasted into a client works: the token stays there.
    let edit_link = get(&server, &format!("/s/{id}#{token}"));
    assert_eq!(edit_link.body, served.body);

    server.stop();
    let mut server = serve(&home, &[]);
    assert_eq!(get(&server, &format!("/s/{id}")).body, served.body);
    assert_eq!(
        manage(&server, "GET", &id, &token, None).json()["request"],
        original
    );

    let changed = json!({"target": "sing-box", "subscriptions": [JP]});
    let updated = manage(&server, "PUT", &id, &token, Some(&changed));
    assert_eq!(updated.status, 200, "{}", updated.body);
    let updated = updated.json();
    assert_eq!(updated["id"], *id);
    assert!(updated["updated_at"].as_u64().unwrap() >= created_at);
    let stored = manage(&server, "GET", &id, &token, None).json();
    assert_eq!(stored["request"], changed);
    assert_eq!(stored["created_at"], created_at);
    assert_eq!(stored["updated_at"], updated["updated_at"]);
    let served = get(&server, &format!("/s/{id}"));
    assert_eq!(
        served.header("content-type"),
        Some("application/json; charset=utf-8")
    );
    assert!(served.body.contains("jp.example.com") && !served.body.contains("hk.example.com"));

    let deleted = manage(&server, "DELETE", &id, &token, None);
    assert_eq!((deleted.status, deleted.body.as_str()), (204, ""));
    for reply in [
        get(&server, &format!("/s/{id}")),
        manage(&server, "GET", &id, &token, None),
        manage(&server, "PUT", &id, &token, Some(&changed)),
        manage(&server, "DELETE", &id, &token, None),
    ] {
        assert_eq!(reply.status, 404, "{reply:?}");
    }
    server.stop();
    let server = serve(&home, &[]);
    assert_eq!(get(&server, &format!("/s/{id}")).status, 404);
}

#[test]
fn a_client_can_ask_for_another_target_and_nothing_else() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    let request_body = json!({"subscriptions": [HK], "final_policy": "Proxy",
        "rule_sets": [{"source": "geosite:google", "policy": "Proxy", "behavior": "domain"}]});
    let (id, token) = create(&server, &request_body);

    let plain = get(&server, &format!("/s/{id}"));
    assert_eq!(plain.status, 200);
    let sing_box = get(&server, &format!("/s/{id}?target=sing-box"));
    assert_eq!(sing_box.status, 200);
    assert!(sing_box.json()["outbounds"].is_array());
    assert_eq!(
        get(&server, &format!("/s/{id}?target=clash")).body,
        plain.body
    );
    // The app says which version of sing-box it has.
    let url = format!("{}/s/{id}?target=sing-box", server.base);
    let agent = "SFI/1.12.3 (1; sing-box 1.12.3; language en)";
    let old = request("GET", &url, &[("User-Agent", agent)], None);
    assert!(old.body.contains("download_detour") && !sing_box.body.contains("download_detour"));

    let unknown = get(&server, &format!("/s/{id}?target=surge"));
    assert_eq!(unknown.status, 400);
    for ignored in [
        "sub=ss://YWVzLTI1Ni1nY206cGFzcw@evil.example.com:1",
        "final=DIRECT",
        "q=eyJ9",
        "port=1",
        "ipv6_mode=strict-block",
    ] {
        let reply = get(&server, &format!("/s/{id}?{ignored}"));
        assert_eq!(reply.body, plain.body, "{ignored}");
    }

    // Xray, without rule files that would have to be fetched
    let simple = json!({"subscriptions": [HK]});
    manage(&server, "PUT", &id, &token, Some(&simple));
    let xray = get(&server, &format!("/s/{id}?target=v2ray"));
    assert_eq!(
        xray.header("content-type"),
        Some("application/json; charset=utf-8")
    );
    assert!(xray.json()["routing"].is_object());
    // Asking for a target changes nothing in the link.
    assert_eq!(
        manage(&server, "GET", &id, &token, None).json()["request"],
        simple
    );
}

// ---------------------------------------------------------------------------
// Access
// ---------------------------------------------------------------------------

#[test]
fn only_the_right_token_gives_access() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    let original = json!({"subscriptions": [HK]});
    let changed = json!({"subscriptions": [JP]}).to_string();
    let (id, token) = create(&server, &original);
    let (_, other_token) = create(&server, &original);

    let url = format!("{}/profiles/{id}", server.base);
    for method in ["GET", "PUT", "DELETE"] {
        let send = |authorization: Option<&str>| {
            let headers: Vec<_> = authorization
                .map(|value| ("Authorization", value))
                .into_iter()
                .collect();
            let body = (method == "PUT").then_some(changed.as_str());
            let reply = request(method, &url, &headers, body);
            assert!(!reply.body.contains("example.com"), "{}", reply.body);
            reply.status
        };
        for missing in [None, Some("Bearer"), Some("Bearer "), Some("Basic eDp5")] {
            assert_eq!(send(missing), 401, "{method} {missing:?}");
        }
        for wrong in [&token[1..], &other_token, &id, &token.to_lowercase()] {
            let status = send(Some(&format!("Bearer {wrong}")));
            assert_eq!(status, 403, "{method} {wrong}");
        }
        // In the URL it does not count.
        let in_query = request(method, &format!("{url}?token={token}"), &[], Some(&changed));
        assert_eq!(in_query.status, 401);
        let unknown = manage(&server, method, UNKNOWN_ID, &token, Some(&original));
        assert_eq!(unknown.status, 404, "{method}");
    }
    assert_eq!(
        manage(&server, "GET", &id, &token, None).json()["request"],
        original
    );

    for path in [
        UNKNOWN_ID,
        "..%2f..%2fetc%2fpasswd",
        &format!("..%2fprofiles%2f{id}"),
        &format!("{id}.json"),
        &id.to_uppercase(),
        &format!("{id}%00"),
        "%ff",
    ] {
        assert_eq!(get(&server, &format!("/s/{path}")).status, 404, "{path}");
        let reply = manage(&server, "GET", path, &token, None);
        assert_eq!(reply.status, 404, "{path}");
    }
}

/// Whoever has only the short link gets the config, but does not learn where it comes from.
#[test]
fn errors_of_a_short_link_say_nothing_about_the_request() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    let upstream = Upstream::start(&[("/hidden-ok", HK), ("/hidden-empty", "nothing here")]);
    let sub = |path: &str| json!([upstream.url(&format!("/{path}?hidden=1"))]);
    let rule_set = |source: &str, policy: &str| json!([{"source": source, "policy": policy, "behavior": "classical", "inline": true}]);
    let hidden_group = json!([
        {"name": "Proxy", "type": "select"}, {"name": "hidden-group", "type": "relay"}
    ]);
    for (request, status) in [
        (json!({"subscriptions": sub("hidden-none")}), 502),
        (json!({"subscriptions": sub("hidden-empty")}), 400),
        (
            json!({"subscriptions": ["http://hidden.invalid/hidden"]}),
            502,
        ),
        (
            json!({"subscriptions": sub("hidden-ok"),
                "rule_sets": rule_set(&upstream.url("/hidden.list"), "Proxy")}),
            502,
        ),
        (
            json!({"subscriptions": sub("hidden-ok"), "final_policy": "hidden-policy"}),
            400,
        ),
        (
            json!({"subscriptions": sub("hidden-ok"), "proxy_groups": hidden_group}),
            400,
        ),
    ] {
        let (id, _) = create(&server, &request);
        let reply = get(&server, &format!("/s/{id}?target=sing-box"));
        assert_eq!(reply.status, status, "{request}: {}", reply.body);
        assert!(!reply.body.is_empty());
        assert!(!reply.body.contains("hidden"), "{}", reply.body);
        assert!(!reply.body.contains("127.0.0.1"), "{}", reply.body);
        assert_eq!(reply.header("cache-control"), Some("no-store"));
    }
}

/// The lists that ssconv writes into the config are as private as the subscriptions.
#[test]
fn a_short_link_does_not_say_where_its_rules_are_from() {
    let home = tempfile::tempdir().unwrap();
    let upstream = Upstream::start(&[
        (
            "/SECRET2/rules.yaml",
            "payload: ['DOMAIN-SUFFIX,a.example', 'nonsense']",
        ),
        ("/SECRET2/SECRET5", "DOMAIN-SUFFIX,b.example\n"),
        ("/SECRET2/SECRET6/", "DOMAIN-SUFFIX,c.example\n"),
    ]);
    let server = serve(&home, &[]);
    let host = upstream.base.replace("http://", "");
    let list = |path: &str, inline: bool| {
        json!({
            "source": format!("http://user:SECRET1@{host}/SECRET2/{path}?token=SECRET3#SECRET4"),
            "policy": "Proxy", "behavior": "classical", "inline": inline,
        })
    };
    let request = |rule_sets: Value| json!({"subscriptions": [HK], "rule_sets": rule_sets});
    let all = ["rules.yaml", "SECRET5", "SECRET6/"].map(|path| list(path, true));
    let good = request(json!(all));
    let (id, _) = create(&server, &good);
    let (missing, _) = create(&server, &request(json!([list("SECRET7.list", true)])));
    let (unusable, _) = create(&server, &request(json!([list("SECRET7.mrs", true)])));
    for target in ["clash", "sing-box", "v2ray"] {
        for (id, status) in [(&id, 200), (&missing, 502), (&unusable, 400)] {
            if target == "clash" && status == 400 {
                continue;
            }
            let reply = get(&server, &format!("/s/{id}?target={target}"));
            assert_eq!(reply.status, status, "{target}: {}", reply.body);
            // With all headers, so also the warnings
            let all = format!("{reply:?}");
            assert!(!all.contains("SECRET"), "{target}: {all}");
            assert!(!all.contains(&host), "{target}: {all}");
        }
        let config = get(&server, &format!("/s/{id}?target={target}"));
        let warnings = config.header("x-ssconv-warnings").unwrap_or_default();
        assert_eq!(
            warnings.contains("rule set 1"),
            target != "clash",
            "{warnings}"
        );
        for text in ["a.example", "b.example", "c.example"] {
            assert!(config.body.contains(text), "{target}: {text}");
        }
    }

    // Each list keeps its own group and name.
    let clash = get(&server, &format!("/s/{id}?target=clash")).body;
    for rule in ["rules,rules", "rules-2,Custom", "rules-3,Custom-2"] {
        assert!(
            clash.contains(&format!("- RULE-SET,{rule}\n")),
            "{rule}: {clash}"
        );
    }

    // Whoever sends the request gets the names of v0.5.0, without credentials and queries.
    let parsed = serde_json::from_value(good).unwrap();
    let q = ssconv_core::request::encode_request(&parsed).unwrap();
    let own = get(&server, &format!("/convert?q={q}")).body;
    let base = upstream.base.replace([':', '.'], "-").replace("//", "");
    for rule in ["rules-yaml,rules", "SECRET5,SECRET5", "SECRET6,SECRET6"] {
        let rule = format!("- RULE-SET,{base}-SECRET2-{rule}\n");
        assert!(own.contains(&rule), "{rule}: {own}");
    }
    for secret in ["SECRET1", "SECRET3", "SECRET4"] {
        assert!(!own.contains(secret), "{secret}: {own}");
    }

    // A list that the client downloads has its URL in the config, but not in its name.
    let (id, _) = create(&server, &request(json!([list("rules.yaml", false)])));
    let clash: serde_yaml::Value =
        serde_yaml::from_str(&get(&server, &format!("/s/{id}")).body).unwrap();
    let providers = clash["rule-providers"].as_mapping().unwrap();
    let (name, provider) = providers.iter().next().unwrap();
    let name = name.as_str().unwrap();
    assert!(
        name.starts_with(&format!("{base}-SECRET2-rules-yaml-")),
        "{name}"
    );
    assert!(
        !name.contains("SECRET1") && !name.contains("SECRET3"),
        "{name}"
    );
    assert_eq!(provider["path"], format!("./ruleset/{name}.yaml"));
    assert!(provider["url"].as_str().unwrap().contains("SECRET3"));
}

/// Panels send the URL of the subscription, or the account, in some headers. A short link forwards only
/// the ones that are nothing but numbers.
#[test]
fn a_short_link_forwards_only_numbers_of_the_provider() {
    const ALL: [&str; 4] = [
        "subscription-userinfo",
        "profile-update-interval",
        "profile-web-page-url",
        "content-disposition",
    ];
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    let answer = |values: [&str; 4]| {
        let headers = ALL.iter().zip(values);
        let headers: String = headers
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect();
        let length = HK.len();
        format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {length}\r\n{headers}\r\n{HK}"
        )
    };
    const USAGE: &str = "upload=1; download=2; total=3; expire=4";
    let upstream = Upstream::start(&[
        (
            "/marzban/sub/TOKEN",
            &answer([
                USAGE,
                "12",
                "http://panel.example/sub/TOKEN",
                "attachment; filename=\"bob\"",
            ]),
        ),
        (
            "/odd",
            &answer([
                "upload=1; account=bob",
                "http://panel.example/",
                "https://panel.example/",
                "inline",
            ]),
        ),
    ]);
    for (path, shown) in [
        ("/marzban/sub/TOKEN", [Some(USAGE), Some("12"), None, None]),
        ("/odd", [None; 4]),
    ] {
        let request = json!({"subscriptions": [upstream.url(path)]});
        let (id, _) = create(&server, &request);
        for target in ["clash", "sing-box", "v2ray"] {
            let reply = get(&server, &format!("/s/{id}?target={target}"));
            assert_eq!(reply.status, 200, "{path}: {}", reply.body);
            assert_eq!(ALL.map(|name| reply.header(name)), shown, "{path}");
        }
        // Whoever has the URL gets all of them.
        let q = serde_json::from_value(request).unwrap();
        let q = ssconv_core::request::encode_request(&q).unwrap();
        let reply = get(&server, &format!("/convert?q={q}"));
        assert!(
            ALL.iter().all(|name| reply.header(name).is_some()),
            "{path}"
        );
    }
}

#[test]
fn errors_say_once_that_the_request_is_invalid() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    for body in [
        json!({"subscriptions": []}),
        json!({"subscriptions": 1}),
        json!({"subscriptions": ["ftp://x.example/"]}),
        json!({"subscriptions": [HK], "tailscale_outbounds": [{"name": ""}]}),
        json!({"subscriptions": [HK], "rule_sets": [{"source": "Clash:Apple", "policy": "Proxy", "behavior": "domain"}]}),
        json!({"subscriptions": [HK], "target": "sing-box", "sing_box_version": "1.11"}),
    ] {
        let reply = post(&server, &body.to_string());
        assert_eq!(reply.status, 400, "{body}");
        assert!(
            reply.body.starts_with("invalid request: "),
            "{}",
            reply.body
        );
        assert_eq!(
            reply.body.matches("invalid request").count(),
            1,
            "{}",
            reply.body
        );
    }

    let (id, _) = create(
        &server,
        &json!({"subscriptions": [HK], "final_policy": "Nowhere"}),
    );
    let url = format!("{}/s/{id}?target=sing-box", server.base);
    for agent in ["test", "sing-box 1.11.0"] {
        let reply = request("GET", &url, &[("User-Agent", agent)], None);
        assert_eq!(reply.status, 400);
        assert_eq!(
            reply.body.matches("invalid request: ").count(),
            1,
            "{}",
            reply.body
        );
    }
}

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

#[test]
fn bad_and_oversized_requests_are_refused() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    let good = json!({"subscriptions": [HK]});
    let (id, token) = create(&server, &good);
    let many = |count: usize, item: &dyn Fn(usize) -> Value| -> Value {
        (0..count).map(item).collect::<Vec<_>>().into()
    };
    let with = |key: &str, value: Value| {
        let mut request = good.clone();
        request[key] = value;
        request.to_string()
    };
    let rule = |_| json!({"source": "geosite:google", "policy": "Proxy", "behavior": "domain"});
    let group = |n| json!({"name": format!("G{n}"), "type": "select"});
    let outbound = |n| json!({"name": format!("ts-{n}")});
    let padded = |size: usize| {
        let text = good.to_string();
        format!("{text}{}", " ".repeat(size - text.len()))
    };

    for (body, status) in [
        (String::new(), 400),
        ("{".into(), 400),
        ("[]".into(), 400),
        ("{}".into(), 400),
        (r#"{"subscriptions": []}"#.into(), 400),
        (r#"{"subscriptions": "x"}"#.into(), 400),
        (with("target", json!("surge")), 400),
        (with("subscriptions", json!(["ftp://example.com/x"])), 400),
        (with("subscriptions", many(4, &|_| json!(HK))), 400),
        (with("rule_sets", many(101, &rule)), 400),
        (with("proxy_groups", many(51, &group)), 400),
        (with("tailscale_outbounds", many(11, &outbound)), 400),
        (padded(MAX_BODY + 1), 413),
    ] {
        let start: String = body.chars().take(80).collect();
        let created = post(&server, &body);
        assert_eq!(created.status, status, "{start}: {}", created.body);
        let content_type = created.header("content-type").unwrap();
        assert!(content_type.starts_with("text/plain"), "{content_type}");
        let url = format!("{}/profiles/{id}", server.base);
        let authorization = format!("Bearer {token}");
        let headers = [("Authorization", authorization.as_str())];
        let updated = request("PUT", &url, &headers, Some(&body));
        assert_eq!(updated.status, status, "{start}: {}", updated.body);
    }
    assert_eq!(
        manage(&server, "GET", &id, &token, None).json()["request"],
        good
    );
    assert_eq!(files(&default_dir(&home)).len(), 1);

    for body in [
        padded(MAX_BODY),
        with("subscriptions", many(3, &|_| json!(HK))),
        with("rule_sets", many(100, &rule)),
        with("proxy_groups", many(50, &group)),
        with("tailscale_outbounds", many(10, &outbound)),
    ] {
        let reply = post(&server, &body);
        assert_eq!(reply.status, 201, "{}", reply.body);
    }
}

/// A stored link must stay readable, whatever the server accepted.
#[test]
fn deeply_nested_requests_cannot_break_a_link() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    let (id, token) = create(&server, &json!({"subscriptions": [HK]}));
    let url = format!("{}/profiles/{id}", server.base);
    let authorization = format!("Bearer {token}");
    for depth in 120..=130 {
        let (open, close) = ("[".repeat(depth), "]".repeat(depth));
        let body = format!(r#"{{"subscriptions": ["{HK}"], "x": {open}{close}}}"#);
        let headers = [("Authorization", authorization.as_str())];
        let status = request("PUT", &url, &headers, Some(&body)).status;
        assert!([200, 400].contains(&status), "{depth}: {status}");
        let served = get(&server, &format!("/s/{id}"));
        assert_eq!(served.status, 200, "{depth}: {}", served.body);
    }
}

#[test]
fn the_number_of_links_is_limited() {
    let home = tempfile::tempdir().unwrap();
    let body = json!({"subscriptions": [HK]});
    let mut server = serve(&home, &["--max-profiles", "2"]);
    let (id, token) = create(&server, &body);
    create(&server, &body);
    let full = |server: &Server| post(server, &body.to_string()).status;
    assert_eq!(full(&server), 507);
    // The links that are there still work.
    assert_eq!(get(&server, &format!("/s/{id}")).status, 200);
    assert_eq!(manage(&server, "PUT", &id, &token, Some(&body)).status, 200);
    assert_eq!(manage(&server, "DELETE", &id, &token, None).status, 204);
    let (id, token) = create(&server, &body);
    assert_eq!(full(&server), 507);
    server.stop();

    let server = serve(&home, &["--max-profiles", "0"]);
    assert_eq!(full(&server), 507);
    assert_eq!(get(&server, &format!("/s/{id}")).status, 200);
    assert_eq!(manage(&server, "PUT", &id, &token, Some(&body)).status, 200);
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

#[test]
fn where_links_are_stored() {
    let body = json!({"subscriptions": [HK]});
    // Arguments and variables, all set at once below; each case leaves out the strongest.
    let all = ["--profile-dir", "STATE_DIRECTORY", "XDG_DATA_HOME", "HOME"];
    for first in 0..all.len() {
        let home = tempfile::tempdir().unwrap();
        let at = |path: &str| home.path().join(path);
        let server = Server::start(|| {
            let mut command = serve_command(&home, &[]);
            for setting in &all[first..] {
                match *setting {
                    "--profile-dir" => command.arg(setting).arg(at("explicit")),
                    "STATE_DIRECTORY" => {
                        let both = format!("{}:{}", at("state").display(), at("other").display());
                        command.env(setting, both)
                    }
                    "XDG_DATA_HOME" => command.env(setting, at("data")),
                    _ => command.env(setting, home.path()),
                };
            }
            command
        });
        let expected = match all[first] {
            "--profile-dir" => at("explicit"),
            "STATE_DIRECTORY" => at("state/profiles"),
            "XDG_DATA_HOME" => at("data/ssconv/profiles"),
            _ => default_dir(&home),
        };
        let (id, _) = create(&server, &body);
        assert_eq!(files(&expected), [expected.join(format!("{id}.json"))]);
        for other in ["explicit", "state", "other", "data", ".local"] {
            let other = at(other);
            assert_eq!(other.exists(), expected.starts_with(&other), "{other:?}");
        }
    }
}

#[cfg(unix)]
#[test]
fn stored_links_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    let dir = default_dir(&home);
    let check = |token: &str| {
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        let files = files(&dir);
        assert_eq!(files.len(), 1, "{files:?}");
        assert_eq!(mode(&files[0]), 0o600);
        let content = std::fs::read_to_string(&files[0]).unwrap();
        assert!(!content.contains(token));
    };
    let (id, token) = create(&server, &json!({"subscriptions": [HK]}));
    check(&token);
    let changed = json!({"subscriptions": [JP]});
    assert_eq!(
        manage(&server, "PUT", &id, &token, Some(&changed)).status,
        200
    );
    check(&token);
}

#[test]
fn a_damaged_file_affects_only_its_own_link() {
    let home = tempfile::tempdir().unwrap();
    let limit = ["--max-profiles", "2"];
    let mut server = serve(&home, &limit);
    let body = json!({"subscriptions": [HK]});
    let (broken, token) = create(&server, &body);
    let (intact, _) = create(&server, &body);
    let file = default_dir(&home).join(format!("{broken}.json"));
    std::fs::write(&file, "{\"format\"").unwrap();
    for reply in [
        get(&server, &format!("/s/{broken}")),
        manage(&server, "GET", &broken, &token, None),
    ] {
        assert_eq!(reply.status, 500, "{}", reply.body);
    }
    assert_eq!(get(&server, &format!("/s/{intact}")).status, 200);
    server.stop();

    // The next start sets it aside, so that it no longer counts, and keeps what is in it.
    let mut server = serve(&home, &limit);
    assert_eq!(get(&server, &format!("/s/{broken}")).status, 404);
    assert_eq!(get(&server, &format!("/s/{intact}")).status, 200);
    create(&server, &body);
    let aside = file.with_extension("json.damaged");
    assert_eq!(std::fs::read_to_string(aside).unwrap(), "{\"format\"");
    assert!(!file.exists());
    let log = server.stop();
    let warnings: Vec<&str> = log.lines().filter(|line| line.contains("WARN")).collect();
    assert_eq!(warnings.len(), 1, "{log}");
    assert!(warnings[0].contains("1 damaged"), "{log}");
    assert!(warnings[0].contains(default_dir(&home).to_str().unwrap()));
    assert!(!log.contains(&broken), "{log}");

    // Once is enough.
    assert!(!serve(&home, &limit).stop().contains("WARN"));
}

#[test]
fn without_a_usable_directory() {
    let home = tempfile::tempdir().unwrap();
    // A file where a directory is needed, which stops even root.
    let file = home.path().join("file");
    std::fs::write(&file, "").unwrap();

    let mut server = Server::start(|| {
        let mut command = serve_command(&home, &[]);
        command.env("STATE_DIRECTORY", &file);
        command
    });
    let body = json!({"subscriptions": [HK]});
    for reply in [
        post(&server, &body.to_string()),
        get(&server, &format!("/s/{UNKNOWN_ID}")),
        manage(&server, "GET", UNKNOWN_ID, "token", None),
        manage(&server, "PUT", UNKNOWN_ID, "token", Some(&body)),
        manage(&server, "DELETE", UNKNOWN_ID, "token", None),
    ] {
        assert_eq!(reply.status, 503, "{reply:?}");
        assert!(reply.body.contains("short links"), "{}", reply.body);
    }
    assert_eq!(get(&server, "/health").status, 200);
    let converted = get(
        &server,
        "/convert?sub=ss%3A%2F%2FYWVzLTI1Ni1nY206cA%40a.example%3A1",
    );
    assert_eq!(converted.status, 200, "{}", converted.body);
    let log = server.stop();
    assert!(log.contains("WARN"), "{log}");

    // A directory the user asked for has to work.
    let dir = file.join("profiles");
    let output = serve_command(&home, &["--listen", "127.0.0.1:0", "--profile-dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--profile-dir"), "{error}");
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

#[test]
fn logs_contain_no_secrets() {
    let home = tempfile::tempdir().unwrap();
    // Each secret has its own text, so that a failure says which one got out.
    let node = "trojan://secret-node-password@n.example.com:443#Node";
    let upstream = Upstream::start(&[
        ("/secret-sub-path", node),
        ("/secret-rule-path.list", "DOMAIN,a.example\nbad\n"),
    ]);
    let with_user = |user: &str, path: &str| {
        let base = upstream.base.replace("http://", "");
        format!("http://{user}:secret-url-password@{base}{path}")
    };
    let mut server = Server::start(|| {
        let mut command = serve_command(&home, &[]);
        command.env("RUST_LOG", "trace");
        command
    });

    let request_for = |sub: &str, rule: &str| {
        json!({
            "subscriptions": [with_user("secret-sub-user", sub), node],
            "rule_sets": [{"source": with_user("secret-rule-user", rule), "policy": "Proxy",
                "behavior": "classical", "inline": true}],
            "tailscale_outbounds": [{"name": "home", "auth_key": "tskey-auth-secret"}],
        })
    };
    let good = request_for(
        "/secret-sub-path?secret-sub-query=1",
        "/secret-rule-path.list?secret-rule-query=1",
    );
    let no_sub = request_for("/secret-missing", "/secret-rule-path.list");
    let no_rule = request_for("/secret-sub-path", "/secret-missing.list");

    let mut secrets = vec!["secret".to_string(), "tskey".to_string()];
    for (body, works) in [(&good, true), (&no_sub, false), (&no_rule, false)] {
        let (id, token) = create(&server, body);
        for target in ["clash", "sing-box", "v2ray"] {
            let reply = get(&server, &format!("/s/{id}?target={target}"));
            assert_eq!(reply.status == 200, works, "{target}: {}", reply.body);
        }
        manage(&server, "GET", &id, &token, None);
        manage(&server, "PUT", &id, &token, Some(body));
        manage(
            &server,
            "PUT",
            &id,
            &token,
            Some(&json!({"subscriptions": ["secret"]})),
        );
        manage(&server, "GET", &id, "secret-wrong-token", None);

        let parsed = serde_json::from_value(body.clone()).unwrap();
        let q = ssconv_core::request::encode_request(&parsed).unwrap();
        let reply = get(&server, &format!("/convert?q={q}"));
        assert_eq!(reply.status == 200, works, "{}", reply.body);
        for path in ["/convert", "/encode"] {
            get(&server, &format!("{path}?sub=secret&q2=secret"));
            get(&server, &format!("{path}?target=secret"));
        }
        assert_eq!(manage(&server, "DELETE", &id, &token, None).status, 204);
        get(&server, &format!("/s/{id}"));
        get(&server, &format!("/secret-unknown-page/{id}"));
        secrets.extend([id, token, q]);
    }
    post(&server, "{\"subscriptions\": [\"secret\"");
    post(&server, r#"{"subscriptions": [{"secret": 1}]}"#);

    let log = server.stop();
    // That the log is there at all
    for expected in ["TRACE", "/s/{id}", "/profiles/{id}", "fetching"] {
        assert!(log.contains(expected), "{expected}");
    }
    for secret in secrets {
        let line = log.lines().find(|line| line.contains(&secret));
        assert_eq!(line, None, "{secret}");
    }
}

// ---------------------------------------------------------------------------
// CORS: the page is on another port than the API
// ---------------------------------------------------------------------------

/// Without `--allow-private-ips`, which restricts the origins.
fn serve_public(home: &TempDir, args: &[&str]) -> Server {
    Server::start(|| {
        let mut command = ssconv(home.path());
        command.arg("serve").args(args);
        command
    })
}

const ORIGIN: (&str, &str) = ("Origin", "http://page.example:7695");

fn tokens(reply: &Reply, header: &str) -> Vec<String> {
    let value = reply.header(header).unwrap_or_default();
    value
        .split(',')
        .map(|item| item.trim().to_ascii_lowercase())
        .collect()
}

#[test]
fn preflight_requests_are_answered() {
    let home = tempfile::tempdir().unwrap();
    let server = serve_public(&home, &[]);
    for (path, method) in [
        ("/convert", "GET"),
        ("/encode", "GET"),
        ("/profiles", "POST"),
        (&format!("/profiles/{UNKNOWN_ID}"), "GET"),
        (&format!("/profiles/{UNKNOWN_ID}"), "PUT"),
        (&format!("/profiles/{UNKNOWN_ID}"), "DELETE"),
        (&format!("/s/{UNKNOWN_ID}"), "GET"),
    ] {
        let headers = [
            ORIGIN,
            ("Access-Control-Request-Method", method),
            (
                "Access-Control-Request-Headers",
                "authorization,content-type",
            ),
        ];
        let url = format!("{}{path}", server.base);
        let reply = request("OPTIONS", &url, &headers, None);
        assert!((200..300).contains(&reply.status), "{path}: {reply:?}");
        assert_eq!(reply.header("access-control-allow-origin"), Some("*"));
        assert_eq!(reply.header("access-control-allow-credentials"), None);
        let methods = tokens(&reply, "access-control-allow-methods");
        for method in ["get", "post", "put", "delete", "options"] {
            assert!(methods.iter().any(|m| m == method), "{methods:?}");
        }
        let allowed = tokens(&reply, "access-control-allow-headers");
        for header in ["authorization", "content-type"] {
            assert!(allowed.iter().any(|h| h == header), "{allowed:?}");
        }
    }
}

#[test]
fn a_page_elsewhere_can_read_answers_and_errors() {
    let home = tempfile::tempdir().unwrap();
    let server = serve_public(&home, &["--max-profiles", "1"]);
    let body = json!({"subscriptions": [HK]}).to_string();
    let (id, token) = create(&server, &json!({"subscriptions": [HK]}));
    let authorization = format!("Bearer {token}");
    let right = ("Authorization", authorization.as_str());
    let wrong = ("Authorization", "Bearer wrong");
    let profile = format!("/profiles/{id}");
    let unknown = format!("/profiles/{UNKNOWN_ID}");
    let large = " ".repeat(MAX_BODY + 1);
    for (method, path, header, body, status) in [
        ("GET", "/health", None, None, 200),
        ("GET", "/convert", None, None, 400),
        ("GET", "/convert?target=surge", None, None, 400),
        ("GET", &format!("/s/{id}"), None, None, 200),
        ("GET", &format!("/s/{UNKNOWN_ID}"), None, None, 404),
        ("POST", "/profiles", None, Some("{"), 400),
        ("POST", "/profiles", None, Some(&large), 413),
        ("POST", "/profiles", None, Some(&body), 507),
        ("GET", &profile, None, None, 401),
        ("GET", &profile, Some(wrong), None, 403),
        ("GET", &unknown, Some(right), None, 404),
        ("GET", &profile, Some(right), None, 200),
        ("PUT", &profile, Some(right), Some(&body), 200),
        ("DELETE", &profile, Some(right), None, 204),
    ]
        as [(&str, &str, Option<(&str, &str)>, Option<&str>, u16); 14]
    {
        let mut headers = vec![ORIGIN];
        headers.extend(header);
        let reply = request(method, &format!("{}{path}", server.base), &headers, body);
        assert_eq!(reply.status, status, "{method} {path}: {}", reply.body);
        assert_eq!(
            reply.header("access-control-allow-origin"),
            Some("*"),
            "{method} {path}"
        );
        assert_eq!(reply.header("access-control-allow-credentials"), None);
        let exposed = tokens(&reply, "access-control-expose-headers");
        for header in [
            "x-ssconv-warnings",
            "content-disposition",
            "subscription-userinfo",
            "profile-update-interval",
            "profile-web-page-url",
        ] {
            assert!(exposed.iter().any(|h| h == header), "{exposed:?}");
        }
    }
}

/// With access to private addresses, a page from anywhere could read them through the server.
#[test]
fn with_private_addresses_only_the_servers_own_page_can_read_answers() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home, &[]);
    let port = server.base.rsplit_once(':').unwrap().1;
    for (host, origin, allowed) in [
        ("127.0.0.1", "http://127.0.0.1:7695", true),
        ("127.0.0.1", "http://localhost:7695", true),
        ("localhost", "http://[::1]:7695", true),
        ("nas.example", "http://nas.example:7695", true),
        ("nas.example", "https://nas.example", true),
        ("127.0.0.1", "http://page.example", false),
        ("nas.example", "http://localhost:7695", false),
        ("nas.example", "http://evil-nas.example", false),
        ("nas.example", "http://nas.example.evil.example", false),
        ("nas.example", "null", false),
    ] {
        let host = format!("{host}:{port}");
        for (method, path) in [
            ("GET", "/health"),
            ("OPTIONS", "/profiles"),
            ("GET", "/s/x"),
        ] {
            let headers = [
                ("Host", host.as_str()),
                ("Origin", origin),
                ("Access-Control-Request-Method", "POST"),
            ];
            let reply = request(method, &format!("{}{path}", server.base), &headers, None);
            assert_eq!(
                reply.header("access-control-allow-origin"),
                allowed.then_some(origin),
                "{method} {path} at {host} from {origin}"
            );
            assert!(
                tokens(&reply, "vary").contains(&"origin".to_string()),
                "{reply:?}"
            );
        }
    }
}
