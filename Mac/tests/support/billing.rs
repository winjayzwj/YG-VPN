//! Stateful, additive control plane behind the test URLSession boundary.
use super::{fs, root, setting};
use crate::account_http::Reply;
use serde_json::{Value, json};

fn rows() -> Value {
    serde_json::from_slice(&fs::read(root().join("billing")).unwrap()).unwrap()
}
fn period() -> String {
    fs::read_to_string(root().join("month")).unwrap_or_else(|_| "2026-12".into())
}

pub(crate) fn totals(user: &str, node: &str) -> (u64, u64) {
    let rows = rows();
    let row = &rows[period()][user][node];
    (row[0].as_u64().unwrap_or(0), row[1].as_u64().unwrap_or(0))
}

pub(super) fn serve(path: &str, token: Option<&str>, body: Option<&[u8]>, mode: &str) -> Reply {
    let input: Value = body
        .map(|b| serde_json::from_slice(b).unwrap())
        .unwrap_or_default();
    let ok = |v: Value| Ok((200, serde_json::to_vec(&v).unwrap()));
    if path == "/api/v1/auth/login" {
        assert!(token.is_none());
        let id = &input["identifier"];
        return ok(
            json!({"accessToken":id,"refreshToken":id,"user":{"id":id,"username":"same"},"device":{"id":"mac"}}),
        );
    }
    if path == "/api/v1/auth/refresh" {
        assert!(token.is_none() && input["refreshToken"] == "alice");
        let user = if mode == "wrong-owner" {
            "bob"
        } else {
            "alice"
        };
        return ok(json!({"accessToken":"renewed","refreshToken":"rotated",
            "user":{"id":user},"device":{"id":"mac"}}));
    }
    if path == "/api/v1/client/traffic"
        && matches!(mode, "expired" | "wrong-owner")
        && token == Some("alice")
    {
        return Ok((401, br#"{"error":{"code":"token_expired"}}"#.to_vec()));
    }
    let user = match token.unwrap() {
        "renewed" => "alice",
        user => user,
    };
    assert!(matches!(user, "alice" | "bob"));
    let mut table = rows();
    let mut node = "";
    match path {
        "/api/v1/client/traffic" => {
            node = input["nodeId"].as_str().unwrap();
            assert!(matches!(node, "jp-1" | "jp-2"));
            let rx = input["rxDelta"].as_u64().unwrap();
            let tx = input["txDelta"].as_u64().unwrap();
            assert!(rx <= 500_000_000_000 && tx <= 500_000_000_000 && rx + tx > 0);
            assert_eq!(input.as_object().unwrap().len(), 3);
            let (a, b) = totals(user, node);
            table[period()][user][node] = json!([a + rx, b + tx]);
            setting("billing", &table.to_string());
            match mode {
                "lost-after-write" => {
                    return Err(crate::account_http::Failure {
                        code: -1001,
                        uploaded: true,
                    });
                }
                "failed-after-write" => {
                    return Ok((500, br#"{"error":{"code":"internal_error"}}"#.to_vec()));
                }
                _ => {}
            }
        }
        "/api/v1/client/sync" => assert!(body.is_none()),
        "/api/v1/auth/logout" => return ok(json!({"ok":true})),
        _ => panic!("unexpected billing route"),
    }
    let summary = |rx: u64, tx: u64| json!({"periodMonth":period(),"rxBytes":rx,"txBytes":tx,"totalBytes":rx+tx});
    let (a, b) = totals(user, "jp-1");
    let (c, d) = totals(user, "jp-2");
    let monthly = summary(a + c, b + d);
    if !node.is_empty() {
        let (rx, tx) = totals("alice", node);
        let (r, t) = totals("bob", node);
        let (rx, tx) = (rx + r, tx + t);
        return ok(
            json!({"ok":true,"userMonthly":monthly,"nodeMonthly":summary(rx,tx),"periodMonth":period()}),
        );
    }
    let item = |id: &str| json!({"id":id,"name":id,"proxies":[{"type":"socks5","name":id,"server":"example.test","port":1080}]});
    ok(
        json!({"user":{"id":user},"device":{"id":"mac"},"nodes":[item("jp-1"),item("jp-2")],
        "subscriptions":[{"id":1,"rawYaml":"sub.test:1080"}],"monthlyTraffic":monthly}),
    )
}
