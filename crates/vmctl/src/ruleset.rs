//! Fail closed: before any VM starts, check that the isolation ruleset
//! (`configs/nftables/honeypot.nft`, ADR 0003) is loaded and still says what
//! it should. Reads `nft -j list table inet foiled`.
//!
//! This is not a general firewall model. It accepts the shipped table and
//! additions that cannot open a path out of a decoy, and refuses the rest.

use std::net::Ipv4Addr;

use serde_json::Value;

use crate::{Context, Error, Result};

/// The resolver and proxy namespace, the only place a decoy may connect to.
const SVC_NET: (u32, u8) = (u32::from_be_bytes([10, 85, 0, 0]), 29);
const DECOY_IF: &str = "foil-*";

struct Rule<'a> {
    chain: &'a str,
    expr: &'a [Value],
}

impl Rule<'_> {
    fn matches(&self) -> impl Iterator<Item = (&Value, &str, &Value)> {
        self.expr.iter().filter_map(|e| {
            let m = e.get("match")?;
            Some((m.get("left")?, m.get("op")?.as_str()?, m.get("right")?))
        })
    }

    fn iifname(&self) -> Option<(&str, &Value)> {
        self.matches()
            .find(|(l, _, _)| l["meta"]["key"] == "iifname")
            .map(|(_, op, r)| (op, r))
    }

    /// Could a packet from a decoy interface match this rule?
    fn may_match_decoy(&self) -> bool {
        match self.iifname() {
            Some(("==", Value::String(name))) => name.ends_with('*') || name.starts_with("foil-"),
            _ => true,
        }
    }

    fn is_from_decoy(&self) -> bool {
        self.iifname() == Some(("==", &Value::String(DECOY_IF.into())))
    }

    fn accepts(&self) -> bool {
        self.expr.iter().any(|e| e.get("accept").is_some())
    }

    /// Only statements this check understands. Anything else (a verdict map,
    /// a quota, `return`, `queue`, `notrack`) could decide a packet's fate in
    /// a way the walk below would miss.
    fn understood(&self) -> bool {
        const KNOWN: [&str; 9] = [
            "match", "counter", "log", "limit", "accept", "drop", "reject", "jump", "goto",
        ];
        self.expr.iter().all(|e| {
            e.as_object()
                .is_some_and(|o| o.len() == 1 && o.keys().all(|k| KNOWN.contains(&k.as_str())))
        })
    }

    /// Nothing but these statements, so the rule has no hidden condition.
    fn only(&self, allowed: &[&str]) -> bool {
        self.expr.iter().all(|e| {
            e.as_object()
                .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
        })
    }

    fn target(&self) -> Option<&str> {
        self.expr.iter().find_map(|e| {
            e.get("jump")
                .or_else(|| e.get("goto"))?
                .get("target")?
                .as_str()
        })
    }

    /// Only packets of connections something else already allowed.
    fn only_replies(&self) -> bool {
        self.matches().any(|(l, op, r)| {
            let ok = |v: &Value| matches!(v.as_str(), Some("established" | "related"));
            l["ct"]["key"] == "state"
                && matches!(op, "==" | "in")
                && match r {
                    Value::Array(a) => !a.is_empty() && a.iter().all(ok),
                    Value::Object(o) => o
                        .get("set")
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty() && a.iter().all(ok)),
                    v => ok(v),
                }
        })
    }

    fn only_to_services(&self) -> bool {
        self.matches().any(|(l, op, r)| {
            l["payload"]["protocol"] == "ip"
                && l["payload"]["field"] == "daddr"
                && op == "=="
                && r.as_str()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                    .is_some_and(|a| u32::from(a) & (u32::MAX << (32 - SVC_NET.1)) == SVC_NET.0)
        })
    }

    /// No condition other than the decoy interface itself. A rate limit is a
    /// condition: what is over the limit carries on to the next rule.
    fn is_unconditional_for_decoys(&self) -> bool {
        self.is_from_decoy()
            && self.matches().count() == 1
            && self.only(&["match", "counter", "log", "jump", "goto"])
    }
}

/// `fib saddr . iif oif missing`: the source is not routed back through the
/// interface the packet came in on.
fn is_reverse_path_check((left, op, right): (&Value, &str, &Value)) -> bool {
    let fib = &left["fib"];
    let has = |f: &str| {
        fib["flags"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == f))
    };
    op == "=="
        && right == &Value::Bool(false)
        && fib["result"] == "oif"
        && has("saddr")
        && has("iif")
        && !has("daddr")
}

/// Check the listing. `Ok` means a decoy interface can reach the resolver
/// and proxy, and nothing else.
pub fn verify(json: &str) -> Result<()> {
    let bad = |m: String| Err(Error(format!("isolation ruleset: {m}")));
    let v: Value = serde_json::from_str(json).context("isolation ruleset: nft listing")?;
    let items = v["nftables"]
        .as_array()
        .ok_or_else(|| Error::new("isolation ruleset: nft listing has no objects"))?;
    let ours = |o: &Value| o["family"] == "inet" && o["table"] == "foiled";

    // A dormant table is listed in full and filters nothing.
    let table = items
        .iter()
        .filter_map(|i| i.get("table"))
        .find(|t| t["family"] == "inet" && t["name"] == "foiled");
    match table {
        None => return bad("the table is missing".into()),
        Some(t) if t.get("flags").is_some_and(|f| !f.is_null()) => {
            return bad(format!("the table has flags: {}", t["flags"]));
        }
        Some(_) => {}
    }

    let chain = |name: &str| {
        items
            .iter()
            .filter_map(|i| i.get("chain"))
            .find(|c| ours(c) && c["name"] == name)
    };
    for (name, hook, policy) in [
        ("forward", "forward", Some("drop")),
        ("input", "input", None),
        ("raw_prerouting", "prerouting", None),
        ("nat_prerouting", "prerouting", None),
    ] {
        let Some(c) = chain(name) else {
            return bad(format!("chain {name} is missing"));
        };
        if c["hook"] != hook {
            return bad(format!("chain {name} is not on the {hook} hook"));
        }
        if let Some(p) = policy
            && c["policy"] != p
        {
            return bad(format!("chain {name} does not default to {p}"));
        }
    }
    for map in ["published_tcp", "published_udp"] {
        if !items
            .iter()
            .filter_map(|i| i.get("map"))
            .any(|m| ours(m) && m["name"] == map)
        {
            return bad(format!("map {map} is missing"));
        }
    }

    let rules: Vec<Rule> = items
        .iter()
        .filter_map(|i| i.get("rule"))
        .filter(|r| ours(r))
        .filter_map(|r| {
            Some(Rule {
                chain: r["chain"].as_str()?,
                expr: r["expr"].as_array()?,
            })
        })
        .collect();
    let in_chain = |name: &'static str| rules.iter().filter(move |r| r.chain == name);
    // A chain that ends in an unconditional drop, with nothing accepted.
    let drops = |name: &str| {
        let body = || rules.iter().filter(|r| r.chain == name);
        body().all(|r| r.understood() && !r.accepts() && r.target().is_none())
            && body().any(|r| {
                r.only(&["counter", "log", "drop"])
                    && r.expr.iter().any(|e| e.get("drop").is_some())
            })
    };

    // Walk each chain as the kernel would for a decoy's packet, until the
    // rule that drops everything still undecided.
    for (name, services_ok) in [("forward", true), ("input", false)] {
        let mut closed = false;
        for r in in_chain(name).filter(|r| r.may_match_decoy()) {
            if r.is_unconditional_for_decoys() && r.target().is_some_and(drops) {
                closed = true;
                break;
            }
            if !r.understood() {
                return bad(format!(
                    "chain {name} has a rule for decoys that this check cannot follow"
                ));
            }
            let safe = r.only_replies() || (services_ok && r.only_to_services());
            let opens = r.accepts() || r.target().is_some_and(|t| !drops(t));
            if opens && !safe {
                return bad(format!("chain {name} lets new decoy connections through"));
            }
        }
        if !closed {
            return bad(format!("chain {name} has no final drop for {DECOY_IF}"));
        }
    }
    // Decoy packets must meet the source check before anything can let them
    // skip the rest of the chain.
    let mut spoof = false;
    for r in in_chain("raw_prerouting").filter(|r| r.may_match_decoy()) {
        if !r.understood() || r.accepts() {
            break;
        }
        if r.is_from_decoy()
            && r.target().is_some_and(drops)
            && r.only(&["match", "counter", "log", "jump", "goto"])
            && r.matches().count() == 2
            && r.matches().any(is_reverse_path_check)
        {
            spoof = true;
            break;
        }
    }
    if !spoof {
        return bad("decoy source addresses are not checked".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn iif(name: &str) -> Value {
        json!({"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": name}})
    }
    fn daddr(ip: &str) -> Value {
        json!({"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": ip}})
    }
    fn replies() -> Value {
        json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}})
    }
    fn jump(to: &str) -> Value {
        json!({"jump": {"target": to}})
    }
    fn accept() -> Value {
        json!({"accept": null})
    }
    fn rule(chain: &str, expr: Vec<Value>) -> Value {
        json!({"rule": {"family": "inet", "table": "foiled", "chain": chain, "handle": 1, "expr": expr}})
    }
    fn base(name: &str, hook: &str, policy: &str) -> Value {
        json!({"chain": {"family": "inet", "table": "foiled", "name": name, "hook": hook, "policy": policy}})
    }

    /// The parts of the shipped table that matter here, as nft lists them.
    fn shipped() -> Vec<Value> {
        let mut v = vec![
            json!({"metainfo": {"json_schema_version": 1}}),
            json!({"table": {"family": "inet", "name": "foiled", "handle": 1}}),
            base("forward", "forward", "drop"),
            base("input", "input", "accept"),
            base("raw_prerouting", "prerouting", "accept"),
            base("nat_prerouting", "prerouting", "accept"),
            json!({"map": {"family": "inet", "table": "foiled", "name": "published_tcp"}}),
            json!({"map": {"family": "inet", "table": "foiled", "name": "published_udp"}}),
        ];
        for c in ["drop_egress", "drop_host", "drop_spoof", "drop_forward"] {
            v.push(rule(
                c,
                vec![
                    json!({"limit": {"rate": 20, "per": "second"}}),
                    json!({"log": {"prefix": "foiled drop: "}}),
                ],
            ));
            v.push(rule(c, vec![json!({"counter": {}}), json!({"drop": null})]));
        }
        v.extend([
            rule(
                "raw_prerouting",
                vec![
                    iif("foil-*"),
                    json!({"match": {"op": "==", "left": {"fib": {"result": "oif", "flags": ["saddr", "iif"]}}, "right": false}}),
                    jump("drop_spoof"),
                ],
            ),
            rule("input", vec![iif("foil-*"), replies(), accept()]),
            rule("input", vec![iif("foil-*"), jump("drop_host")]),
            rule("forward", vec![replies(), accept()]),
            rule("forward", vec![iif("eth0"), accept()]),
            rule("forward", vec![iif("foil-*"), daddr("10.85.0.2"), accept()]),
            rule("forward", vec![iif("foil-*"), daddr("10.85.0.3"), accept()]),
            rule("forward", vec![iif("foil-*"), jump("drop_egress")]),
            rule("forward", vec![jump("drop_forward")]),
        ]);
        v
    }

    fn check(items: Vec<Value>) -> Result<()> {
        verify(&json!({ "nftables": items }).to_string())
    }

    /// Insert `r` just before the final decoy drop in `chain`.
    fn with(chain: &str, r: Value) -> Vec<Value> {
        let mut v = shipped();
        let at = v
            .iter()
            .position(|i| i["rule"]["chain"] == chain && i["rule"]["expr"][1].get("jump").is_some())
            .unwrap();
        v.insert(at, r);
        v
    }

    #[test]
    fn the_shipped_table_passes() {
        assert_eq!(check(shipped()), Ok(()));
    }

    #[test]
    fn a_missing_or_open_table_is_refused() {
        assert!(check(vec![]).is_err());
        for empty in ["", "{}"] {
            // The agent recognises an egress failure by this prefix.
            let e = verify(empty).unwrap_err();
            assert!(e.0.starts_with("isolation ruleset"), "{e}");
        }
        let mut v = shipped();
        v[2]["chain"]["policy"] = json!("accept");
        assert!(check(v).unwrap_err().0.contains("default to drop"));
        for gone in ["drop_egress", "drop_host", "raw_prerouting", "forward"] {
            let v = shipped()
                .into_iter()
                .filter(|i| i["rule"]["chain"] != gone)
                .collect();
            assert!(check(v).is_err(), "without the rules of {gone}");
        }
    }

    #[test]
    fn rules_that_open_a_way_out_are_refused() {
        for r in [
            rule("forward", vec![iif("foil-*"), accept()]),
            rule("forward", vec![iif("foil-0a1b2c3d"), accept()]),
            rule("forward", vec![accept()]),
            rule("forward", vec![iif("foil-*"), daddr("192.0.2.1"), accept()]),
            rule("forward", vec![iif("foil-*"), daddr("10.85.1.2"), accept()]),
            rule("forward", vec![iif("*"), accept()]),
            rule("forward", vec![jump("operator_chain")]),
            rule("input", vec![iif("foil-*"), accept()]),
            rule("input", vec![iif("foil-*"), daddr("10.85.0.2"), accept()]),
        ] {
            let chain = r["rule"]["chain"].as_str().unwrap().to_string();
            assert!(check(with(&chain, r.clone())).is_err(), "{r}");
        }
    }

    #[test]
    fn rules_the_check_cannot_follow_are_refused() {
        let vmap = json!({"vmap": {"key": {"payload": {"protocol": "ip", "field": "daddr"}},
            "data": {"set": [["198.51.100.7", {"accept": null}]]}}});
        for chain in ["forward", "input"] {
            for e in [
                vmap.clone(),
                json!({"vmap": {"key": {"payload": {"protocol": "ip", "field": "daddr"}}, "data": "@m"}}),
                json!({"return": null}),
                json!({"queue": {"num": 1}}),
                json!({"quota": {"val": 1}}),
                json!({"ct count": {"val": 1}}),
            ] {
                let r = rule(chain, vec![iif("foil-*"), e]);
                assert!(check(with(chain, r.clone())).is_err(), "{r}");
            }
        }
    }

    #[test]
    fn a_closing_rule_with_a_limit_does_not_close() {
        for (chain, to) in [("forward", "drop_egress"), ("input", "drop_host")] {
            let mut v = shipped();
            for i in &mut v {
                if i["rule"]["chain"] == chain && i["rule"]["expr"][1]["jump"]["target"] == to {
                    *i = rule(
                        chain,
                        vec![
                            iif("foil-*"),
                            json!({"limit": {"rate": 20, "per": "second"}}),
                            jump(to),
                        ],
                    );
                }
            }
            assert!(check(v).is_err(), "{chain}");
        }
    }

    #[test]
    fn a_dormant_table_or_an_early_accept_is_refused() {
        let mut v = shipped();
        v[1]["table"]["flags"] = json!(["dormant"]);
        assert!(check(v).unwrap_err().0.contains("flags"));
        let v = shipped()
            .into_iter()
            .filter(|i| i.get("table").is_none())
            .collect();
        assert!(check(v).is_err());
        for early in [
            rule("raw_prerouting", vec![accept()]),
            rule("raw_prerouting", vec![iif("foil-*"), accept()]),
            rule(
                "raw_prerouting",
                vec![iif("foil-*"), json!({"notrack": null})],
            ),
        ] {
            let mut v = shipped();
            let at = v
                .iter()
                .position(|i| i["rule"]["chain"] == "raw_prerouting")
                .unwrap();
            v.insert(at, early.clone());
            assert!(check(v).is_err(), "{early}");
        }
    }

    #[test]
    fn only_a_strict_reverse_path_check_counts() {
        for (op, result, flags, right) in [
            ("==", "oif", vec!["daddr", "iif"], json!(false)),
            ("==", "oif", vec!["saddr"], json!(false)),
            ("==", "type", vec!["saddr", "iif"], json!(false)),
            ("!=", "oif", vec!["saddr", "iif"], json!(false)),
            ("==", "oif", vec!["saddr", "iif"], json!(true)),
        ] {
            let mut v = shipped();
            for i in &mut v {
                if i["rule"]["chain"] == "raw_prerouting" {
                    i["rule"]["expr"][1] = json!({"match": {"op": op,
                        "left": {"fib": {"result": result, "flags": flags}}, "right": right}});
                }
            }
            assert!(check(v).is_err(), "{op} {result} {flags:?}");
        }
    }

    #[test]
    fn a_new_state_in_the_reply_rule_is_refused() {
        let r = json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "new"]}});
        assert!(check(with("forward", rule("forward", vec![r, accept()]))).is_err());
        // Negation turns "established" into "everything else".
        let r = json!({"match": {"op": "!=", "left": {"ct": {"key": "state"}}, "right": "established"}});
        assert!(check(with("forward", rule("forward", vec![r, accept()]))).is_err());
    }

    #[test]
    fn harmless_additions_are_fine() {
        for r in [
            rule("forward", vec![iif("wg0"), accept()]),
            rule("forward", vec![iif("foil-*"), json!({"counter": {}})]),
            rule("forward", vec![iif("foil-*"), json!({"drop": null})]),
        ] {
            assert_eq!(check(with("forward", r.clone())), Ok(()), "{r}");
        }
    }
}
