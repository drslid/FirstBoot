//! Reads `nft -j list ruleset` and answers one question: would a new connection from the internet
//! reach this port? (The input hook only; Docker's published ports are handled by the caller.)

use serde_json::Value;

#[derive(Clone, Debug)]
pub struct Chain {
    pub family: String,
    pub table: String,
    pub name: String,
    pub hook: Option<String>,
    pub prio: i64,
    pub policy: Option<String>,
    pub rules: Vec<Vec<Value>>,
}

#[derive(Clone, Debug, Default)]
pub struct Ruleset {
    pub tables: Vec<(String, String)>,
    pub chains: Vec<Chain>,
}

/// What the firewall does with a new connection from the internet to a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Open,
    Closed,
    /// Only through this interface (the VPN).
    Interface(String),
    /// Only from some addresses.
    Limited,
}

pub fn parse(json: &str) -> Result<Ruleset, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let items = v
        .get("nftables")
        .and_then(|n| n.as_array())
        .ok_or("not an nftables listing")?;
    let mut rs = Ruleset::default();
    for item in items {
        if let Some(t) = item.get("table") {
            rs.tables.push((s(t, "family"), s(t, "name")));
        } else if let Some(c) = item.get("chain") {
            rs.chains.push(Chain {
                family: s(c, "family"),
                table: s(c, "table"),
                name: s(c, "name"),
                hook: c.get("hook").and_then(|h| h.as_str()).map(String::from),
                prio: c.get("prio").and_then(|p| p.as_i64()).unwrap_or(0),
                policy: c.get("policy").and_then(|p| p.as_str()).map(String::from),
                rules: Vec::new(),
            });
        } else if let Some(r) = item.get("rule") {
            let (fam, table, chain) = (s(r, "family"), s(r, "table"), s(r, "chain"));
            let exprs = r
                .get("expr")
                .and_then(|e| e.as_array())
                .cloned()
                .unwrap_or_default();
            if let Some(c) = rs
                .chains
                .iter_mut()
                .find(|c| c.family == fam && c.table == table && c.name == chain)
            {
                c.rules.push(exprs);
            }
        }
    }
    Ok(rs)
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

#[derive(Debug, PartialEq)]
enum Val {
    Num(u64),
    Str(String),
    Range(u64, u64),
}

fn values(v: &Value) -> Vec<Val> {
    match v {
        Value::Number(n) => n.as_u64().map(Val::Num).into_iter().collect(),
        Value::String(t) => vec![Val::Str(t.clone())],
        Value::Array(a) => a.iter().flat_map(values).collect(),
        Value::Object(o) => {
            if let Some(set) = o.get("set") {
                values(set)
            } else if let Some(Value::Array(r)) = o.get("range") {
                match (
                    r.first().and_then(|x| x.as_u64()),
                    r.get(1).and_then(|x| x.as_u64()),
                ) {
                    (Some(a), Some(b)) => vec![Val::Range(a, b)],
                    _ => vec![],
                }
            } else {
                vec![]
            }
        }
        _ => vec![],
    }
}

/// How one rule relates to "a new TCP or UDP connection from the internet to port N".
#[derive(Debug, PartialEq)]
enum Applies {
    Yes,
    No,
    Interface(String),
    Addresses,
}

#[derive(PartialEq)]
enum Action {
    Accept,
    Drop,
    Jump(String, bool),
    Return,
    None,
}

fn rule_applies(exprs: &[Value], proto: &str, port: u16) -> (Applies, Action) {
    let mut applies = Applies::Yes;
    let mut action = Action::None;
    for e in exprs {
        if let Some(m) = e.get("match") {
            let op = m.get("op").and_then(|o| o.as_str()).unwrap_or("==");
            let vals = m.get("right").map(values).unwrap_or_default();
            let left = m.get("left").cloned().unwrap_or(Value::Null);
            let negated = op == "!=";
            if let Some(p) = left.get("payload") {
                let (pp, field) = (s(p, "protocol"), s(p, "field"));
                match (pp.as_str(), field.as_str()) {
                    ("tcp" | "udp", "dport") => {
                        if pp != proto {
                            return (Applies::No, Action::None);
                        }
                        let hit = vals.iter().any(|v| match v {
                            Val::Num(n) => *n == port as u64,
                            Val::Range(a, b) => (*a..=*b).contains(&(port as u64)),
                            Val::Str(_) => false,
                        });
                        if hit == negated {
                            return (Applies::No, Action::None);
                        }
                    }
                    ("tcp" | "udp", _) => {
                        if pp != proto {
                            return (Applies::No, Action::None);
                        }
                    }
                    ("icmp" | "icmpv6" | "ip6", _) if pp.starts_with("icmp") => {
                        return (Applies::No, Action::None)
                    }
                    ("ip" | "ip6", "protocol" | "nexthdr") => {
                        let names: Vec<String> = vals
                            .iter()
                            .filter_map(|v| {
                                if let Val::Str(t) = v {
                                    Some(t.clone())
                                } else {
                                    None
                                }
                            })
                            .collect();
                        if !names.is_empty() && !names.iter().any(|n| n == proto) {
                            return (Applies::No, Action::None);
                        }
                    }
                    ("ip" | "ip6", "saddr") if !negated && applies == Applies::Yes => {
                        applies = Applies::Addresses;
                    }
                    _ => {}
                }
            } else if let Some(meta) = left.get("meta") {
                match s(meta, "key").as_str() {
                    "iif" | "iifname" => {
                        let names: Vec<String> = vals
                            .iter()
                            .filter_map(|v| {
                                if let Val::Str(t) = v {
                                    Some(t.clone())
                                } else {
                                    None
                                }
                            })
                            .collect();
                        if !negated && names.iter().all(|n| n == "lo") {
                            return (Applies::No, Action::None);
                        }
                        if !negated {
                            if let Some(n) = names.iter().find(|n| *n != "lo") {
                                applies = Applies::Interface(n.clone());
                            }
                        }
                    }
                    "l4proto" => {
                        let names: Vec<String> = vals
                            .iter()
                            .filter_map(|v| {
                                if let Val::Str(t) = v {
                                    Some(t.clone())
                                } else {
                                    None
                                }
                            })
                            .collect();
                        if !negated && !names.is_empty() && !names.iter().any(|n| n == proto) {
                            return (Applies::No, Action::None);
                        }
                    }
                    _ => {}
                }
            } else if let Some(ct) = left.get("ct") {
                if s(ct, "key") == "state" {
                    let names: Vec<String> = vals
                        .iter()
                        .filter_map(|v| {
                            if let Val::Str(t) = v {
                                Some(t.clone())
                            } else {
                                None
                            }
                        })
                        .collect();
                    if !negated && !names.iter().any(|n| n == "new") {
                        return (Applies::No, Action::None);
                    }
                } else if s(ct, "key") == "status" {
                    return (Applies::No, Action::None);
                }
            }
        } else if e.get("accept").is_some() {
            action = Action::Accept;
        } else if e.get("drop").is_some() || e.get("reject").is_some() {
            action = Action::Drop;
        } else if let Some(j) = e.get("jump").or_else(|| e.get("goto")) {
            action = Action::Jump(s(j, "target"), e.get("goto").is_some());
        } else if e.get("return").is_some() {
            action = Action::Return;
        }
    }
    (applies, action)
}

#[derive(Default)]
struct Walk {
    interface: Option<String>,
    limited: bool,
}

/// Result of one chain: Some(true) accepted, Some(false) dropped, None fell off the end (return).
fn eval_chain(
    rs: &Ruleset,
    chain: &Chain,
    proto: &str,
    port: u16,
    walk: &mut Walk,
    depth: u8,
) -> Option<bool> {
    for exprs in &chain.rules {
        let (applies, action) = rule_applies(exprs, proto, port);
        if applies == Applies::No {
            continue;
        }
        match action {
            Action::Accept => match applies {
                Applies::Yes => return Some(true),
                Applies::Interface(i) => walk.interface = Some(i),
                _ => walk.limited = true,
            },
            Action::Drop if applies == Applies::Yes => return Some(false),
            Action::Jump(target, goto) if applies == Applies::Yes && depth < 8 => {
                if let Some(next) = rs.chains.iter().find(|c| {
                    c.family == chain.family && c.table == chain.table && c.name == target
                }) {
                    match eval_chain(rs, next, proto, port, walk, depth + 1) {
                        Some(v) => return Some(v),
                        None if goto => return None,
                        None => {}
                    }
                }
            }
            Action::Return if applies == Applies::Yes => return None,
            _ => {}
        }
    }
    None
}

impl Ruleset {
    pub fn has_table(&self, family: &str, name: &str) -> bool {
        self.tables.iter().any(|(f, n)| f == family && n == name)
    }

    pub fn has_input_chains(&self) -> bool {
        self.chains
            .iter()
            .any(|c| c.hook.as_deref() == Some("input"))
    }

    /// The verdict for a new connection from the internet to `proto`/`port`, over every input base chain.
    pub fn input_verdict(&self, proto: &str, port: u16) -> Verdict {
        let mut chains: Vec<&Chain> = self
            .chains
            .iter()
            .filter(|c| c.hook.as_deref() == Some("input"))
            .collect();
        chains.sort_by_key(|c| c.prio);
        let mut interface: Option<String> = None;
        let mut limited = false;
        for c in chains {
            let mut walk = Walk::default();
            let accepted = match eval_chain(self, c, proto, port, &mut walk, 0) {
                Some(v) => v,
                None => c.policy.as_deref() != Some("drop"),
            };
            if !accepted {
                if walk.interface.is_some() {
                    interface = walk.interface;
                } else if walk.limited {
                    limited = true;
                } else {
                    return Verdict::Closed;
                }
            }
        }
        match (interface, limited) {
            (Some(i), _) => Verdict::Interface(i),
            (None, true) => Verdict::Limited,
            _ => Verdict::Open,
        }
    }

    /// True when something stops forwarded (DNAT'ed, Docker published) connections from outside:
    /// a `DOCKER-USER` chain with a drop, or a forward chain whose policy is drop with no blanket accept.
    pub fn forward_guarded(&self) -> bool {
        self.chains.iter().any(|c| {
            let drops = c.rules.iter().any(|r| {
                r.iter()
                    .any(|e| e.get("drop").is_some() || e.get("reject").is_some())
            });
            (c.name == "DOCKER-USER" && drops)
                || (c.hook.as_deref() == Some("forward")
                    && c.table != "filter"
                    && (drops || c.policy.as_deref() == Some("drop")))
        })
    }
}

#[cfg(test)]
pub const SAMPLE: &str = r#"{"nftables": [{"metainfo": {"version": "1.0.9", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "firstboot", "handle": 7}}, {"chain": {"family": "inet", "table": "firstboot", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}, {"chain": {"family": "inet", "table": "firstboot", "name": "forward", "handle": 2, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 3, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "lo"}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 4, "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 5, "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "invalid"}}, {"drop": null}]}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 6, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "protocol"}}, "right": "icmp"}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 8, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 10, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [80, 443]}}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 11, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 51820}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 12, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wg0"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 4000}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "firstboot", "chain": "input", "handle": 13, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "203.0.113.0", "len": 24}}}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 8080}}, {"accept": null}]}}]}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_input_chain_decides() {
        let rs = parse(SAMPLE).unwrap();
        assert!(rs.has_table("inet", "firstboot"));
        assert_eq!(rs.input_verdict("tcp", 22), Verdict::Open);
        assert_eq!(rs.input_verdict("tcp", 443), Verdict::Open);
        assert_eq!(rs.input_verdict("udp", 51820), Verdict::Open);
        assert_eq!(rs.input_verdict("udp", 22), Verdict::Closed);
        assert_eq!(rs.input_verdict("tcp", 3306), Verdict::Closed);
        assert_eq!(
            rs.input_verdict("tcp", 4000),
            Verdict::Interface("wg0".into())
        );
        assert_eq!(rs.input_verdict("tcp", 8080), Verdict::Limited);
    }

    #[test]
    fn no_chain_means_open() {
        let rs = parse(r#"{"nftables":[{"table":{"family":"ip","name":"nat"}}]}"#).unwrap();
        assert!(!rs.has_input_chains());
        assert_eq!(rs.input_verdict("tcp", 22), Verdict::Open);
        assert!(parse("nope").is_err());
    }

    #[test]
    fn a_drop_in_an_early_chain_wins() {
        let j = r#"{"nftables":[
          {"chain":{"family":"inet","table":"lock","name":"in","hook":"input","prio":-150,"policy":"accept"}},
          {"chain":{"family":"inet","table":"fb","name":"input","hook":"input","prio":0,"policy":"accept"}},
          {"rule":{"family":"inet","table":"lock","chain":"in","expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},
          {"rule":{"family":"inet","table":"lock","chain":"in","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":51820}},{"accept":null}]}},
          {"rule":{"family":"inet","table":"lock","chain":"in","expr":[{"drop":null}]}}]}"#;
        let rs = parse(j).unwrap();
        assert_eq!(rs.input_verdict("tcp", 22), Verdict::Closed);
        assert_eq!(rs.input_verdict("udp", 51820), Verdict::Open);
    }
}
