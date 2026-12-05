//! `cscli` output: decisions (bans) and allowlists.

use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub id: u64,
    pub value: String,
    pub scope: String,
    pub kind: String,
    pub origin: String,
    pub scenario: String,
    pub duration: String,
    pub reason: String,
}

/// `cscli decisions list -o json` prints `null` when there is nothing, else a list of alerts that hold decisions.
pub fn parse_decisions(text: &str) -> Vec<Decision> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return vec![];
    };
    let Some(alerts) = v.as_array() else {
        return vec![];
    };
    let st = |v: &Value, k: &str| v[k].as_str().unwrap_or("").to_string();
    alerts
        .iter()
        .flat_map(|a| {
            let scenario = st(a, "scenario");
            a["decisions"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(move |d| Decision {
                    id: d["id"].as_u64().unwrap_or(0),
                    value: st(&d, "value"),
                    scope: st(&d, "scope"),
                    kind: st(&d, "type"),
                    origin: st(&d, "origin"),
                    scenario: if d["scenario"].is_string() {
                        st(&d, "scenario")
                    } else {
                        scenario.clone()
                    },
                    duration: st(&d, "duration"),
                    reason: scenario.clone(),
                })
        })
        .collect()
}

/// A short plain-words description of where a ban comes from.
pub fn explain_origin(d: &Decision) -> String {
    match d.origin.as_str() {
        "cscli" => "added by hand on this server".into(),
        "CAPI" => format!("CrowdSec's shared list of attackers ({})", d.scenario),
        "lists" => format!("a public list ({})", d.scenario),
        "crowdsec" => format!("this server saw it attack ({})", d.scenario),
        "" => "unknown".into(),
        o => format!("{o} ({})", d.scenario),
    }
}

/// `cscli allowlists check <ip>` prints a line such as `192.0.2.1 is allowlisted by firstboot (...)` or `... is not allowlisted`.
pub fn allowlisted(text: &str) -> Option<String> {
    let t = text.to_lowercase();
    if t.contains("is allowlisted") && !t.contains("not allowlisted") {
        return text
            .lines()
            .find(|l| l.to_lowercase().contains("is allowlisted"))
            .map(|l| l.trim().to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_from_alerts() {
        let j = r#"[{"id":5,"scenario":"crowdsecurity/ssh-bf","decisions":[{"id":9,"value":"198.51.100.4","scope":"Ip","type":"ban","origin":"crowdsec","duration":"3h59m"}]},
                    {"id":6,"scenario":"manual 'ban' from 'x'","decisions":[{"id":10,"value":"192.0.2.1","scope":"Ip","type":"ban","origin":"cscli","duration":"23h","scenario":"manual 'ban' from 'x'"}]}]"#;
        let d = parse_decisions(j);
        assert_eq!(d.len(), 2);
        assert_eq!(
            (
                d[0].value.as_str(),
                d[0].scenario.as_str(),
                d[0].duration.as_str()
            ),
            ("198.51.100.4", "crowdsecurity/ssh-bf", "3h59m")
        );
        assert!(explain_origin(&d[1]).contains("by hand"));
        assert!(parse_decisions("null").is_empty());
        assert!(parse_decisions("garbage").is_empty());
    }

    #[test]
    fn allowlist_check() {
        assert!(allowlisted("192.0.2.1 is allowlisted by 'firstboot' (me)").is_some());
        assert!(allowlisted("192.0.2.1 is not allowlisted").is_none());
    }
}
