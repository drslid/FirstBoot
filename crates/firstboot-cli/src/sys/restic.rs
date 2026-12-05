//! restic: the lines of `--json` output the commands need.

use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub id: String,
    pub time: String,
    pub host: String,
    pub paths: Vec<String>,
    pub tags: Vec<String>,
}

pub fn parse_snapshots(text: &str) -> Vec<Snapshot> {
    let Ok(Value::Array(a)) = serde_json::from_str::<Value>(text) else {
        return vec![];
    };
    let list = |v: &Value| {
        v.as_array()
            .map(|x| {
                x.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    a.iter()
        .map(|s| Snapshot {
            id: s["short_id"]
                .as_str()
                .or(s["id"].as_str())
                .unwrap_or("")
                .chars()
                .take(8)
                .collect(),
            time: s["time"].as_str().unwrap_or("").into(),
            host: s["hostname"].as_str().unwrap_or("").into(),
            paths: list(&s["paths"]),
            tags: list(&s["tags"]),
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub snapshot_id: String,
    pub files: u64,
    pub bytes: u64,
}

/// The last `{"message_type":"summary",...}` of `restic backup --json`.
pub fn parse_backup_summary(text: &str) -> Option<Summary> {
    text.lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["message_type"] == "summary")
        .map(|v| Summary {
            snapshot_id: v["snapshot_id"]
                .as_str()
                .unwrap_or("")
                .chars()
                .take(8)
                .collect(),
            files: v["total_files_processed"].as_u64().unwrap_or(0),
            bytes: v["total_bytes_processed"].as_u64().unwrap_or(0),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_and_summary() {
        let s = parse_snapshots(
            r#"[{"id":"abcdef0123456789","short_id":"abcdef01","time":"2026-12-05T01:00:00Z","hostname":"srv","paths":["/etc/firstboot"],"tags":["firstboot"]}]"#,
        );
        assert_eq!(
            (s[0].id.as_str(), s[0].paths[0].as_str()),
            ("abcdef01", "/etc/firstboot")
        );
        assert!(parse_snapshots("null").is_empty());
        let t = "{\"message_type\":\"status\",\"percent_done\":0.5}\n{\"message_type\":\"summary\",\"snapshot_id\":\"0123456789abcdef\",\"total_files_processed\":12,\"total_bytes_processed\":3400}\n";
        let sum = parse_backup_summary(t).unwrap();
        assert_eq!(
            (sum.snapshot_id.as_str(), sum.files, sum.bytes),
            ("01234567", 12, 3400)
        );
        assert!(parse_backup_summary("nothing").is_none());
    }
}
