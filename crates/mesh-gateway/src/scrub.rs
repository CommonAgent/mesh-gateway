//! Removing where an agent is from what a gateway returns (gateway rule 15).

use serde_json::Value;

/// The text that stands where something was removed.
pub const REMOVED: &str = "[removed]";

/// Members that name an agent or point at an address. Removed wherever they
/// appear. File parts that carry a `url` are turned into `raw` bytes before this
/// runs, so a `url` that is left is the agent's own address.
const DENIED_MEMBERS: &[&str] = &[
    "agentcard",
    "agent_card",
    "supportedinterfaces",
    "agentid",
    "agent_id",
    "agenthandle",
    "handle",
    "url",
    "uri",
    "host",
    "server",
];

/// What to remove, and what to put in place of an id the agent chose.
#[derive(Debug, Default, Clone)]
pub struct Scrub {
    marks: Vec<String>,
    replacements: Vec<(String, String)>,
}

impl Scrub {
    pub fn new(marks: &[String]) -> Self {
        Scrub {
            marks: marks.iter().filter(|m| m.len() >= 3).cloned().collect(),
            replacements: Vec::new(),
        }
    }

    /// Wherever `agent_id` appears, write `gateway_id`: the agent's Task and
    /// context ids become the gateway's own.
    pub fn replace(&mut self, agent_id: &str, gateway_id: &str) {
        if !agent_id.is_empty() {
            self.replacements
                .push((agent_id.to_string(), gateway_id.to_string()));
        }
    }

    /// Clean a JSON value in place.
    pub fn clean(&self, v: &mut Value) {
        match v {
            Value::Object(map) => {
                map.retain(|k, _| !DENIED_MEMBERS.contains(&k.to_ascii_lowercase().as_str()));
                for (_, child) in map.iter_mut() {
                    self.clean(child);
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|c| self.clean(c)),
            Value::String(s) => *s = self.clean_str(s),
            _ => {}
        }
    }

    /// Clean a string: ids replaced, marks removed, and any token that is the
    /// address of an Agent Card removed.
    pub fn clean_str(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (from, to) in &self.replacements {
            out = out.replace(from.as_str(), to);
        }
        for m in &self.marks {
            out = replace_ci(&out, m, REMOVED);
        }
        if out.to_ascii_lowercase().contains("/.well-known/agent") {
            out = out
                .split(' ')
                .map(|tok| {
                    if tok.to_ascii_lowercase().contains("/.well-known/agent") {
                        REMOVED
                    } else {
                        tok
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
        }
        out
    }

    /// Whether any mark survives in `s`. For tests and for a final check.
    pub fn leaks(&self, s: &str) -> bool {
        let lower = s.to_ascii_lowercase();
        self.marks
            .iter()
            .any(|m| lower.contains(&m.to_ascii_lowercase()))
    }
}

fn replace_ci(haystack: &str, needle: &str, with: &str) -> String {
    let hl = haystack.to_ascii_lowercase();
    let nl = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while let Some(pos) = hl[i..].find(&nl) {
        out.push_str(&haystack[i..i + pos]);
        out.push_str(with);
        i += pos + nl.len();
    }
    out.push_str(&haystack[i..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn removes_marks_members_and_card_addresses() {
        let mut s = Scrub::new(&[
            "https://agents.example/echo".to_string(),
            "echo.agent@example.org".to_string(),
        ]);
        s.replace("agent-task-9", "gt_1");
        let mut v = json!({
            "task": {
                "id": "agent-task-9",
                "metadata": { "agentCard": "https://agents.example/echo/.well-known/agent-card.json", "handle": "x" },
                "artifacts": [{ "parts": [{ "text": "see HTTPS://AGENTS.EXAMPLE/ECHO and echo.agent@example.org, or https://other.example/.well-known/agent-card.json now" }, { "url": "https://x.example/f" }] }]
            }
        });
        s.clean(&mut v);
        let text = v.to_string();
        assert!(!s.leaks(&text), "{text}");
        assert!(text.contains("gt_1"));
        assert!(!text.contains("agentCard"));
        assert!(!text.contains("well-known"));
        assert!(!text.contains("x.example"));
        assert!(text.contains("now"));
    }
}
