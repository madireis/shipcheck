use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::rules::RULES;
use crate::scanner::{scan_path, ScanReport};

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn report_to_json(r: &ScanReport) -> String {
    let mut items = Vec::with_capacity(r.findings.len());
    for f in &r.findings {
        items.push(format!(
            "{{\"ruleId\":\"{}\",\"severity\":\"{}\",\"title\":\"{}\",\"file\":\"{}\",\"line\":{},\"snippet\":\"{}\",\"fix\":\"{}\"}}",
            f.rule_id,
            f.severity.as_str(),
            json_escape(f.title),
            json_escape(&f.file),
            f.line,
            json_escape(&f.snippet),
            json_escape(f.fix),
        ));
    }
    format!(
        "{{\"ok\":{},\"target\":\"{}\",\"filesScanned\":{},\"elapsedMs\":{:.2},\"shipScore\":{},\"counts\":{{\"critical\":{},\"high\":{},\"medium\":{}}},\"findings\":[{}]}}",
        r.critical == 0 && r.high == 0,
        json_escape(&r.target),
        r.files_scanned,
        r.elapsed_ms,
        r.score,
        r.critical,
        r.high,
        r.medium,
        items.join(",")
    )
}

pub fn rules_to_json() -> String {
    let mut items = Vec::with_capacity(RULES.len());
    for r in RULES {
        items.push(format!(
            "{{\"id\":\"{}\",\"severity\":\"{}\",\"title\":\"{}\",\"fix\":\"{}\"}}",
            r.id,
            r.severity.as_str(),
            json_escape(r.title),
            json_escape(r.fix),
        ));
    }
    format!("[{}]", items.join(","))
}

fn extract_json_str(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let pos = src.find(&needle)?;
    let rest = &src[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

fn extract_json_id(src: &str) -> String {
    if let Some(pos) = src.find("\"id\"") {
        let rest = &src[pos + 4..];
        if let Some(colon) = rest.find(':') {
            let after = rest[colon + 1..].trim_start();
            if after.starts_with('"') {
                if let Some(end) = after[1..].find('"') {
                    return format!("\"{}\"", &after[1..1 + end]);
                }
            } else {
                let num: String = after.chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
                if !num.is_empty() {
                    return num;
                }
            }
        }
    }
    "null".to_string()
}

pub fn handle_mcp_line(line: &str) -> Option<String> {
    let method = extract_json_str(line, "method")?;
    let id = extract_json_id(line);

    match method.as_str() {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"shipcheck\",\"version\":\"1.0.0\"}}}}}}",
            id
        )),
        "notifications/initialized" => None,
        "ping" => Some(format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{}}}}", id)),
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{{\"name\":\"shipcheck_scan\",\"description\":\"Run 15 blazing-fast Rust security checks for vibe-coded Next.js/Supabase/Firebase/Stripe/FastAPI apps.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"target\":{{\"type\":\"string\"}}}}}}}},{{\"name\":\"shipcheck_rules\",\"description\":\"List all 15 ShipCheck security rules and remediation guides.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{}}}}}}]}}}}",
            id
        )),
        "tools/call" => {
            let name = extract_json_str(line, "name").unwrap_or_default();
            let payload = match name.as_str() {
                "shipcheck_scan" => {
                    let target = extract_json_str(line, "target").unwrap_or_else(|| ".".to_string());
                    report_to_json(&scan_path(Path::new(&target)))
                }
                "shipcheck_rules" => rules_to_json(),
                _ => {
                    return Some(format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"Unknown tool: {}\"}}}}",
                        id,
                        json_escape(&name)
                    ));
                }
            };
            Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}",
                id,
                json_escape(&payload)
            ))
        }
        _ => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"Method not found: {}\"}}}}",
            id,
            json_escape(&method)
        )),
    }
}

pub fn run_mcp_server() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(reply) = handle_mcp_line(t) {
            let _ = writeln!(stdout, "{}", reply);
            let _ = stdout.flush();
        }
    }
}
