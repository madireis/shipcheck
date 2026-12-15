use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

use crate::rules::{rule_by_id, Finding, Severity};

const IGNORE_DIRS: &[&str] = &[
    "node_modules", ".git", "target", "dist", "build", ".next", "__pycache__", ".venv", "venv", "vendor",
];

const SCAN_EXTS: &[&str] = &[
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "py", "sql", "rules", "json", "txt", "go", "rs", "env", "yml", "yaml",
];

const SUSPICIOUS_PKGS: &[&str] = &[
    "stripe-webhook-verify", "supabase-auth-helpers-next", "fastapi-auth-jwt",
    "express-jwt-auth", "openai-utils", "langchain-openai-tools", "lodahs", "axois", "reqeusts",
];

#[derive(Debug)]
pub struct ScanReport {
    pub target: String,
    pub files_scanned: usize,
    pub elapsed_ms: f64,
    pub score: i32,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub findings: Vec<Finding>,
}

fn push_finding(out: &mut Vec<Finding>, rule_id: &'static str, file: &str, line: usize, snippet: &str) {
    let r = rule_by_id(rule_id);
    let trimmed = snippet.trim();
    let short: String = trimmed.chars().take(130).collect();
    out.push(Finding {
        rule_id: r.id,
        severity: r.severity,
        title: r.title,
        file: file.to_string(),
        line,
        snippet: short,
        fix: r.fix,
    });
}

fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*") || t.starts_with("--")
}

pub fn scan_content(content: &str, rel_path: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower_path = rel_path.to_lowercase();
    let file_name = Path::new(rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    let lines: Vec<&str> = content.lines().collect();

    // SHIP-013: Tracked .env file (excluding .env.example / .env.sample / .env.template)
    if (file_name == ".env" || file_name.starts_with(".env."))
        && !file_name.contains("example")
        && !file_name.contains("sample")
        && !file_name.contains("template")
    {
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                let ku = k.trim().to_uppercase();
                let vu = v.trim().trim_matches('"').trim_matches('\'');
                if (ku.contains("SECRET") || ku.contains("KEY") || ku.contains("TOKEN") || ku.contains("PASSWORD") || ku.contains("DATABASE_URL"))
                    && vu.len() >= 8
                    && !vu.contains("your-")
                    && !vu.contains("changeme")
                    && !vu.contains("placeholder")
                {
                    push_finding(&mut findings, "SHIP-013", rel_path, idx + 1, &format!("{}=***", k.trim()));
                    break;
                }
            }
        }
        return findings;
    }

    // SHIP-015: Suspicious / slopsquatted dependencies
    if file_name == "package.json" || file_name == "requirements.txt" {
        for (idx, line) in lines.iter().enumerate() {
            let ll = line.to_lowercase();
            for pkg in SUSPICIOUS_PKGS {
                if ll.contains(&format!("\"{}\"", pkg)) || ll.starts_with(pkg) {
                    push_finding(&mut findings, "SHIP-015", rel_path, idx + 1, line);
                }
            }
        }
        return findings;
    }

    // SHIP-003: Supabase / Postgres SQL migration creating table without RLS
    if lower_path.ends_with(".sql") {
        let up = content.to_uppercase();
        if up.contains("CREATE TABLE")
            && !up.contains("ENABLE ROW LEVEL SECURITY")
            && !content.contains("shipcheck-ignore")
        {
            let ln = lines
                .iter()
                .position(|l| l.to_uppercase().contains("CREATE TABLE"))
                .map(|i| i + 1)
                .unwrap_or(1);
            push_finding(&mut findings, "SHIP-003", rel_path, ln, lines.get(ln - 1).copied().unwrap_or("CREATE TABLE"));
        }
    }

    // SHIP-004: Open Firestore rules
    if file_name.contains("firestore") && lower_path.ends_with(".rules") {
        for (idx, line) in lines.iter().enumerate() {
            let ll = line.to_lowercase();
            if ll.contains("allow") && ll.contains("if true") && !line.contains("shipcheck-ignore") {
                push_finding(&mut findings, "SHIP-004", rel_path, idx + 1, line);
            }
        }
    }

    // SHIP-005: Unverified Stripe / payment webhook handler
    if lower_path.contains("webhook")
        && (content.contains("req.json") || content.contains("req.body") || content.contains("request.json"))
        && !content.contains("constructEvent")
        && !content.contains("stripe-signature")
        && !content.contains("timingSafeEqual")
        && !content.contains("verifyWebhook")
        && !content.contains("shipcheck-ignore")
    {
        push_finding(&mut findings, "SHIP-005", rel_path, 1, "Webhook route parses payload without cryptographic signature verification");
    }

    // SHIP-009: Wildcard CORS + credentials (file-level check)
    let low_all = content.to_lowercase();
    if ((low_all.contains("origin: '*'") || low_all.contains("origin: \"*\"") || low_all.contains("allow_origins=[\"*\"]") || low_all.contains("allow_origins=['*']"))
        && (low_all.contains("credentials: true") || low_all.contains("allow_credentials=true")))
        && !content.contains("shipcheck-ignore")
    {
        let ln = lines
            .iter()
            .position(|l| l.to_lowercase().contains("origin") && l.contains('*'))
            .map(|i| i + 1)
            .unwrap_or(1);
        push_finding(&mut findings, "SHIP-009", rel_path, ln, lines.get(ln - 1).copied().unwrap_or("CORS wildcard + credentials"));
    }

    // Line-by-line rules
    for (idx, line) in lines.iter().enumerate() {
        let ln = idx + 1;
        if is_comment_line(line) || line.contains("shipcheck-ignore") {
            continue;
        }
        if idx > 0 && lines[idx - 1].contains("shipcheck-ignore") {
            continue;
        }

        // SHIP-001: Client-exposed secrets
        let up = line.to_uppercase();
        if (up.contains("NEXT_PUBLIC_") || up.contains("VITE_") || up.contains("REACT_APP_"))
            && (up.contains("SERVICE_ROLE")
                || up.contains("STRIPE_SECRET")
                || up.contains("OPENAI_API_KEY")
                || up.contains("ANTHROPIC_API_KEY")
                || up.contains("DATABASE_URL")
                || up.contains("PRIVATE_KEY")
                || up.contains("JWT_SECRET"))
        {
            push_finding(&mut findings, "SHIP-001", rel_path, ln, line);
        }

        // SHIP-002: Hardcoded live secrets / keys
        if line.contains("sk_live_")
            || line.contains("sk-ant-api")
            || line.contains("sk-proj-")
            || line.contains("ghp_")
            || line.contains("-----BEGIN RSA PRIVATE KEY-----")
            || line.contains("-----BEGIN PRIVATE KEY-----")
            || (line.contains("AKIA") && line.len() >= 20)
        {
            push_finding(&mut findings, "SHIP-002", rel_path, ln, line);
        }

        // SHIP-006: Hardcoded JWT/auth secret fallback or alg=none
        if (up.contains("JWT_SECRET") || up.contains("AUTH_SECRET") || up.contains("SESSION_SECRET"))
            && (line.contains("|| \"") || line.contains("|| '") || line.contains("?? \"") || line.contains("?? '") || line.contains("or \"") || line.contains("or '"))
        {
            push_finding(&mut findings, "SHIP-006", rel_path, ln, line);
        }
        if line.contains("algorithms") && (line.contains("\"none\"") || line.contains("'none'")) {
            push_finding(&mut findings, "SHIP-006", rel_path, ln, line);
        }

        // SHIP-007: SQL interpolation
        let has_sql_verb = up.contains("SELECT ") || up.contains("DELETE FROM ") || up.contains("UPDATE ") || up.contains("INSERT INTO ");
        if has_sql_verb && ((line.contains('`') && line.contains("${")) || ((line.contains("f\"") || line.contains("f'")) && line.contains('{'))) {
            push_finding(&mut findings, "SHIP-007", rel_path, ln, line);
        }

        // SHIP-008: Dynamic exec / eval / shell=True / pickle.loads
        if line.contains("eval(")
            || line.contains("new Function(")
            || line.contains("shell=True")
            || line.contains("pickle.loads(")
            || (line.contains("exec(`") && line.contains("${"))
        {
            push_finding(&mut findings, "SHIP-008", rel_path, ln, line);
        }

        // SHIP-010: TLS verification disabled
        if line.contains("rejectUnauthorized: false")
            || line.contains("NODE_TLS_REJECT_UNAUTHORIZED")
            || line.contains("verify=False")
        {
            push_finding(&mut findings, "SHIP-010", rel_path, ln, line);
        }

        // SHIP-011: XSS sink
        if line.contains("dangerouslySetInnerHTML") || line.contains(".innerHTML =") || line.contains("v-html=") {
            push_finding(&mut findings, "SHIP-011", rel_path, ln, line);
        }

        // SHIP-012: Unsafe yaml.load
        if line.contains("yaml.load(") && !line.contains("SafeLoader") && !line.contains("safe_load") {
            push_finding(&mut findings, "SHIP-012", rel_path, ln, line);
        }

        // SHIP-014: Debug mode hardcoded on
        if line.contains("debug=True") || line.contains("DEBUG = True") {
            push_finding(&mut findings, "SHIP-014", rel_path, ln, line);
        }
    }

    findings
}

fn should_scan_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
    if name == ".env" || name.starts_with(".env.") || name == "package.json" || name == "requirements.txt" {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| SCAN_EXTS.contains(&e.to_lowercase().as_str()))
        .unwrap_or(false)
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(root) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if p.is_dir() {
            if !IGNORE_DIRS.contains(&name_str.as_ref()) {
                collect_files(&p, out);
            }
        } else if should_scan_file(&p) {
            out.push(p);
        }
    }
}

pub fn scan_path(target: &Path) -> ScanReport {
    let t0 = Instant::now();
    let abs = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let mut files = Vec::new();
    collect_files(&abs, &mut files);
    let files_scanned = files.len();

    let workers = thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8).max(1);
    let chunk_size = (files.len() + workers - 1) / workers;

    let mut all_findings: Vec<Finding> = if files.is_empty() {
        Vec::new()
    } else {
        thread::scope(|s| {
            let mut handles = Vec::new();
            for chunk in files.chunks(chunk_size.max(1)) {
                let root_ref = &abs;
                handles.push(s.spawn(move || {
                    let mut local = Vec::new();
                    for file in chunk {
                        if let Ok(meta) = fs::metadata(file) {
                            if meta.len() > 2 * 1024 * 1024 {
                                continue; // skip >2MB binaries/bundles
                            }
                        }
                        if let Ok(text) = fs::read_to_string(file) {
                            let rel = file
                                .strip_prefix(root_ref)
                                .unwrap_or(file)
                                .to_string_lossy()
                                .replace('\\', "/");
                            let rel_name = if rel.is_empty() {
                                file.file_name().unwrap_or_default().to_string_lossy().to_string()
                            } else {
                                rel
                            };
                            local.extend(scan_content(&text, &rel_name));
                        }
                    }
                    local
                }));
            }
            let mut merged = Vec::new();
            for h in handles {
                if let Ok(v) = h.join() {
                    merged.extend(v);
                }
            }
            merged
        })
    };

    all_findings.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)).then(a.rule_id.cmp(b.rule_id)));

    let mut critical = 0;
    let mut high = 0;
    let mut medium = 0;
    let mut penalty = 0;
    for f in &all_findings {
        match f.severity {
            Severity::Critical => critical += 1,
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
        }
        penalty += f.severity.penalty();
    }
    let score = (100 - penalty).clamp(0, 100);

    ScanReport {
        target: abs.to_string_lossy().to_string(),
        files_scanned,
        elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
        score,
        critical,
        high,
        medium,
        findings: all_findings,
    }
}
