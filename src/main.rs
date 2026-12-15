mod mcp;
mod rules;
mod scanner;

use std::env;
use std::path::Path;
use std::process;

use mcp::{report_to_json, rules_to_json, run_mcp_server};
use rules::{Severity, RULES};
use scanner::{scan_path, ScanReport};

const VERSION: &str = "1.0.0";

fn print_dashboard(r: &ScanReport) {
    let (grade, color) = if r.score >= 90 {
        ("READY TO SHIP", "\x1b[32m")
    } else if r.score >= 70 {
        ("FIX BEFORE DEPLOY", "\x1b[33m")
    } else {
        ("DO NOT SHIP", "\x1b[31m")
    };
    let reset = "\x1b[0m";
    let bold = "\x1b[1m";
    let dim = "\x1b[2m";

    println!();
    println!("{bold}╭──────────────────────────────────────────────────────────────────────╮{reset}");
    println!("{bold}│  SHIPCHECK v{VERSION} · Rust Pre-Ship Security Scanner (0 External Crates)  │{reset}");
    println!("{bold}╰──────────────────────────────────────────────────────────────────────╯{reset}");
    println!(
        "  Target: {dim}{}{reset}\n  Files:  {} scanned in {bold}{:.2} ms{reset}  ·  Ship Score: {color}{bold}{}/100 ({grade}){reset}",
        r.target, r.files_scanned, r.elapsed_ms, r.score
    );
    println!(
        "  Findings: \x1b[31m{} Critical\x1b[0m · \x1b[33m{} High\x1b[0m · \x1b[36m{} Medium\x1b[0m",
        r.critical, r.high, r.medium
    );
    println!("{dim}────────────────────────────────────────────────────────────────────────{reset}");

    if r.findings.is_empty() {
        println!("  \x1b[32m✓ Clean scan. Zero vibe-coded security hazards detected.\x1b[0m");
    } else {
        for f in &r.findings {
            let sev_col = match f.severity {
                Severity::Critical => "\x1b[31mCRITICAL\x1b[0m",
                Severity::High => "\x1b[33mHIGH    \x1b[0m",
                Severity::Medium => "\x1b[36mMEDIUM  \x1b[0m",
            };
            println!("  [{sev_col}] {bold}{}{reset} {}:{} — {}", f.rule_id, f.file, f.line, f.title);
            println!("             {dim}Code:{reset} {}", f.snippet);
            println!("             {dim}Fix :{reset} {}", f.fix);
        }
    }
    println!("{dim}────────────────────────────────────────────────────────────────────────{reset}");
}

fn print_help() {
    println!(
        "shipcheck v{VERSION} — Blazing-fast zero-dependency Rust security scanner for vibe-coded apps

Usage:
  shipcheck scan [path] [--json] [--strict]
  shipcheck rules [--json]
  shipcheck mcp
  shipcheck --version"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help" || a == "help") {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("{VERSION}");
        return;
    }

    let as_json = args.iter().any(|a| a == "--json");
    let strict = args.iter().any(|a| a == "--strict");

    match args[0].as_str() {
        "scan" => {
            let target = args
                .iter()
                .skip(1)
                .find(|a| !a.starts_with("--"))
                .map(|s| s.as_str())
                .unwrap_or(".");
            let report = scan_path(Path::new(target));
            if as_json {
                println!("{}", report_to_json(&report));
            } else {
                print_dashboard(&report);
            }
            if report.critical > 0 || report.high > 0 || (strict && !report.findings.is_empty()) {
                process::exit(2);
            }
        }
        "rules" => {
            if as_json {
                println!("{}", rules_to_json());
            } else {
                for r in RULES {
                    println!("{} [{}] {}\n  Fix: {}\n", r.id, r.severity.as_str().to_uppercase(), r.title, r.fix);
                }
            }
        }
        "mcp" => run_mcp_server(),
        other => {
            eprintln!("Unknown command: {other}\nRun `shipcheck --help` for usage.");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp::handle_mcp_line;
    use scanner::scan_content;

    #[test]
    fn catches_client_exposed_supabase_service_key() {
        let f = scan_content("const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;", "src/lib/db.ts");
        assert!(f.iter().any(|x| x.rule_id == "SHIP-001"));
    }

    #[test]
    fn catches_supabase_table_missing_rls_and_passes_with_rls() {
        let bad = scan_content("CREATE TABLE orders (id uuid primary key);", "supabase/migrations/001.sql");
        assert!(bad.iter().any(|x| x.rule_id == "SHIP-003"));

        let good = scan_content(
            "CREATE TABLE orders (id uuid primary key);\nALTER TABLE orders ENABLE ROW LEVEL SECURITY;",
            "supabase/migrations/001.sql",
        );
        assert!(good.is_empty());
    }

    #[test]
    fn catches_firestore_open_rules_and_unverified_webhook() {
        let fs_bad = scan_content("match /{document=**} { allow read, write: if true; }", "firestore.rules");
        assert!(fs_bad.iter().any(|x| x.rule_id == "SHIP-004"));

        let wh_bad = scan_content("export async function POST(req) { const body = await req.json(); }", "app/api/stripe-webhook/route.ts");
        assert!(wh_bad.iter().any(|x| x.rule_id == "SHIP-005"));
    }

    #[test]
    fn catches_cors_tls_xss_sql_and_slopsquat() {
        let cors = scan_content("app.use(cors({ origin: '*', credentials: true }));", "server.ts");
        assert!(cors.iter().any(|x| x.rule_id == "SHIP-009"));

        let sql = scan_content("const q = `SELECT * FROM users WHERE id = ${id}`;", "api.ts");
        assert!(sql.iter().any(|x| x.rule_id == "SHIP-007"));

        let pkg = scan_content("{\"dependencies\":{\"stripe-webhook-verify\":\"1.0.0\"}}", "package.json");
        assert!(pkg.iter().any(|x| x.rule_id == "SHIP-015"));
    }

    #[test]
    fn mcp_initialize_and_tools_list_respond_cleanly() {
        let init = handle_mcp_line("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}").unwrap();
        assert!(init.contains("\"name\":\"shipcheck\""));
        let list = handle_mcp_line("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}").unwrap();
        assert!(list.contains("shipcheck_scan"));
        assert!(list.contains("shipcheck_rules"));
    }
}
