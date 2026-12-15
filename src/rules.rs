#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
        }
    }

    pub fn penalty(self) -> i32 {
        match self {
            Severity::Critical => 25,
            Severity::High => 10,
            Severity::Medium => 5,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub fix: &'static str,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub fix: &'static str,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "SHIP-001",
        severity: Severity::Critical,
        title: "Secret exposed to client bundle (NEXT_PUBLIC_ / VITE_)",
        fix: "Remove NEXT_PUBLIC_/VITE_ prefix and keep service-role, DB, Stripe, and AI keys strictly server-side.",
    },
    Rule {
        id: "SHIP-002",
        severity: Severity::Critical,
        title: "Hardcoded live provider API key or private key",
        fix: "Revoke the exposed credential immediately and load it from a server environment variable.",
    },
    Rule {
        id: "SHIP-003",
        severity: Severity::Critical,
        title: "Supabase/Postgres migration creates table without Row Level Security",
        fix: "Add `ALTER TABLE <name> ENABLE ROW LEVEL SECURITY;` and explicit tenant/user policies.",
    },
    Rule {
        id: "SHIP-004",
        severity: Severity::Critical,
        title: "Firebase Firestore rule allows unrestricted public access",
        fix: "Replace `if true` with `if request.auth != null && request.auth.uid == resource.data.userId`.",
    },
    Rule {
        id: "SHIP-005",
        severity: Severity::Critical,
        title: "Payment/Stripe webhook route missing signature verification",
        fix: "Verify `stripe-signature` via `stripe.webhooks.constructEvent(rawBody, sig, secret)` before trusting events.",
    },
    Rule {
        id: "SHIP-006",
        severity: Severity::Critical,
        title: "Hardcoded JWT/auth secret fallback or insecure algorithm",
        fix: "Fail fast on startup if auth secrets are unset and pin explicit algorithms (HS256/RS256/EdDSA).",
    },
    Rule {
        id: "SHIP-007",
        severity: Severity::Critical,
        title: "SQL injection via template or f-string interpolation",
        fix: "Use parameterized placeholders (`$1`, `?`) or bound ORM query builders.",
    },
    Rule {
        id: "SHIP-008",
        severity: Severity::Critical,
        title: "Dynamic code or shell execution sink",
        fix: "Remove eval/pickle/shell=True and pass explicit argument arrays.",
    },
    Rule {
        id: "SHIP-009",
        severity: Severity::High,
        title: "Wildcard CORS combined with credentials",
        fix: "Replace wildcard `*` origin with an explicit allowlist of trusted origins.",
    },
    Rule {
        id: "SHIP-010",
        severity: Severity::High,
        title: "TLS certificate verification disabled",
        fix: "Remove `rejectUnauthorized: false` / `verify=False` / `NODE_TLS_REJECT_UNAUTHORIZED=0`.",
    },
    Rule {
        id: "SHIP-011",
        severity: Severity::High,
        title: "Raw HTML injection sink (XSS risk)",
        fix: "Render structured JSX/text or sanitize untrusted HTML with DOMPurify before injection.",
    },
    Rule {
        id: "SHIP-012",
        severity: Severity::High,
        title: "Unsafe YAML deserialization (arbitrary object execution)",
        fix: "Use `yaml.safe_load(...)` or pass `Loader=yaml.SafeLoader`.",
    },
    Rule {
        id: "SHIP-013",
        severity: Severity::High,
        title: "Tracked .env file containing secret key values",
        fix: "Add `.env*` to `.gitignore`, commit only `.env.example`, and rotate exposed secrets.",
    },
    Rule {
        id: "SHIP-014",
        severity: Severity::Medium,
        title: "Server debug mode hardcoded enabled",
        fix: "Drive debug flags strictly from environment variables defaulting to false.",
    },
    Rule {
        id: "SHIP-015",
        severity: Severity::Critical,
        title: "Suspicious or commonly slopsquatted dependency name",
        fix: "Verify exact package name and publisher on npm/PyPI before installing.",
    },
];

pub fn rule_by_id(id: &str) -> &'static Rule {
    RULES.iter().find(|r| r.id == id).expect("known rule id")
}
