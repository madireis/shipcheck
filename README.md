<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
  <img src="assets/logo-light.svg" alt="ShipCheck" width="320" />
</picture>

<h3>Blazing-fast zero-crate Rust pre-ship security scanner for vibe-coded apps.</h3>

<p>
  Catches missing Supabase Row Level Security, leaked <code>NEXT_PUBLIC_</code> secrets, open Firestore rules, unverified Stripe webhooks, wide-open CORS, and slopsquatted dependencies before you deploy.<br />
  <strong>0 external Cargo crates · Multi-threaded Rust · Native stdio MCP server · 100% local · Zero telemetry</strong>
</p>

<p>
  <strong>English</strong> ·
  <a href="docs/readme/README.zh-CN.md">简体中文</a> ·
  <a href="docs/readme/README.ja.md">日本語</a>
</p>

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-f59e0b?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Rust-2024%20(0%20crates)-dea584?style=flat-square" alt="Rust 2024 zero crates" />
  <img src="https://img.shields.io/badge/rules-15%20vibe--app%20checks-ef4444?style=flat-square" alt="15 rules" />
  <img src="https://img.shields.io/badge/MCP-native%20Rust%20stdio-38bdf8?style=flat-square" alt="Native Rust MCP" />
  <img src="https://img.shields.io/badge/works%20with-Claude%20Code%20%7C%20Codex%20%7C%20Cursor%20%7C%20Gemini%20CLI-111827?style=flat-square" alt="Works with coding agents" />
</p>

<p>
  <a href="#quick-start"><strong>Quick Start</strong></a> ·
  <a href="#before--after"><strong>Before / After</strong></a> ·
  <a href="#all-15-vibe-app-security-rules"><strong>15 Security Rules</strong></a> ·
  <a href="#native-rust-mcp-server"><strong>Rust MCP Server</strong></a> ·
  <a href="#benchmarks"><strong>Benchmarks</strong></a> ·
  <a href="https://madireis.github.io/shipcheck/"><strong>Website</strong></a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.png" />
  <img src="assets/hero-light.png" alt="ShipCheck — Zero-crate Rust pre-ship security scanner for vibe-coded apps" width="920" />
</picture>

</div>

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-madireis-shipcheck-2e5f0b26/badge.svg)](https://www.tensorblock.co/mcp/servers/github-madireis-shipcheck-2e5f0b26)

---

## Why ShipCheck Exists

Legacy enterprise SAST scanners were built for 2018 Java monoliths—they require Docker, cloud accounts, and 30+ seconds per run, yet still completely miss the exact breaches plaguing AI-built **Next.js + Supabase + Firebase + Stripe + FastAPI** apps:
* Shipping a Supabase table without `ENABLE ROW LEVEL SECURITY` (entire database readable by anyone with the anon key).
* Prefixing `SUPABASE_SERVICE_ROLE_KEY` or `STRIPE_SECRET` with `NEXT_PUBLIC_` / `VITE_` (shipping admin keys inside browser JS).
* Leaving `firestore.rules` set to `allow read, write: if true`.
* Parsing Stripe webhook JSON without `stripe.webhooks.constructEvent()`.
* Installing LLM-hallucinated slopsquatted npm/PyPI packages.

**ShipCheck** is a single stripped native Rust binary with **zero external Cargo crates (`[dependencies]` is completely empty)**, parallel multi-core scanning via `std::thread::scope`, a `0–100` Ship Score terminal dashboard, compact `--json` CI output, and a built-in **stdio MCP server** so Claude Code, Codex, Cursor, Gemini CLI, and OpenCode can scan and auto-patch your app before deploy.

---

## Quick Start

```bash
# Build & install locally (compiles in ~2s with 0 crates.io downloads!)
cargo install --git https://github.com/madireis/shipcheck

# Scan any repo and get a 0-100 Ship Score dashboard
shipcheck scan .

# Compact JSON output for CI pipelines & coding agents (exits 2 on critical/high)
shipcheck scan . --json

# List all 15 vibe-app security rules
shipcheck rules
```

### Connect to Claude Code, Codex, Cursor, Gemini CLI, or OpenCode

```bash
# Open Agent Skills
npx skills add madireis/shipcheck

# Native Rust stdio MCP server
claude mcp add shipcheck -- shipcheck mcp
codex mcp add shipcheck -- shipcheck mcp
```

<p align="center">
  <img src="assets/terminal-demo.svg" alt="ShipCheck scanning a 60-file vibe-coded SaaS app in milliseconds" width="860" />
</p>

---

## Before / After

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/before-after-dark.png" />
    <img src="assets/before-after-light.png" alt="Blind deploy / legacy SAST vs ShipCheck native Rust scanner" width="880" />
  </picture>
</p>

---

## All 15 Vibe-App Security Rules

| Rule ID | Severity | Vulnerability Caught |
| :--- | :---: | :--- |
| `SHIP-001` | Critical | Client-exposed secrets (`NEXT_PUBLIC_` / `VITE_` + `SERVICE_ROLE`, `STRIPE_SECRET`, `DATABASE_URL`, AI keys) |
| `SHIP-002` | Critical | Hardcoded live credentials (`sk_live_`, `sk-ant-api`, `sk-proj-`, `ghp_`, `AKIA...`, PEM private keys) |
| `SHIP-003` | Critical | Supabase / Postgres SQL migration creating tables without `ENABLE ROW LEVEL SECURITY` |
| `SHIP-004` | Critical | Firebase `firestore.rules` allowing `if true` unrestricted public access |
| `SHIP-005` | Critical | Payment / Stripe webhook handler parsing body without cryptographic signature verification |
| `SHIP-006` | Critical | Hardcoded JWT/auth secret fallback (`JWT_SECRET \|\| "dev"`) or `algorithms: ["none"]` |
| `SHIP-007` | Critical | SQL injection via JS template literals or Python f-strings |
| `SHIP-008` | Critical | Code/shell execution sinks (`eval`, `new Function`, `shell=True`, `pickle.loads`, interpolated `exec`) |
| `SHIP-009` | High | Wildcard CORS (`origin: "*"`) combined with `credentials: true` |
| `SHIP-010` | High | Disabled TLS verification (`rejectUnauthorized: false`, `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED`) |
| `SHIP-011` | High | Raw HTML XSS injection (`dangerouslySetInnerHTML`, `.innerHTML =`, `v-html=`) |
| `SHIP-012` | High | Unsafe YAML deserialization (`yaml.load` without `SafeLoader`) |
| `SHIP-013` | High | Tracked `.env` / `.env.production` file containing live secrets |
| `SHIP-014` | Medium | Hardcoded server `debug=True` / `DEBUG = True` |
| `SHIP-015` | Critical | Suspicious or commonly LLM-slopsquatted package names in `package.json` / `requirements.txt` |

> Suppress an intentional exception on a specific line with `shipcheck-ignore`.

---

## Native Rust MCP Server

Zero-dependency JSON-RPC 2.0 MCP server compiled straight into the `shipcheck` binary:

```json
{
  "mcpServers": {
    "shipcheck": {
      "command": "shipcheck",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed: `shipcheck_scan` and `shipcheck_rules`.

---

## Benchmarks

Reproduce locally after `cargo build --release` via `node benchmarks/run-bench.mjs` ([`benchmarks/results.json`](benchmarks/results.json)):

* **0 external Cargo crates** (`Cargo.toml` `[dependencies]` is empty)
* **Parallel multi-core Rust scanning** across a 60-file Next.js + Supabase + Firebase + FastAPI fixture app in milliseconds
* **Stripped standalone native binary** with zero runtime dependencies or network calls

## Try on Glama

You can inspect [ShipCheck on Glama](https://glama.ai/mcp/servers/@madireis/shipcheck) before installing locally to:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

<a href="https://glama.ai/mcp/servers/@madireis/shipcheck">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/@madireis/shipcheck/badge" alt="ShipCheck MCP server" />
</a>

## License

[MIT](LICENSE)
