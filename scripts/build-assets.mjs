import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateKpiHero,
  generateBeforeAfter,
  generateLogoLockup,
  generateTermDemo,
  generateSocialCard,
} from "../../launchcraft/src/index.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = path.join(root, "assets");
const bench = JSON.parse(fs.readFileSync(path.join(root, "benchmarks/results.json"), "utf8"));

generateLogoLockup(
  { name: "ShipCheck", badge: "RUST 0-CRATES", accent: "#f59e0b", accentSecondary: "#ef4444" },
  { outDir, prefix: "logo" }
);

generateKpiHero(
  {
    name: "shipcheck",
    repo: "madireis/shipcheck",
    headlinePrimary: "Pre-ship security for vibe-coded apps.",
    headlineSecondary: "Zero crates. Native Rust speed.",
    subtitle: "Catches missing Supabase RLS, leaked NEXT_PUBLIC_ secrets, open Firestore rules & unverified Stripe webhooks.",
    compatibility: "Single Rust binary + native stdio MCP server for Claude Code, Codex, Cursor, Gemini CLI & OpenCode",
    accent: "#f59e0b",
    metrics: [
      { label: "60-file app scan", value: `${bench.medianScanMs} ms`, note: `Multi-threaded std::thread::scope across ${bench.fixtureFiles} files.` },
      { label: "External crates", value: "0 crates", note: `${bench.releaseBinaryKb} KB stripped native binary. Zero supply-chain bloat.` },
      { label: "Vibe-app rules", value: "15 rules", note: "Supabase RLS, Firestore, Stripe, CORS, SQLi, XSS, slopsquatting." },
    ],
  },
  { outDir, prefix: "hero", scale: 2 }
);

generateBeforeAfter(
  {
    title: "Deploying AI-Built Apps: Enterprise SAST vs. ShipCheck",
    subtitle: "Built specifically for Next.js + Supabase + Firebase + Stripe + FastAPI stacks.",
    before: {
      badge: "BLIND DEPLOY / LEGACY SAST",
      headline: "Public DB & leaked keys in prod",
      metric: "30s+ & noisy",
      points: [
        "Generic SAST misses Supabase tables shipped without ENABLE ROW LEVEL SECURITY",
        "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY silently bundles into browser JS",
        "Unverified Stripe webhook routes accept forged payment-succeeded payloads",
        "Heavy JVM/Python scanners need Docker, cloud logins, and 30+ seconds per run",
      ],
    },
    after: {
      badge: "WITH SHIPCHECK (RUST)",
      headline: "Caught in milliseconds locally",
      metric: `${bench.medianScanMs} ms`,
      points: [
        "0 external Cargo crates — compiles in ~2s into a tiny native binary",
        "Flags missing RLS, open Firestore rules, leaked client secrets & CORS traps",
        "Outputs a 0–100 Ship Score dashboard + ~400-token --json fix list",
        "Native Rust stdio MCP server lets coding agents auto-patch before deploy",
      ],
    },
  },
  { outDir, prefix: "before-after", scale: 2 }
);

generateTermDemo(
  {
    title: "shipcheck — native Rust pre-ship security scanner (0 external crates)",
    width: 860,
    lines: [
      { type: "cmd", text: "shipcheck scan ./my-vibe-saas", delay: 0.2 },
      { type: "accent", text: `  Scanned 60 files in ${bench.medianScanMs} ms · Ship Score: ${bench.fixtureShipScore}/100 (DO NOT SHIP)`, delay: 0.9 },
      { type: "err", text: "  [CRITICAL] SHIP-001 src/lib-client.ts:1       — NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", delay: 1.5 },
      { type: "err", text: "  [CRITICAL] SHIP-003 supabase/001_orders.sql:1 — Table created without Row Level Security", delay: 2.1 },
      { type: "err", text: "  [CRITICAL] SHIP-004 firestore.rules:2         — allow read, write: if true", delay: 2.7 },
      { type: "err", text: "  [CRITICAL] SHIP-005 api/stripe-webhook.ts:1   — Missing constructEvent signature check", delay: 3.3 },
      { type: "err", text: "  [CRITICAL] SHIP-015 package.json:4            — Slopsquatted package: stripe-webhook-verify", delay: 3.9 },
      { type: "ok", text: "  -> Run via `shipcheck mcp` so Claude Code / Codex patches all findings automatically.", delay: 4.8 },
    ],
  },
  { outPath: path.join(outDir, "terminal-demo.svg") }
);

generateSocialCard(
  {
    name: "ShipCheck",
    repo: "madireis/shipcheck",
    tagline: "Zero-Crate Rust Pre-Ship Security Scanner for Vibe-Coded Apps",
    install: "cargo install --path . && shipcheck scan .",
    accent: "#f59e0b",
    stats: [`${bench.medianScanMs} ms Scan`, "0 External Crates", `${bench.releaseBinaryKb} KB Binary`, "Native Rust MCP"],
  },
  { outPath: path.join(outDir, "social-preview.png"), scale: 1 }
);

const siteHtml = `<!doctype html>
<html lang="en" class="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ShipCheck — Zero-Crate Rust Pre-Ship Security Scanner for Vibe-Coded Apps</title>
  <style>
    :root { --bg:#090d16; --surface:#111827; --border:rgba(148,163,184,0.16); --text:#f8fafc; --muted:#94a3b8; --accent:#f59e0b; --green:#34d399; }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { background:var(--bg); color:var(--text); font-family:Inter,system-ui,sans-serif; line-height:1.6; }
    .wrap { max-width:1040px; margin:0 auto; padding:0 24px 64px; }
    header { display:flex; justify-content:space-between; align-items:center; padding:22px 0; border-bottom:1px solid var(--border); }
    header img { height:40px; }
    .btn { background:var(--accent); color:#1c1917; font-weight:800; padding:10px 18px; border-radius:10px; text-decoration:none; font-size:14px; }
    .hero { text-align:center; padding:56px 0 32px; }
    h1 { font-size:clamp(34px,5.2vw,58px); font-weight:800; letter-spacing:-0.04em; line-height:1.08; }
    .hero p { color:var(--muted); max-width:670px; margin:16px auto 28px; font-size:18px; }
    .cmd { display:inline-block; background:var(--surface); border:1px solid var(--border); padding:14px 24px; border-radius:12px; font-family:monospace; color:var(--green); font-size:15px; }
    .frame { margin:32px 0; border-radius:16px; overflow:hidden; border:1px solid var(--border); }
    .frame img { width:100%; display:block; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <img src="../assets/logo-dark.svg" alt="ShipCheck" />
      <a class="btn" href="https://github.com/madireis/shipcheck">Star on GitHub</a>
    </header>
    <section class="hero">
      <h1>Pre-ship security for vibe-coded apps.<br />In ${bench.medianScanMs} milliseconds.</h1>
      <p>Zero-dependency Rust binary + native MCP server catching missing Supabase RLS, leaked NEXT_PUBLIC_ secrets, open Firestore rules, and unverified Stripe webhooks.</p>
      <div class="cmd">$ shipcheck scan .</div>
      <div class="frame"><img src="../assets/hero-dark.png" alt="ShipCheck Hero" /></div>
      <div class="frame"><img src="../assets/terminal-demo.svg" alt="ShipCheck Terminal Demo" /></div>
    </section>
  </div>
</body>
</html>`;
fs.mkdirSync(path.join(root, "site"), { recursive: true });
fs.writeFileSync(path.join(root, "site/index.html"), siteHtml, "utf8");
console.log("Generated LaunchCraft visuals and site/index.html for shipcheck.");
