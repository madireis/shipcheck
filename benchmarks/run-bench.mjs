import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const binName = process.platform === "win32" ? "shipcheck.exe" : "shipcheck";
const binPath = path.join(root, "target", "release", binName);
if (!fs.existsSync(binPath)) {
  throw new Error(`Release binary not found at ${binPath}. Run \`cargo build --release\` first.`);
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "shipcheck-bench-"));
try {
  // Create a realistic 60-file vibe-coded Next.js + Supabase + Firebase + FastAPI fixture repo
  fs.mkdirSync(path.join(tmp, "supabase/migrations"), { recursive: true });
  fs.mkdirSync(path.join(tmp, "app/api/stripe-webhook"), { recursive: true });
  fs.mkdirSync(path.join(tmp, "src/components"), { recursive: true });
  fs.mkdirSync(path.join(tmp, "backend"), { recursive: true });

  fs.writeFileSync(path.join(tmp, "supabase/migrations/001_orders.sql"), "CREATE TABLE orders (id uuid primary key, user_id uuid, total_cents int);\n");
  fs.writeFileSync(path.join(tmp, "firestore.rules"), "rules_version = '2';\nservice cloud.firestore { match /databases/{db}/documents { match /{document=**} { allow read, write: if true; } } }\n");
  fs.writeFileSync(path.join(tmp, "app/api/stripe-webhook/route.ts"), "export async function POST(req: Request) { const body = await req.json(); return Response.json({ ok: true, id: body.id }); }\n");
  fs.writeFileSync(path.join(tmp, "src/lib-client.ts"), "export const adminKey = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n");
  fs.writeFileSync(path.join(tmp, "backend/app.py"), "import yaml\ncfg = yaml.load(raw_text)\napp.run(debug=True)\n");
  fs.writeFileSync(path.join(tmp, "package.json"), JSON.stringify({ name: "vibe-app", dependencies: { next: "15.0.0", "stripe-webhook-verify": "1.0.0" } }, null, 2));

  // Add 54 clean TypeScript/React components so total fixture = 60 realistic files
  for (let i = 0; i < 54; i++) {
    fs.writeFileSync(
      path.join(tmp, `src/components/Card${i}.tsx`),
      `export function Card${i}({ title, count }: { title: string; count: number }) {\n  return <section className="rounded-xl p-4"><h2>{title}</h2><p>{count}</p></section>;\n}\n`
    );
  }

  // Run 5 iterations and pick median elapsedMs
  const runs = [];
  let lastReport = null;
  for (let i = 0; i < 5; i++) {
    const res = spawnSync(binPath, ["scan", tmp, "--json"], { encoding: "utf8" });
    lastReport = JSON.parse(res.stdout);
    runs.push(lastReport.elapsedMs);
  }
  runs.sort((a, b) => a - b);

  const binKb = Number((fs.statSync(binPath).size / 1024).toFixed(1));
  const results = {
    measuredAt: new Date().toISOString().slice(0, 10),
    platform: `${process.platform}/${process.arch}`,
    externalCrates: 0,
    releaseBinaryKb: binKb,
    rulesCount: 15,
    fixtureFiles: lastReport.filesScanned,
    medianScanMs: runs[2],
    fixtureShipScore: lastReport.shipScore,
    findingsDetected: lastReport.findings.length,
    counts: lastReport.counts,
  };

  fs.writeFileSync(path.join(root, "benchmarks/results.json"), JSON.stringify(results, null, 2) + "\n", "utf8");
  console.log(JSON.stringify(results, null, 2));
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
