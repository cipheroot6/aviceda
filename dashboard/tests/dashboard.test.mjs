import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DASHBOARD_DIR = path.resolve(__dirname, "..");

test("dashboard package.json defines required scripts and Next.js 16", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(DASHBOARD_DIR, "package.json"), "utf8"));
  assert.ok(pkg.scripts.dev);
  assert.ok(pkg.scripts.build);
  assert.ok(pkg.scripts.lint);
  assert.ok(pkg.scripts.test);
  assert.match(pkg.dependencies.next, /^16\./);
});

test("all expected App Router pages exist", () => {
  const expectedPages = [
    "app/page.tsx",
    "app/live/page.tsx",
    "app/ai/page.tsx",
    "app/connections/page.tsx",
    "app/report/page.tsx",
    "app/report/[id]/page.tsx",
    "app/session/[id]/page.tsx",
    "app/settings/page.tsx",
    "app/threat-matrix/page.tsx",
    "app/upload/page.tsx",
  ];
  for (const rel of expectedPages) {
    assert.ok(
      fs.existsSync(path.join(DASHBOARD_DIR, rel)),
      `Missing expected route file: ${rel}`
    );
  }
});

test("lib/api.ts uses NEXT_PUBLIC_API_URL and NEXT_PUBLIC_WS_URL with localhost defaults", () => {
  const apiTs = fs.readFileSync(path.join(DASHBOARD_DIR, "lib/api.ts"), "utf8");
  assert.match(apiTs, /NEXT_PUBLIC_API_URL/);
  assert.match(apiTs, /NEXT_PUBLIC_WS_URL/);
  assert.match(apiTs, /\/ws\/stream/);
});

test("lib/liveStore.ts caps session store at 5000 and alert store at 10", () => {
  const storeTs = fs.readFileSync(path.join(DASHBOARD_DIR, "lib/liveStore.ts"), "utf8");
  assert.match(storeTs, /liveSessionsStore\.length > 5000/);
  assert.match(storeTs, /liveAlertsStore\.length > 10/);
});
