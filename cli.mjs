#!/usr/bin/env node
/**
 * Protect Me CLI.
 *
 * Usage:
 *   protect-me --help       Show this help.
 *   protect-me --version    Print the package version.
 *   protect-me check        Self-check: run the Shield classifier over a
 *                           clean request and a probe request and confirm
 *                           the verdicts differ as designed.
 */
import { readFileSync } from "node:fs";

const pkg = JSON.parse(
  readFileSync(new URL("./package.json", import.meta.url), "utf8")
);
const args = process.argv.slice(2);

const HELP = `protect-me ${pkg.version} — Protect Me: governance gate, edge shield,
intent-bound authority, evidence ledger, EXPAND hallways, and authorized
active counter-pressure for founder-run software portfolios.

Usage:
  protect-me --help       Show this help.
  protect-me --version    Print the package version.
  protect-me check        Run the install self-check (Shield classifier:
                          clean traffic vs probe traffic).

Modules are importable via the package exports map (./shield,
./artifact-boundary, ./evidence, ./hallway, ./authority,
./counter-pressure). The portfolio gate is \`npm run gate\`
(python3 gate/worlds_gate.py). Receipts are evidence, never
authorization.`;

if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  console.log(HELP);
} else if (args.includes("--version") || args.includes("-v")) {
  console.log(pkg.version);
} else if (args[0] === "check") {
  const { classify } = await import("./shield/shield.mjs");
  const clean = await classify({
    method: "GET",
    url: "/",
    userAgent: "Mozilla/5.0",
  });
  const probe = await classify({
    method: "GET",
    url: "/wp-admin",
    userAgent: "sqlmap",
  });
  const probePath = probe.checks.find((c) => c.check === "probe-path");
  console.log(
    `shield check: clean.notable=${clean.notable} probe.probe-path=${probePath?.result}`
  );
  if (clean.notable !== false || probePath?.result !== "DECOY") {
    console.error("CHECK FAIL");
    process.exit(1);
  }
  console.log("CHECK PASS");
} else {
  console.error(`unknown command: ${args[0]}\n\n${HELP}`);
  process.exit(2);
}
