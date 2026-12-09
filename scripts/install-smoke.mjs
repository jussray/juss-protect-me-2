#!/usr/bin/env node
/**
 * Install smoke proof.
 *
 * Packs this package, installs the tarball into a clean-room consumer
 * directory (no repo files, no prior node_modules), and runs the installed
 * CLI's self-check (`--version` and `--help`). Proves the package is
 * installable from a clean state — not merely present in a checkout.
 *
 * Usage: npm run install:smoke
 * Exit code 0 = PASS. The scratch directory is always removed afterwards.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const binName = Object.keys(pkg.bin ?? {})[0];
if (!binName) {
  console.error("INSTALL SMOKE FAIL: package.json declares no bin entry");
  process.exit(1);
}

const scratch = join(root, ".install-smoke");
rmSync(scratch, { recursive: true, force: true });
mkdirSync(join(scratch, "consumer"), { recursive: true });

const run = (cmd, args, cwd) =>
  execFileSync(cmd, args, { cwd, stdio: "pipe", encoding: "utf8" });

try {
  const packOut = run("npm", ["pack", "--pack-destination", scratch], root);
  const tarball = packOut.trim().split("\n").pop().trim();
  run(
    "npm",
    [
      "install",
      "--prefix",
      join(scratch, "consumer"),
      join(scratch, tarball),
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
    ],
    root
  );
  const binPath = join(scratch, "consumer", "node_modules", ".bin", binName);
  if (!existsSync(binPath)) {
    throw new Error(`installed bin not found: ${binName}`);
  }
  const version = run(binPath, ["--version"], root).trim();
  if (!version.includes(pkg.version)) {
    throw new Error(
      `--version printed "${version}", expected it to contain ${pkg.version}`
    );
  }
  const help = run(binPath, ["--help"], root);
  if (help.trim().length < 20) {
    throw new Error("--help output suspiciously short");
  }
  console.log(
    `INSTALL SMOKE PASS: ${pkg.name}@${pkg.version} installed clean; ` +
      `\`${binName} --version\` -> ${version}; \`${binName} --help\` ok`
  );
} catch (err) {
  console.error("INSTALL SMOKE FAIL:", err.message);
  if (err.stdout) console.error(err.stdout);
  if (err.stderr) console.error(err.stderr);
  process.exitCode = 1;
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
