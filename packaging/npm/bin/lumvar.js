#!/usr/bin/env node
// Launcher for the native `lumvar` binary, which npm installs from the
// platform package that matches this machine (an optional dependency).
"use strict";
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const pkg = `lumvar-${process.platform}-${process.arch}`;
const exe = process.platform === "win32" ? "lumvar.exe" : "lumvar";

let bin;
try {
  bin = path.join(path.dirname(require.resolve(`${pkg}/package.json`)), "bin", exe);
} catch {
  console.error(
    `lumvar: no prebuilt binary for ${process.platform}-${process.arch} (package ${pkg} is not installed).\n` +
      "Supported: macOS (arm64, x64), Linux glibc (x64, arm64), Windows x64.\n" +
      "If you installed with --omit=optional or --no-optional, reinstall without it.\n" +
      "Other platforms: build from source or use the shell installer from https://lumvar.veermickey.com/download/"
  );
  process.exit(1);
}

const r = spawnSync(bin, process.argv.slice(2), {
  stdio: "inherit",
  env: { ...process.env, LUMVAR_LAUNCHER: "npm" },
  windowsHide: true,
});
if (r.error) {
  console.error(`lumvar: failed to start ${bin}: ${r.error.message}`);
  process.exit(1);
}
if (r.signal) process.kill(process.pid, r.signal);
process.exit(r.status ?? 1);
