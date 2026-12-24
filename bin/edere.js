#!/usr/bin/env node
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const pkgRoot = path.resolve(__dirname, "..");
const pyzPath = path.join(__dirname, "edere.pyz");
const cliSource = path.join(pkgRoot, "edere_eval", "cli.py");
const buildScript = path.join(pkgRoot, "scripts", "build_pyz.py");

function findPython() {
  const candidates = [process.env.EDERE_PYTHON, "python3", "python"].filter(Boolean);
  for (const cmd of candidates) {
    const check = spawnSync(cmd, ["-c", "import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)"], {
      stdio: "ignore",
    });
    if (!check.error && check.status === 0) return cmd;
  }
  return null;
}

const pythonCmd = findPython();
if (!pythonCmd) {
  process.stderr.write("edere: Python 3 is required (set EDERE_PYTHON to a Python 3 executable).\n");
  process.exit(1);
}

const args = process.argv.slice(2);

function runPyz(archive) {
  const result = spawnSync(pythonCmd, [archive, ...args], {
    stdio: "inherit",
    env: { ...process.env, EDERE_PYZ_PATH: archive },
  });
  if (result.error) {
    process.stderr.write(`edere: failed to launch Python 3: ${result.error.message}\n`);
    process.exit(1);
  }
  process.exit(result.status === null ? 1 : result.status);
}

if (fs.existsSync(pyzPath)) {
  runPyz(pyzPath);
}

if (fs.existsSync(cliSource)) {
  if (fs.existsSync(buildScript)) {
    let version = "0.0.0";
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(pkgRoot, "package.json"), "utf8"));
      if (pkg && pkg.version) version = String(pkg.version).replace(/[^0-9A-Za-z._-]/g, "_");
    } catch (_) {}
    const tmpPyz = path.join(os.tmpdir(), `edere-${version}.pyz`);
    const build = spawnSync(pythonCmd, [buildScript, tmpPyz], { stdio: "inherit" });
    if (build.error || build.status !== 0) {
      process.stderr.write("edere: failed to build the Python zipapp bundle.\n");
      process.exit(build.status === null ? 1 : build.status);
    }
    runPyz(tmpPyz);
  }

  const result = spawnSync(pythonCmd, [cliSource, ...args], {
    stdio: "inherit",
    cwd: pkgRoot,
    env: { ...process.env, PYTHONPATH: pkgRoot },
  });
  if (result.error) {
    process.stderr.write(`edere: failed to launch Python 3: ${result.error.message}\n`);
    process.exit(1);
  }
  process.exit(result.status === null ? 1 : result.status);
}

process.stderr.write("edere: bundled edere.pyz not found; reinstall the package or run scripts/build_pyz.py.\n");
process.exit(1);
