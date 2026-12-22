import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const env = { ...process.env };

const hasCmd = (cmd) => {
  const r = spawnSync(process.platform === "win32" ? "where" : "which", [cmd], { stdio: "ignore" });
  return r.status === 0;
};

function findWingetZig() {
  const local = process.env.LOCALAPPDATA ?? "";
  const link = path.join(local, "Microsoft", "WinGet", "Links", "zig.exe");
  if (existsSync(link)) return link;
  const pkgs = path.join(local, "Microsoft", "WinGet", "Packages");
  if (!existsSync(pkgs)) return null;
  for (const d of readdirSync(pkgs)) {
    if (!d.startsWith("zig.zig_")) continue;
    const base = path.join(pkgs, d);
    if (existsSync(path.join(base, "zig.exe"))) return path.join(base, "zig.exe");
    for (const sub of readdirSync(base)) {
      const p = path.join(base, sub, "zig.exe");
      if (existsSync(p)) return p;
    }
  }
  return null;
}

if (!env.CC_wasm32_unknown_unknown && !hasCmd("clang")) {
  // fall back to Zig's bundled clang when standalone LLVM clang is not installed
  let zigBin = hasCmd("zig") ? "zig" : process.platform === "win32" ? findWingetZig() : null;
  if (!zigBin) {
    console.error("Neither `clang` nor `zig` found in PATH (needed by zstd-sys for wasm32-unknown-unknown).");
    process.exit(1);
  }
  const shimDir = path.join(root, "target", "shims");
  mkdirSync(shimDir, { recursive: true });
  const ccJs = path.join(shimDir, "wasm-cc.mjs");
  writeFileSync(
    ccJs,
    `import { spawnSync } from "node:child_process";
const args = process.argv.slice(2).flatMap((a) => (a === "--target=wasm32-unknown-unknown" ? ["-target", "wasm32-freestanding"] : [a]));
const r = spawnSync(${JSON.stringify(zigBin)}, ["cc", ...args], { stdio: "inherit" });
process.exit(r.status ?? 1);
`,
  );
  if (process.platform === "win32") {
    const cc = path.join(shimDir, "wasm-cc.cmd");
    const ar = path.join(shimDir, "wasm-ar.cmd");
    writeFileSync(cc, `@echo off\r\n"${process.execPath}" "${ccJs}" %*\r\n`);
    writeFileSync(ar, `@echo off\r\n"${zigBin}" ar %*\r\n`);
    env.CC_wasm32_unknown_unknown = cc;
    env.AR_wasm32_unknown_unknown = ar;
  } else {
    const cc = path.join(shimDir, "wasm-cc.sh");
    const ar = path.join(shimDir, "wasm-ar.sh");
    writeFileSync(cc, `#!/bin/sh\nexec "${process.execPath}" "${ccJs}" "$@"\n`);
    writeFileSync(ar, `#!/bin/sh\nexec "${zigBin}" ar "$@"\n`);
    chmodSync(cc, 0o755);
    chmodSync(ar, 0o755);
    env.CC_wasm32_unknown_unknown = cc;
    env.AR_wasm32_unknown_unknown = ar;
  }
}

execFileSync("cargo", ["build", "--release", "--target", "wasm32-unknown-unknown"], { cwd: root, env, stdio: "inherit" });
const wasmPath = path.join(root, "target", "wasm32-unknown-unknown", "release", "ir_vrl_wasm.wasm");
const outDir = path.join(root, "pkg");
execFileSync("wasm-bindgen", ["--target", "nodejs", "--out-dir", outDir, wasmPath], { cwd: root, env, stdio: "inherit" });
console.log("Built @ir/vrl-wasm ->", outDir);
