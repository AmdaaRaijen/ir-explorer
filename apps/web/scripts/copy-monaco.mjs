// Monaco is served from our own origin (public/monaco/vs), never from a CDN: the team server may be air-gapped.
// Runs before `next dev` and `next build`; a stamp file makes it a no-op when the copy is current.
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

const pkgDir = path.resolve(import.meta.dirname, "../node_modules/monaco-editor"); // the package.json export map hides itself from require.resolve
const version = JSON.parse(readFileSync(path.join(pkgDir, "package.json"), "utf8")).version;
const dest = path.resolve(import.meta.dirname, "../public/monaco");
const stamp = path.join(dest, ".version");

if (existsSync(stamp) && readFileSync(stamp, "utf8") === version) process.exit(0);
rmSync(dest, { recursive: true, force: true });
mkdirSync(dest, { recursive: true });
cpSync(path.join(pkgDir, "min/vs"), path.join(dest, "vs"), { recursive: true });
writeFileSync(stamp, version);
console.log(`monaco-editor ${version} copied to public/monaco`);
