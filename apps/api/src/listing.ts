export interface ListingEntry {
  path: string; type: string; mode: string; owner: string; group: string;
  size: number | null; mtime: string; linkTarget: string | null;
}

// perm [selinux/acl mark] links owner group size date time.frac tz name   (ls -laR --time-style=full-iso)
const ENTRY =
  /^([-dlcbpsD])([rwxsStTl-]{9})[.+@]?\s+\d+\s+(\S+)\s+(\S+)\s+(\d+(?:,\s*\d+)?)\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(?:\.(\d+))?\s+([+-]\d{4}) (.+)$/;

/** `<kind>_times.txt` from the acquisition script (find -printf '%A@ %C@ /%p\n'): path -> atime/ctime as ISO UTC; other lines are ignored */
export function parseTimes(text: string): Map<string, { atime: string; ctime: string }> {
  const out = new Map<string, { atime: string; ctime: string }>();
  const iso = (s: string) => new Date(Math.round(Number(s) * 1000)).toISOString();
  for (const raw of text.split("\n")) {
    const m = /^(\d+(?:\.\d+)?) (\d+(?:\.\d+)?) (\/.*)$/.exec(raw.replace(/\r$/, ""));
    if (m) out.set(m[3], { atime: iso(m[1]), ctime: iso(m[2]) });
  }
  return out;
}

export function parseListing(text: string): ListingEntry[] {
  const out: ListingEntry[] = [];
  let dir: string | null = null;
  for (const raw of text.split("\n")) {
    const line = raw.replace(/\r$/, "");
    const m = ENTRY.exec(line);
    if (!m) {
      // "/var/www/html:" starts a directory block; "total N", blanks and "ls: ..." errors are ignored
      if (line.startsWith("/") && line.endsWith(":")) dir = line.slice(0, -1) || "/";
      continue;
    }
    let name = m[10];
    let linkTarget: string | null = null;
    if (m[1] === "l" && name.includes(" -> ")) {
      const i = name.indexOf(" -> ");
      linkTarget = name.slice(i + 4);
      name = name.slice(0, i);
    }
    if (name === "." || name === "..") continue;
    // `ls -laR a_file a_dir` prints a file argument as one line with its full path and no header
    // shortcut: entries without an absolute header or an absolute name (relative-path listings) are ignored, upgrade if real listings need a base dir
    if (!name.startsWith("/") && dir === null) continue;
    const tz = m[9];
    const mtime = new Date(`${m[6]}T${m[7]}.${(m[8] ?? "").slice(0, 3).padEnd(3, "0")}${tz.slice(0, 3)}:${tz.slice(3)}`).toISOString();
    out.push({
      path: name.startsWith("/") ? name : dir === "/" ? "/" + name : `${dir}/${name}`,
      type: m[1] === "-" ? "f" : m[1],
      mode: m[1] + m[2],
      owner: m[3],
      group: m[4],
      size: m[5].includes(",") ? null : Number(m[5]), // device nodes print "major, minor"
      mtime,
      linkTarget,
    });
  }
  return out;
}
