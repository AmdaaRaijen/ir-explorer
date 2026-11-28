import { describe, expect, it } from "vitest";
import { parseListing, parseTimes } from "../src/listing.js";

const SAMPLE = `/var/www/html:
total 8
drwxr-xr-x.  3 root   root     21 2025-12-01 10:00:00.123456789 +0700 .
drwxr-xr-x.  4 root   root     30 2025-12-01 10:00:00.000000000 +0700 ..
-rw-r--r--.  1 apache apache 1234 2025-12-02 11:30:05.000000000 -0500 my file.php
lrwxrwxrwx.  1 root   root      8 2025-12-01 10:00:03.000000000 +0000 current -> releases/v1
brw-rw----.  1 root   disk   8, 1 2025-12-01 10:00:03.000000000 +0000 sda1
ls: cannot open directory './secret': Permission denied

/:
-rw-r--r--   1 root root 5 2025-12-01 00:00:00.000000000 +0000 a.txt
`;

describe("parseListing: file arguments", () => {
  it("a file given on the ls command line has its full path as name and no header", () => {
    const e = parseListing([
      "-rw-r--r-- 1 root root 1234 2025-12-02 11:30:05.000000000 +0000 /etc/passwd",
      "lrwxrwxrwx 1 root root 8 2025-12-02 11:30:05.000000000 +0000 /etc/mylink -> passwd",
      "",
      "/var/spool/cron:",
      "-rw------- 1 root root 5 2025-12-02 11:30:05.000000000 +0000 root",
      "-rw-r--r-- 1 root root 5 2025-12-02 11:30:05.000000000 +0000 relative-without-header-is-fine-here",
    ].join(String.fromCharCode(10)));
    expect(e.map((x) => x.path)).toEqual(["/etc/passwd", "/etc/mylink", "/var/spool/cron/root", "/var/spool/cron/relative-without-header-is-fine-here"]);
    expect(e[1]).toMatchObject({ type: "l", linkTarget: "passwd" });
  });
  it("a relative name before any header is still ignored", () =>
    expect(parseListing("-rw-r--r-- 1 root root 5 2025-12-02 11:30:05.000000000 +0000 orphan.txt")).toEqual([]));
});

describe("parseListing", () => {
  const e = parseListing(SAMPLE);
  it("skips ./.. and non-entry lines", () =>
    expect(e.map((x) => x.path)).toEqual(["/var/www/html/my file.php", "/var/www/html/current", "/var/www/html/sda1", "/a.txt"]));
  it("parses mode/owner/group/size and keeps names with spaces", () =>
    expect(e[0]).toMatchObject({ type: "f", mode: "-rw-r--r--", owner: "apache", group: "apache", size: 1234 }));
  it("converts mtime to UTC", () => expect(e[0].mtime).toBe("2025-12-02T16:30:05.000Z"));
  it("splits symlinks", () => expect(e[1]).toMatchObject({ type: "l", linkTarget: "releases/v1" }));
  it("handles device nodes and the root dir", () => {
    expect(e[2].size).toBeNull();
    expect(e[3].path).toBe("/a.txt");
  });
});

describe("parseTimes", () => {
  it("maps path to atime/ctime in UTC, keeps spaces in names, ignores other lines", () => {
    const t = parseTimes(["1764700205.1234567890 1764600000.0000000000 /var/www/html/my file.php", "find: '/x': Permission denied", "1764700205 1764700206 /tmp/.x\r", ""].join("\n"));
    expect([...t.keys()]).toEqual(["/var/www/html/my file.php", "/tmp/.x"]);
    expect(t.get("/var/www/html/my file.php")).toEqual({ atime: "2025-12-02T18:30:05.123Z", ctime: "2025-12-01T14:40:00.000Z" });
    expect(t.get("/tmp/.x")!.ctime).toBe("2025-12-02T18:30:06.000Z");
  });
});
