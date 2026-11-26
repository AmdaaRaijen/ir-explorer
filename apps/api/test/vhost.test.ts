import { describe, expect, it } from "vitest";
import { followSymlinks, logKey, logicalLines, parseVhosts, splitArgs, vhostForLog, type HostFs } from "../src/vhost.js";

/** an in-memory host: path -> content for files; extra paths can be added as dirs/links */
function mem(files: Record<string, string>, extra: Record<string, { type: string; linkTarget?: string }> = {}): HostFs {
  const m = new Map<string, { type: string; linkTarget: string | null }>();
  for (const p of Object.keys(files)) m.set(p, { type: "f", linkTarget: null });
  for (const [p, v] of Object.entries(extra)) m.set(p, { type: v.type, linkTarget: v.linkTarget ?? null });
  return { files: m, read: async (p) => files[p] ?? null };
}

const HTTPD = `# main
ServerRoot "/etc/httpd"
DocumentRoot "/var/www/html"
CustomLog "logs/access_log" combined
IncludeOptional conf.d/*.conf
`;
const SSL = `# comment
<VirtualHost *:443>
    ServerName shop.example.test
    ServerAlias www.shop.example.test \\
                m.shop.example.test
    # ServerName commented.example.test
    DocumentRoot /var/www/html/shop/
    CustomLog logs/shop_access.log combined
    ErrorLog logs/shop_error.log
    Alias /static /var/www/static
    DirectoryIndex index.php default.htm
    <Directory /var/www/html/shop>
        DocumentRoot /var/www/ignored
        DirectoryIndex ignored.html
    </Directory>
</VirtualHost>

<VirtualHost *:443>
    ServerName blog.example.test
    DocumentRoot "/var/www/html/blog"
    CustomLog logs/blog_access.log combined
</VirtualHost>
`;

describe("config text handling", () => {
  it("drops comments, joins continuations, keeps the first line number", () => {
    expect(logicalLines("# c\nA 1\n\nB 2 \\\n  3\n   # x\nC")).toEqual([
      { no: 2, text: "A 1" }, { no: 4, text: "B 2 3" }, { no: 7, text: "C" },
    ]);
  });
  it("splits quoted arguments", () => expect(splitArgs(`"logs/a b.log" combined 'x y'`)).toEqual(["logs/a b.log", "combined", "x y"]));
});

describe("parseVhosts", () => {
  const files = {
    "/etc/httpd/conf/httpd.conf": HTTPD,
    "/etc/httpd/conf.d/ssl.conf": SSL,
    // backups next to the active config: never included
    "/etc/httpd/conf.d/ssl.conf.ORG": "<VirtualHost *:443>\nServerName old.example.test\nDocumentRoot /var/www/old\n</VirtualHost>\n",
    "/etc/httpd/conf.d/ssl.conf.bkp20220602": "<VirtualHost *:443>\nServerName bkp.example.test\n</VirtualHost>\n",
    "/etc/httpd/conf.d/ssl.conf_20220218": "<VirtualHost *:443>\nServerName old2.example.test\n</VirtualHost>\n",
  };

  it("follows the IncludeOptional glob and ignores the backups", async () => {
    const v = await parseVhosts("h", mem(files));
    expect(v.map((x) => x.serverName)).toEqual(["shop.example.test", "blog.example.test", "(default)"]);
  });

  it("reads ServerName/Alias/DocumentRoot/CustomLog/ErrorLog/Alias/DirectoryIndex, with conf_file:line", async () => {
    const [shop, blog, def] = await parseVhosts("h", mem(files));
    expect(shop).toMatchObject({
      serverAliases: ["www.shop.example.test", "m.shop.example.test"], documentRoot: "/var/www/html/shop",
      accessLogs: ["/etc/httpd/logs/shop_access.log"], errorLog: "/etc/httpd/logs/shop_error.log",
      aliases: [{ url: "/static", path: "/var/www/static" }], directoryIndex: ["index.php", "default.htm"],
      confFile: "/etc/httpd/conf.d/ssl.conf", confLine: 2, isDefault: false,
    });
    expect(blog).toMatchObject({ documentRoot: "/var/www/html/blog", confLine: 18, directoryIndex: ["index.php", "index.html"] });
    expect(def).toMatchObject({ isDefault: true, documentRoot: "/var/www/html", accessLogs: ["/etc/httpd/logs/access_log"], confFile: "/etc/httpd/conf/httpd.conf", confLine: 3 });
  });

  it("ignores directives inside <Directory> and friends", async () => {
    const [shop] = await parseVhosts("h", mem(files));
    expect(shop.documentRoot).toBe("/var/www/html/shop");
    expect(shop.directoryIndex).not.toContain("ignored.html");
  });

  it("resolves relative paths against ServerRoot, glob and directory includes, and survives include loops", async () => {
    const v = await parseVhosts("h", mem({
      "/etc/httpd/conf/httpd.conf": 'ServerRoot "/opt/web"\nInclude conf.d\nInclude conf/loop.conf\n',
      "/opt/web/conf.d/a.conf": "<VirtualHost *:80>\nServerName a.test\nDocumentRoot /srv/a\nCustomLog logs/a.log common\n</VirtualHost>\n",
      "/opt/web/conf.d/sub/b.conf": "<VirtualHost *:80>\nServerName b.test\nDocumentRoot /srv/b\n</VirtualHost>\n",
      "/opt/web/conf/loop.conf": "Include conf/loop.conf\nInclude /opt/web/conf/loop.conf\n",
    }));
    expect(v.map((x) => x.serverName)).toEqual(["a.test", "b.test"]);
    expect(v[0].accessLogs).toEqual(["/opt/web/logs/a.log"]);
  });

  it("a missing httpd.conf gives no vhosts; piped logs are skipped; a global DirectoryIndex is inherited", async () => {
    expect(await parseVhosts("h", mem({}))).toEqual([]);
    const [v] = await parseVhosts("h", mem({
      "/etc/httpd/conf/httpd.conf": "DirectoryIndex home.php\n<VirtualHost *:80>\nServerName x.test\nDocumentRoot /srv/x\nCustomLog \"|/usr/bin/rotatelogs x 86400\" combined\n</VirtualHost>\n",
    }));
    expect(v.accessLogs).toEqual([]);
    expect(v.directoryIndex).toEqual(["home.php"]);
  });

  it("vhost ids are stable across runs", async () => {
    expect((await parseVhosts("h", mem(files))).map((v) => v.id)).toEqual((await parseVhosts("h", mem(files))).map((v) => v.id));
  });
});

describe("log -> vhost", () => {
  const links = new Map([["/etc/httpd/logs", "../../var/log/httpd"]]);

  it("follows the symlink from the listing, or the RHEL default when the listing does not have it", () => {
    expect(followSymlinks("/etc/httpd/logs/a.log", links)).toBe("/var/log/httpd/a.log");
    expect(followSymlinks("/etc/httpd/logs/a.log", new Map())).toBe("/var/log/httpd/a.log");
    expect(followSymlinks("/etc/httpd/logs/a.log", new Map([["/etc/httpd/logs", "/data/logs"]]))).toBe("/data/logs/a.log");
    expect(followSymlinks("/var/log/httpd/a.log", links)).toBe("/var/log/httpd/a.log");
  });

  it("strips rotation suffixes: -YYYYMMDD, .N, .gz", () => {
    for (const p of ["shop_access.log", "shop_access.log-20230702", "shop_access.log-20230702.gz", "shop_access.log.3", "shop_access.log.3.gz", "shop_access.log.gz"])
      expect(logKey("/var/log/httpd/" + p, links)).toBe("/var/log/httpd/shop_access.log");
    expect(logKey("/etc/httpd/logs/shop_access.log-20230702.gz", links)).toBe("/var/log/httpd/shop_access.log");
  });

  it("matches on dir + base name, falls back to the default vhost, then to none", async () => {
    const v = await parseVhosts("h", mem({ "/etc/httpd/conf/httpd.conf": HTTPD, "/etc/httpd/conf.d/ssl.conf": SSL }));
    expect(vhostForLog("/var/log/httpd/shop_access.log-20230702.gz", v, links)?.serverName).toBe("shop.example.test");
    expect(vhostForLog("/etc/httpd/logs/blog_access.log", v, links)?.serverName).toBe("blog.example.test");
    expect(vhostForLog("/var/log/other/shop_access.log", v, links)?.serverName).toBe("(default)"); // other dir: no match
    expect(vhostForLog("/var/log/httpd/unknown_access.log", v, links)?.isDefault).toBe(true);
    const noDefault = await parseVhosts("h", mem({ "/etc/httpd/conf/httpd.conf": "Include conf.d/*.conf\n", "/etc/httpd/conf.d/a.conf": "<VirtualHost *:80>\nServerName a.test\nCustomLog logs/a.log common\n</VirtualHost>\n" }));
    expect(vhostForLog("/var/log/httpd/zzz.log", noDefault, links)).toBeNull();
  });
});
