import { describe, expect, it } from "vitest";
import { followSymlinks, logKey, logicalLines, nginxTokens, parseNginx, parseVhosts, splitArgs, vhostForLog, type HostFs } from "../src/vhost.js";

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

describe("Debian / Ubuntu layout", () => {
  // apache2.conf includes sites-enabled/*.conf, which are symlinks into sites-available; logs use ${APACHE_LOG_DIR} from envvars
  const files = {
    "/etc/apache2/apache2.conf": `DefaultRuntimeDir \${APACHE_RUN_DIR}\nErrorLog \${APACHE_LOG_DIR}/error.log\nIncludeOptional mods-enabled/*.load\nInclude ports.conf\nIncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n`,
    "/etc/apache2/envvars": `unset HOME\nif [ "\${APACHE_CONFDIR##/etc/apache2-}" != "\${APACHE_CONFDIR}" ] ; then\n\tSUFFIX="-\${APACHE_CONFDIR##/etc/apache2-}"\nelse\n\tSUFFIX=\nfi\nexport APACHE_RUN_DIR=/var/run/apache2$SUFFIX\nexport APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n`,
    "/etc/apache2/ports.conf": "Listen 80\n",
    "/etc/apache2/sites-available/shop.conf": "Define SHOP_ROOT /var/www/shop\n<VirtualHost *:8081>\n  ServerName shop.example.test\n  DocumentRoot ${SHOP_ROOT}/public\n  CustomLog ${APACHE_LOG_DIR}/shop_access.log combined\n  ErrorLog ${APACHE_LOG_DIR}/shop_error.log\n</VirtualHost>\n",
    // available but not enabled: never read
    "/etc/apache2/sites-available/000-default.conf": "<VirtualHost *:80>\n  ServerName default.example.test\n  DocumentRoot /var/www/html\n</VirtualHost>\n",
  };
  const links = {
    "/etc/apache2/sites-enabled/shop.conf": { type: "l", linkTarget: "../sites-available/shop.conf" },
    "/etc/apache2/sites-enabled/gone.conf": { type: "l", linkTarget: "../sites-available/gone.conf" }, // dangling: skipped
  };

  it("starts at apache2.conf, follows sites-enabled symlinks, expands envvars and Define", async () => {
    const v = await parseVhosts("h", mem(files, links));
    expect(v.map((x) => x.serverName)).toEqual(["shop.example.test"]);
    expect(v[0]).toMatchObject({
      documentRoot: "/var/www/shop/public", accessLogs: ["/var/log/apache2/shop_access.log"], errorLog: "/var/log/apache2/shop_error.log",
      confFile: "/etc/apache2/sites-available/shop.conf", confLine: 2,
    });
    expect(vhostForLog("/var/log/apache2/shop_access.log.1", v, new Map())?.serverName).toBe("shop.example.test");
  });
  it("an RHEL httpd.conf wins when both exist; unknown variables stay as written", async () => {
    expect(await parseVhosts("h", mem({ ...files, "/etc/httpd/conf/httpd.conf": "DocumentRoot /var/www/rhel\n" }, links))).toMatchObject([{ isDefault: true, documentRoot: "/var/www/rhel" }]);
    const [x] = await parseVhosts("h", mem({ "/etc/apache2/apache2.conf": "<VirtualHost *:80>\nDocumentRoot ${NOPE}/x\n</VirtualHost>\n" }));
    expect(x.documentRoot).toBe("${NOPE}/x");
  });
});

describe("nginx", () => {
  const NGINX = `user www-data;
error_log /var/log/nginx/error.log;
events { worker_connections 768; }
http {
    server_tokens off; # inline comment
    access_log /var/log/nginx/access.log;
    index index.php index.html;
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
`;
  const files = {
    "/etc/nginx/nginx.conf": NGINX,
    "/etc/nginx/conf.d/api.conf": `server {
    listen 8080;
    server_name api.example.test;
    root /var/www/api;           # no own access_log: inherits the http-level one
}
`,
    "/etc/nginx/sites-available/shop": `server {
    listen 80 default_server;
    server_name shop.example.test www.shop.example.test;
    root /var/www/ignored;
    access_log /var/log/nginx/shop_access.log combined;
    access_log syslog:server=192.0.2.9;
    error_log "/var/log/nginx/shop_error.log";
    location / {
        root /var/www/shop/public/;
        try_files $uri $uri/ /index.php?$query_string;
    }
    location ^~ /static/ { alias /srv/static/; }
    location /media { root /srv; }
    location ~ \\.php$ { root /var/www/regex; fastcgi_pass unix:/run/php/php-fpm.sock; }
    location = /quiet { access_log off; }
}
`,
    // not enabled: never read
    "/etc/nginx/sites-available/old": "server { server_name old.example.test; root /var/www/old; }\n",
  };
  const links = { "/etc/nginx/sites-enabled/shop": { type: "l", linkTarget: "../sites-available/shop" } };

  it("tokenizes: # starts a comment only at a token start, quotes keep spaces, lines are counted", () => {
    expect(nginxTokens(`a "b c";# x\nd e#f { }`)).toEqual([
      { t: "a", line: 1 }, { t: "b c", line: 1 }, { t: ";", line: 1 }, { t: "d", line: 2 }, { t: "e#f", line: 2 }, { t: "{", line: 2 }, { t: "}", line: 2 },
    ]);
  });

  it("one vhost per server in http, through includes and sites-enabled symlinks", async () => {
    const v = await parseNginx("h", mem(files, links));
    expect(v.map((x) => x.serverName)).toEqual(["api.example.test", "shop.example.test"]);
    const [api, shop] = v;
    expect(api).toMatchObject({ documentRoot: "/var/www/api", accessLogs: ["/var/log/nginx/access.log"], directoryIndex: ["index.php", "index.html"], confFile: "/etc/nginx/conf.d/api.conf", confLine: 1 });
    expect(shop).toMatchObject({
      serverAliases: ["www.shop.example.test"], documentRoot: "/var/www/shop/public", // location / root wins over the server's
      accessLogs: ["/var/log/nginx/shop_access.log"], errorLog: "/var/log/nginx/shop_error.log", // syslog: has no file
      aliases: [{ url: "/static/", path: "/srv/static" }, { url: "/media", path: "/srv/media" }], // the regex location is not one
      frontController: "/var/www/shop/public/index.php", // from location / try_files
      confFile: "/etc/nginx/sites-available/shop", confLine: 1,
    });
  });

  it("reads nginx frontController from location / SCRIPT_FILENAME or try_files, ignoring dynamic vars and other locations", async () => {
    const v = await parseNginx("h", mem({
      "/etc/nginx/nginx.conf": `http {\n  include /etc/nginx/sites-enabled/*;\n}\n`,
      "/etc/nginx/sites-enabled/a.conf": `server {\n  server_name a.test;\n  root /var/www/a/public;\n  location ~ ^/uploads/.+\\.php$ { fastcgi_param SCRIPT_FILENAME $request_filename; }\n  location / {\n    include fastcgi_params;\n    fastcgi_param SCRIPT_FILENAME /var/www/a/router.php;\n  }\n}\n`,
      "/etc/nginx/sites-enabled/b.conf": `server {\n  server_name b.test;\n  root /var/www/b/public;\n  location / { fastcgi_param SCRIPT_FILENAME $document_root/front.php; }\n}\n`,
      "/etc/nginx/sites-enabled/c.conf": `server {\n  server_name c.test;\n  root /var/www/c;\n  location / { fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; }\n}\n`,
    }));
    expect(v.map((x) => [x.serverName, x.frontController])).toEqual([
      ["a.test", "/var/www/a/router.php"],
      ["b.test", "/var/www/b/public/front.php"],
      ["c.test", null],
    ]);
  });

  it("logs go to their nginx server; an unmatched nginx log never falls back to Apache's default vhost", async () => {
    const v = [...(await parseVhosts("h", mem({ "/etc/httpd/conf/httpd.conf": "DocumentRoot /var/www/html\n" }))), ...(await parseNginx("h", mem(files, links)))];
    expect(vhostForLog("/var/log/nginx/shop_access.log.1", v, new Map())?.serverName).toBe("shop.example.test");
    expect(vhostForLog("/var/log/nginx/access.log", v, new Map())?.serverName).toBe("api.example.test");
    expect(vhostForLog("/var/log/nginx/other_access.log", v, new Map())).toBeNull();
    expect(vhostForLog("/var/log/httpd/other_access.log", v, new Map())?.isDefault).toBe(true);
    expect(await parseNginx("h", mem({}))).toEqual([]);
  });
});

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
