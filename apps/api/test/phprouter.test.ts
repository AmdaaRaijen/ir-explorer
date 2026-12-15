import { describe, expect, it } from "vitest";
import { matchPhpRoute, parsePhpRouter, resolvePhpPath } from "../src/phprouter.js";

describe("resolvePhpPath", () => {
  it("resolves __DIR__, dirname(__FILE__), dirname(__DIR__), literals and parenthesised paths", () => {
    expect(resolvePhpPath("__DIR__ . '/src/api.php'", "/var/www/app")).toBe("/var/www/app/src/api.php");
    expect(resolvePhpPath("(__DIR__ . '/src/api.php')", "/var/www/app")).toBe("/var/www/app/src/api.php");
    expect(resolvePhpPath("dirname(__DIR__) . '/api.php'", "/var/www/app/public")).toBe("/var/www/app/api.php");
    expect(resolvePhpPath("dirname(__FILE__) . '/routes.php'", "/var/www/app")).toBe("/var/www/app/routes.php");
    expect(resolvePhpPath("'/opt/app/router.php'", "/var/www/app")).toBe("/opt/app/router.php");
    expect(resolvePhpPath("$dynamic . '/api.php'", "/var/www/app")).toBeNull();
  });
});

describe("parsePhpRouter", () => {
  const ROUTER = [
    "<?php",
    "$uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';",
    "if (str_starts_with($uriPath, '/api/') || $uriPath === '/api') {",
    "    require __DIR__ . '/src/api.php';",
    "    return true;",
    "}",
    "$protected = [",
    "    '/admin' => ['role' => 'admin', 'file' => '/admin.html'],",
    "    '/portal' => ['role' => 'user', 'file' => '/portal.html'],",
    "];",
    "if ($uriPath === '/dashboard' || $uriPath === '/dashboard.html') {",
    "    header('Location: /portal');",
    "}",
    "if (isset($protected[$uriPath])) { readfile($protected[$uriPath]['file']); }",
    "$pages = [",
    "    '/' => '/index.html',",
    "    '/login' => '/login.html',",
    "];",
    "if (isset($pages[$uriPath])) {",
    "    if ($pages[$uriPath] === '/index.html') { echo 'home'; }", // indexed lookup, NOT a route check
    "}",
    "// if ($uriPath === '/commented') { echo 1; }",
    "$unused = ['/not-a-route' => 'x'];", // never indexed by a variable
  ].join("\n");

  const API = [
    "<?php",
    "$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');",
    "$path = '/' . trim(preg_replace('#^/api#', '', $uriPath), '/');",
    "if ($path === '/auth/login' && $method === 'POST') {",
    "    echo 'login';",
    "}",
    "if ($path === '/auth/me' && $method === 'GET') {",
    "    echo 'me';",
    "}",
    "if ($path === '/profile' && ($method === 'PUT' || $method === 'POST')) {",
    "    echo 'profile';",
    "}",
    "if (preg_match('#^/items/(\\d+)$#', $path, $m)) {",
    "    if ($method === 'PUT' || $method === 'POST') {",
    "        echo 'update';",
    "    }",
    "    if ($method === 'DELETE') {",
    "        echo 'delete';",
    "    }",
    "}",
    "switch ($path) {",
    "    case '/health':",
    "        echo 'ok';",
    "        break;",
    "}",
  ].join("\n");

  it("extracts prefix sub-router includes, route-map arrays, and literal if conditions without false positives", () => {
    const p = parsePhpRouter(ROUTER, "/var/www/app");
    expect(p.includes).toEqual([{ prefix: "/api", path: "/var/www/app/src/api.php", line: 4 }]);
    expect(matchPhpRoute(p.routes, "GET", "/")).toMatchObject({ path: "/", line: 16 });
    expect(matchPhpRoute(p.routes, "GET", "/login")).toMatchObject({ path: "/login", line: 17 });
    expect(matchPhpRoute(p.routes, "GET", "/admin")).toMatchObject({ path: "/admin", line: 8 });
    expect(matchPhpRoute(p.routes, "GET", "/dashboard")).toMatchObject({ path: "/dashboard", line: 11 });
    expect(matchPhpRoute(p.routes, "GET", "/dashboard.html")).toMatchObject({ path: "/dashboard.html", line: 11 });
    expect(matchPhpRoute(p.routes, "GET", "/index.html")).toBeNull(); // line 20 indexed lookup ignored
    expect(matchPhpRoute(p.routes, "GET", "/commented")).toBeNull();
    expect(matchPhpRoute(p.routes, "GET", "/not-a-route")).toBeNull();
  });

  it("extracts verb-constrained literal routes, preg_match with inner method branches, and switch cases under a prefix", () => {
    const p = parsePhpRouter(API, "/var/www/app/src", "/api");
    expect(matchPhpRoute(p.routes, "POST", "/api/auth/login")).toMatchObject({ line: 4 });
    expect(matchPhpRoute(p.routes, "GET", "/api/auth/login")).toBeNull();
    expect(matchPhpRoute(p.routes, "GET", "/api/auth/me")).toMatchObject({ line: 7 });
    expect(matchPhpRoute(p.routes, "HEAD", "/api/auth/me")).toMatchObject({ line: 7 });
    expect(matchPhpRoute(p.routes, "PUT", "/api/profile")).toMatchObject({ line: 10 });
    expect(matchPhpRoute(p.routes, "POST", "/api/profile")).toMatchObject({ line: 10 });
    expect(matchPhpRoute(p.routes, "PUT", "/api/items/42")).toMatchObject({ line: 14 });
    expect(matchPhpRoute(p.routes, "DELETE", "/api/items/42")).toMatchObject({ line: 17 });
    expect(matchPhpRoute(p.routes, "GET", "/api/items/42")).toMatchObject({ line: 13 }); // outer preg_match fallback
    expect(matchPhpRoute(p.routes, "GET", "/api/items/abc")).toBeNull();
    expect(matchPhpRoute(p.routes, "GET", "/api/health")).toMatchObject({ line: 22 });
  });

  it("handles strpos prefix dispatch and malformed regex without throwing", () => {
    const php = "<?php\nif (strpos($uri, '/v2/') === 0) { include(__DIR__ . '/v2.php'); }\nif (preg_match('#^/bad(((#', $uri)) {}\n";
    const p = parsePhpRouter(php, "/srv/app");
    expect(p.includes).toEqual([{ prefix: "/v2", path: "/srv/app/v2.php", line: 2 }]);
    expect(p.routes).toEqual([]);
  });
});
