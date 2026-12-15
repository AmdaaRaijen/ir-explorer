import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { DuckDBInstance } from "@duckdb/node-api";
import { ROUTE_KEY, Resolver, applyRoutes, ciFolder, normalizeUrlPath, parseRoutes, type FileRef } from "../src/resolve.js";
import { buildApp } from "../src/server.js";
import type { Vhost } from "../src/vhost.js";
import { FIXTURE, useTmp } from "./helpers.js";

useTmp();

const SETTINGS = ["<?php", "class Settings extends MX_Controller", "{", "    function index() {}", "    public function get_list()", "    {", "    }", "}"].join("\n");
const ROUTES = ["<?php", "$route['default_controller'] = 'welcome';", "$route['my/settings'] = 'settings/get_list';", "$route['product/(:num)'] = 'orders/show/$1';", "$route['blog/(:any)'] = 'blog/post/view/$1';"].join("\n");

/** [path, type, content]; content undefined = listing only */
function env(entries: [string, string, string?][]) {
  const index = new Map<string, FileRef>();
  const content = new Map<string, string>();
  let reads = 0;
  entries.forEach(([p, type, c], i) => {
    index.set(p, { id: `f${i}`, type, storedPath: c === undefined ? null : `/x${i}` });
    if (c !== undefined) content.set(`f${i}`, c);
  });
  const id = (p: string) => index.get(p)!.id;
  return { r: new Resolver({ index, read: async (ref) => (reads++, content.get(ref.id) ?? null) }), id, reads: () => reads };
}
const vhost = (over: Partial<Vhost> = {}): Vhost => ({
  id: "v", serverName: "x.test", serverAliases: [], documentRoot: "/var/www/html/shop", accessLogs: [], errorLog: null, aliases: [],
  directoryIndex: ["index.php", "index.html"], confFile: "/etc/httpd/conf.d/ssl.conf", confLine: 1, isDefault: false, ...over,
});
const R = "/var/www/html/shop";
const CI: [string, string, string?][] = [
  [R, "d"], [`${R}/index.php`, "f", "<?php"], [`${R}/system/core/CodeIgniter.php`, "f", "<?php"],
  [`${R}/application/config/routes.php`, "f", ROUTES],
];

describe("normalizeUrlPath", () => {
  it("collapses // and /./ and resolves ..", () => expect(normalizeUrlPath("//a/./b/../c//d")).toEqual({ segs: ["a", "c", "d"], dir: false }));
  it("a path that climbs above the docroot is unresolved, however it is encoded", () => {
    expect(normalizeUrlPath("/../x")).toBeNull();
    expect(normalizeUrlPath("/a/../../x")).toBeNull();
    expect(normalizeUrlPath("/a/%2e%2e/%2e%2e/x")).toBeNull();
    expect(normalizeUrlPath(String.raw`/a/\x2e\x2e/\x2e\x2e/x`)).toBeNull();
    expect(normalizeUrlPath("/a%00.php")).toBeNull();
  });
  it("keeps the trailing slash as a directory hint", () => {
    expect(normalizeUrlPath("/")).toEqual({ segs: [], dir: true });
    expect(normalizeUrlPath("/a/")).toEqual({ segs: ["a"], dir: true });
    expect(normalizeUrlPath("/a/..")?.dir).toBe(true);
  });
});

describe("CI3 routes", () => {
  const routes = parseRoutes(ROUTES);
  it("parses single-line $route entries; default_controller is the empty URI", () =>
    expect(routes).toEqual([["", "welcome"], ["my/settings", "settings/get_list"], ["product/(:num)", "orders/show/$1"], ["blog/(:any)", "blog/post/view/$1"]]));
  it("literal first, then (:num) / (:any) with back references", () => {
    expect(applyRoutes(routes, "my/settings")).toBe("settings/get_list");
    expect(applyRoutes(routes, "product/42")).toBe("orders/show/42");
    expect(applyRoutes(routes, "product/abc")).toBeNull();
    expect(applyRoutes(routes, "blog/a/b")).toBe("blog/post/view/a/b");
    expect(applyRoutes(routes, "x".repeat(300))).toBeNull();
  });
  it("a bad regex in the file does not throw", () => expect(applyRoutes([["(", "a/b"]], "x")).toBeNull());
});

describe("Resolver", () => {
  it("direct file is exact (line 1, symbol = file name); DirectoryIndex for / and directories", async () => {
    const { r, id } = env([...CI, [`${R}/uploads`, "d"], [`${R}/uploads/x.php`, "f", "<?php"], [`${R}/docs`, "d"], [`${R}/docs/index.html`, "f", ""]]);
    expect(await r.resolve(vhost(), "/uploads/x.php")).toEqual({ fileId: id(`${R}/uploads/x.php`), line: 1, symbol: "x.php", method: "exact" });
    expect(await r.resolve(vhost(), "/")).toMatchObject({ fileId: id(`${R}/index.php`), method: "exact", symbol: "index.php" });
    expect(await r.resolve(vhost(), "/docs/")).toMatchObject({ fileId: id(`${R}/docs/index.html`), method: "exact" });
    expect(await r.resolve(vhost(), "/docs")).toMatchObject({ fileId: id(`${R}/docs/index.html`) });
    expect(await r.resolve(vhost(), "/uploads/")).toBeNull(); // directory without an index
    expect(await r.resolve(vhost({ directoryIndex: ["default.htm"] }), "/")).toBeNull();
  });

  it("CI3: / runs default_controller when its controller exists; /index.php itself stays the exact file", async () => {
    const W = `${R}/application/controllers/Welcome.php`;
    const { r, id } = env([...CI, [`${R}/application/controllers`, "d"], [W, "f", "<?php\nclass Welcome extends CI_Controller {\n  public function index() {}\n}\n"]]);
    expect(await r.resolve(vhost(), "/")).toEqual({ fileId: id(W), line: 3, symbol: "Welcome::index", method: "route" });
    expect(await r.resolve(vhost(), "/index.php")).toMatchObject({ symbol: "index.php", method: "exact" });
  });

  it("normalises before looking up, and a traversal never escapes", async () => {
    const { r, id } = env([...CI, [`${R}/uploads`, "d"]]);
    expect(await r.resolve(vhost(), "/uploads/../index.php")).toMatchObject({ fileId: id(`${R}/index.php`), method: "exact" });
    expect(await r.resolve(vhost(), "//uploads/./../index.php")).toMatchObject({ method: "exact" });
    expect(await r.resolve(vhost(), "/../../../etc/passwd")).toBeNull();
    expect(await r.resolve(vhost(), "/uploads/../../index.php")).toBeNull();
    expect(await r.resolve(vhost({ documentRoot: null }), "/index.php")).toBeNull();
  });

  it("CI3 + HMVC: module controller by convention, method line from the content, default method index", async () => {
    const { r, id } = env([...CI, [`${R}/modules/settings/controllers/Settings.php`, "f", SETTINGS]]);
    expect(await r.resolve(vhost(), "/index.php/settings/get_list")).toEqual({
      fileId: id(`${R}/modules/settings/controllers/Settings.php`), line: 5, symbol: "Settings::get_list", method: "route",
    });
    expect(await r.resolve(vhost(), "/index.php/settings")).toMatchObject({ symbol: "Settings::index", line: 4 });
    expect(await r.resolve(vhost(), "/index.php/settings/GET_LIST/extra/args")).toMatchObject({ symbol: "Settings::GET_LIST", line: 5 }); // method match is case-insensitive
    expect(await r.resolve(vhost(), "/index.php/settings/nope")).toMatchObject({ symbol: "Settings::nope", line: null, method: "route" });
  });

  it("also looks in application/modules, module/controller/method and application/controllers/subdir", async () => {
    const { r, id } = env([
      ...CI,
      [`${R}/application/modules/blog/controllers/Post.php`, "f", "<?php\nclass Post {\n function view() {}\n}"],
      [`${R}/application/controllers/admin`, "d"], [`${R}/application/controllers/admin/Users.php`, "f", "<?php\nclass Users {\n function edit() {}\n}"],
      [`${R}/application/controllers/Home.php`, "f", "<?php\nclass Home {\n function index() {}\n}"],
    ]);
    expect(await r.resolve(vhost(), "/index.php/blog/post/view")).toMatchObject({ fileId: id(`${R}/application/modules/blog/controllers/Post.php`), symbol: "Post::view", line: 3 });
    expect(await r.resolve(vhost(), "/index.php/admin/users/edit/7")).toMatchObject({ fileId: id(`${R}/application/controllers/admin/Users.php`), symbol: "Users::edit", line: 3 });
    expect(await r.resolve(vhost(), "/index.php/home")).toMatchObject({ symbol: "Home::index", line: 3 });
  });

  it("applies application/config/routes.php before the convention", async () => {
    const { r, id } = env([
      ...CI, [`${R}/modules/settings/controllers/Settings.php`, "f", SETTINGS],
      [`${R}/modules/orders/controllers/Orders.php`, "f", "<?php\nclass Orders {\n function show($id) {}\n}"],
    ]);
    expect(await r.resolve(vhost(), "/index.php/my/settings")).toMatchObject({ fileId: id(`${R}/modules/settings/controllers/Settings.php`), symbol: "Settings::get_list", line: 5 });
    expect(await r.resolve(vhost(), "/index.php/product/42")).toMatchObject({ symbol: "Orders::show", line: 3 });
  });

  it("a controller that only exists in the listing is still a route, with line NULL", async () => {
    const { r, id, reads } = env([...CI, [`${R}/modules/orders/controllers/Orders.php`, "f"]]);
    expect(await r.resolve(vhost(), "/index.php/orders/show/12")).toEqual({
      fileId: id(`${R}/modules/orders/controllers/Orders.php`), line: null, symbol: "Orders::show", method: "route",
    });
    expect(reads()).toBe(1); // only routes.php was read
  });

  it("only the front controller is known -> guess; no routes.php still works", async () => {
    const { r, id } = env([[R, "d"], [`${R}/index.php`, "f", "<?php"], [`${R}/system/core/CodeIgniter.php`, "f", "<?php"]]);
    expect(await r.resolve(vhost(), "/index.php/nosuch/thing")).toEqual({ fileId: id(`${R}/index.php`), line: 1, symbol: "index.php", method: "guess" });
  });

  it("a non-CI script gets PATH_INFO as exact; the longest existing .php prefix wins", async () => {
    const { r, id } = env([[R, "d"], [`${R}/services/x.php`, "f", "<?php"], [`${R}/services/x.php/y.php`, "f", "<?php"]]);
    expect(await r.resolve(vhost(), "/services/x.php/extra")).toMatchObject({ fileId: id(`${R}/services/x.php`), method: "exact" });
    expect(await r.resolve(vhost(), "/services/x.php/y.php")).toMatchObject({ fileId: id(`${R}/services/x.php/y.php`) });
  });

  it("missing: something with an extension that no acquisition has; extension-less unknown paths stay unresolved", async () => {
    const { r } = env(CI);
    expect(await r.resolve(vhost(), "/nonexistent_backdoor.php")).toEqual({ fileId: null, line: null, symbol: "nonexistent_backdoor.php", method: "missing" });
    expect(await r.resolve(vhost(), "/favicon.ico")).toMatchObject({ method: "missing" });
    const plain = env([[R, "d"]]);
    expect(await plain.r.resolve(vhost(), "/whatever")).toBeNull();
  });

  it("extension-less paths in a CI3 docroot are routed as if rewritten to index.php", async () => {
    const { r } = env([...CI, [`${R}/modules/settings/controllers/Settings.php`, "f", SETTINGS]]);
    expect(await r.resolve(vhost(), "/settings/get_list")).toMatchObject({ symbol: "Settings::get_list", method: "route" });
    expect(await r.resolve(vhost(), "/nothing/here")).toBeNull();
  });

  it("Alias maps a URL prefix to another directory", async () => {
    const { r, id } = env([...CI, ["/var/www/static", "d"], ["/var/www/static/app.js", "f", ""]]);
    expect(await r.resolve(vhost({ aliases: [{ url: "/static", path: "/var/www/static" }] }), "/static/app.js")).toMatchObject({ fileId: id("/var/www/static/app.js"), method: "exact" });
  });

  it("Laravel: routes/web.php + api.php by verb and pattern, controller via use/FQCN/C@m, closure -> route line, else guess public/index.php", async () => {
    const L = "/var/www/app";
    const WEB = [
      "<?php", "use App\\Http\\Controllers\\UserController;", "use Illuminate\\Support\\Facades\\Route;",
      "Route::get('/', function () { return view('welcome'); });",
      "Route::get('/users/{id}', [UserController::class, 'show'])->name('u');",
      "Route::post('/users/{id?}', 'Admin\\UserController@store');",
      "Route::match(['get', 'post'], '/upload', \\App\\Http\\Controllers\\UploadController::class);",
      "Route::get('/report/{y}', [ReportController::class, 'year']);",
    ].join("\n");
    const USER = "<?php\nclass UserController\n{\n    public function show($id) {}\n}";
    const { r, id } = env([
      [L, "d"], [`${L}/artisan`, "f", "#!/usr/bin/env php"], [`${L}/routes`, "d"], [`${L}/public`, "d"], [`${L}/public/index.php`, "f", "<?php"],
      [`${L}/public/css/app.css`, "f", ""],
      [`${L}/routes/web.php`, "f", WEB], [`${L}/routes/api.php`, "f", "<?php\nRoute::get('/ping', [PingController::class, 'ping']);"],
      [`${L}/app/Http/Controllers/UserController.php`, "f", USER],
      [`${L}/app/Http/Controllers/Admin/UserController.php`, "f", "<?php\nclass UserController {\n  function store() {}\n}"],
      [`${L}/app/Http/Controllers/UploadController.php`, "f", "<?php\nclass UploadController {\n  public function __invoke() {}\n}"],
    ]);
    const vh = vhost({ documentRoot: `${L}/public` });
    expect(await r.resolve(vh, "/users/7", { method: "GET" })).toEqual({ fileId: id(`${L}/app/Http/Controllers/UserController.php`), line: 4, symbol: "UserController::show", method: "route" });
    expect(await r.resolve(vh, "/users/7", { method: "POST" })).toMatchObject({ fileId: id(`${L}/app/Http/Controllers/Admin/UserController.php`), line: 3, symbol: "UserController::store" });
    expect(await r.resolve(vh, "/users", { method: "POST" })).toMatchObject({ symbol: "UserController::store" }); // optional parameter
    expect(await r.resolve(vh, "/upload", { method: "POST" })).toMatchObject({ symbol: "UploadController::__invoke", line: 3 });
    expect(await r.resolve(vh, "/", { method: "GET" })).toEqual({ fileId: id(`${L}/routes/web.php`), line: 4, symbol: "closure", method: "route" });
    expect(await r.resolve(vh, "/api/ping", { method: "GET" })).toMatchObject({ fileId: id(`${L}/routes/api.php`), line: 2, symbol: "PingController::ping" }); // controller not acquired: route line
    expect(await r.resolve(vh, "/report/2025", { method: "GET" })).toMatchObject({ fileId: id(`${L}/routes/web.php`), line: 8, symbol: "ReportController::year" });
    expect(await r.resolve(vh, "/users/7", { method: "DELETE" })).toMatchObject({ fileId: id(`${L}/public/index.php`), method: "guess" }); // no route for the verb
    expect(await r.resolve(vh, "/index.php/users/7", { method: "GET" })).toMatchObject({ symbol: "UserController::show" });
    expect(await r.resolve(vh, "/css/app.css")).toMatchObject({ method: "exact" });
    expect(await r.resolve(vh, "/x.php")).toMatchObject({ method: "missing" });
  });

  it("Laravel: group prefixes (no false link), resources with method spoofing, Auth::routes through a vendor trait, package routes first", async () => {
    const L = "/srv/app";
    const WEB = [
      "<?php",
      "use App\\Http\\Controllers\\VehicleController;",
      "Route::group(['prefix' => 'clients'], function(){",
      "    route::get('/profile', [ClientController::class, 'profile']);",
      "});",
      "Auth::routes(['register' => false]);",
      "Route::group(['middleware' => ['auth']], function () {",
      "    Route::get('profile', 'App\\Http\\Controllers\\ProfileController@index');",
      "    Route::resource('vehicles', VehicleController::class);",
      "    Route::put('notes/{id}', [NoteController::class, 'save']);",
      "});",
      "Route::get('/login', [ShadowController::class, 'x']);", // after Auth::routes: replaces its GET login in place
    ].join("\n");
    const ctl = (name: string, body: string) => `<?php\nnamespace App\\Http\\Controllers;\nclass ${name}\n{\n${body}\n}`;
    const PSR4 = "<?php\nreturn array(\n    'Laravel\\\\Fortify\\\\' => array($vendorDir . '/laravel/fortify/src'),\n    'Illuminate\\\\Foundation\\\\Auth\\\\' => array($vendorDir . '/laravel/ui/auth-backend'),\n    'App\\\\' => array($baseDir . '/app'),\n);";
    const PROVIDER = [
      "<?php", "namespace Laravel\\Fortify;", "use Illuminate\\Support\\Facades\\Route;", "class FortifyServiceProvider {", "  public function boot() {",
      "    Route::group(['namespace' => 'Laravel\\Fortify\\Http\\Controllers', 'prefix' => config('fortify.prefix')], function () {",
      "      $this->loadRoutesFrom(__DIR__.'/../routes/routes.php');", "    });",
      "    Route::get('/livewire/livewire.js', [Assets::class, 'source']);", "  }", "}",
    ].join("\n");
    const FROUTES = "<?php\nuse Laravel\\Fortify\\Http\\Controllers\\RegisteredUserController;\nRoute::get(RoutePath::for('register', '/register'), [RegisteredUserController::class, 'create']);\nRoute::post('/two-factor', [TwoFactorController::class, 'store']);";
    const { r, id } = env([
      [L, "d"], [`${L}/artisan`, "f", ""], [`${L}/routes`, "d"], [`${L}/public`, "d"], [`${L}/public/index.php`, "f", "<?php"],
      [`${L}/routes/web.php`, "f", WEB],
      [`${L}/app/Http/Controllers/ClientController.php`, "f", ctl("ClientController", "    public function profile() {}")],
      [`${L}/app/Http/Controllers/ProfileController.php`, "f", ctl("ProfileController", "    public function index() {}")],
      [`${L}/app/Http/Controllers/VehicleController.php`, "f", ctl("VehicleController", "    public function store() {}\n    public function update() {}\n    public function destroy() {}")],
      [`${L}/app/Http/Controllers/Auth/LoginController.php`, "f", "<?php\nnamespace App\\Http\\Controllers\\Auth;\nuse Illuminate\\Foundation\\Auth\\AuthenticatesUsers;\nclass LoginController\n{\n    use AuthenticatesUsers;\n}"],
      [`${L}/vendor/laravel/ui/auth-backend/AuthenticatesUsers.php`, "f", "<?php\nnamespace Illuminate\\Foundation\\Auth;\ntrait AuthenticatesUsers\n{\n    public function login() {}\n}"],
      [`${L}/vendor/composer/autoload_psr4.php`, "f", PSR4],
      [`${L}/bootstrap/cache/packages.php`, "f", "<?php return array ( 'laravel/fortify' => array ( 'providers' => array ( 0 => 'Laravel\\\\Fortify\\\\FortifyServiceProvider', ), ), );"],
      [`${L}/config/fortify.php`, "f", "<?php\nreturn [\n    'prefix' => '',\n];"],
      [`${L}/vendor/laravel/fortify/src/FortifyServiceProvider.php`, "f", PROVIDER],
      [`${L}/vendor/laravel/fortify/routes/routes.php`, "f", FROUTES],
      [`${L}/vendor/laravel/fortify/src/Http/Controllers/RegisteredUserController.php`, "f", "<?php\nclass RegisteredUserController\n{\n    public function create() {}\n}"],
    ]);
    const vh = vhost({ documentRoot: `${L}/public` });
    const C = (n: string) => id(`${L}/app/Http/Controllers/${n}.php`);
    // the route inside the 'clients' group is not /profile any more
    expect(await r.resolve(vh, "/profile", { method: "GET" })).toEqual({ fileId: C("ProfileController"), line: 5, symbol: "ProfileController::index", method: "route" });
    expect(await r.resolve(vh, "/clients/profile", { method: "GET" })).toMatchObject({ fileId: C("ClientController"), symbol: "ClientController::profile" });
    expect(await r.resolve(vh, "/vehicles", { method: "POST" })).toMatchObject({ fileId: C("VehicleController"), line: 5, symbol: "VehicleController::store" });
    expect(await r.resolve(vh, "/vehicles/5", { method: "PUT" })).toMatchObject({ line: 6, symbol: "VehicleController::update" });
    // POST + _method: one candidate is a plain route, two (update or destroy) point at the route line with both names
    expect(await r.resolve(vh, "/notes/5", { method: "POST" })).toMatchObject({ symbol: "NoteController::save", method: "route" });
    expect(await r.resolve(vh, "/vehicles/5", { method: "POST" })).toEqual({ fileId: id(`${L}/routes/web.php`), line: 9, symbol: "VehicleController::update|destroy", method: "route" });
    expect(await r.resolve(vh, "/vehicles/5", { method: "GET" })).toEqual({ fileId: C("VehicleController"), line: null, symbol: "VehicleController::show", method: "route" }); // method not in the file
    // Auth::routes(): the method lives in a trait the controller uses
    expect(await r.resolve(vh, "/login", { method: "POST" })).toEqual({ fileId: id(`${L}/vendor/laravel/ui/auth-backend/AuthenticatesUsers.php`), line: 5, symbol: "LoginController::login", method: "route" });
    expect(await r.resolve(vh, "/login", { method: "GET" })).toMatchObject({ symbol: "ShadowController::x" });
    expect(await r.resolve(vh, "/password/reset/abc", { method: "GET" })).toMatchObject({ symbol: "ResetPasswordController::showResetForm", method: "route" });
    // package routes: loadRoutesFrom inside the provider's group, controllers by psr4, inline routes of the provider
    expect(await r.resolve(vh, "/register", { method: "GET" })).toEqual({ fileId: id(`${L}/vendor/laravel/fortify/src/Http/Controllers/RegisteredUserController.php`), line: 4, symbol: "RegisteredUserController::create", method: "route" });
    expect(await r.resolve(vh, "/two-factor", { method: "POST" })).toMatchObject({ fileId: id(`${L}/vendor/laravel/fortify/routes/routes.php`), line: 4, symbol: "TwoFactorController::store" });
    expect(await r.resolve(vh, "/livewire/livewire.js", { method: "HEAD" })).toMatchObject({ method: "route", symbol: "Assets::source" }); // not `missing`
    expect(await r.resolve(vh, "/nothing.js", { method: "GET" })).toMatchObject({ method: "missing" });
  });

  it("CI3 production layout: index.php alone in public/, system and application where its variables point", async () => {
    const B = "/var/www/news";
    const INDEX = "<?php\n\t$system_path = __DIR__.'/../system';\n\t$application_folder = __DIR__.'/../application';\n\t$system_path = $_temp.DIRECTORY_SEPARATOR;";
    const NEWS = "<?php\nclass News extends CI_Controller {\n  public function index() {}\n  public function view($slug) {}\n}";
    const { r, id } = env([
      [`${B}/public`, "d"], [`${B}/public/index.php`, "f", INDEX], [`${B}/system/core/CodeIgniter.php`, "f", "<?php"],
      [`${B}/application`, "d"], [`${B}/application/config/routes.php`, "f", "<?php\n$route['default_controller'] = 'news/index';\n$route['news/(:any)'] = 'news/view/$1';"],
      [`${B}/application/controllers`, "d"], [`${B}/application/controllers/News.php`, "f", NEWS],
    ]);
    const vh = vhost({ documentRoot: `${B}/public` });
    const N = id(`${B}/application/controllers/News.php`);
    expect(await r.resolve(vh, "/")).toEqual({ fileId: N, line: 3, symbol: "News::index", method: "route" });
    expect(await r.resolve(vh, "/news/hello-world")).toEqual({ fileId: N, line: 4, symbol: "News::view", method: "route" });
    expect(await r.resolve(vh, "/index.php/news/x")).toMatchObject({ symbol: "News::view" });
    expect(await r.resolve(vh, "/nope")).toBeNull();
    // relative forms, and the application folder relative to system
    expect(ciFolder("<?php\n$system_path = '../system';", "system_path", ["/a/public"])).toEqual(["/a/system"]);
    expect(ciFolder("<?php\n$system_path = '/opt/ci/system/';", "system_path", ["/a/public"])).toEqual(["/opt/ci/system"]);
    expect(ciFolder("<?php\n$application_folder = 'app';", "application_folder", ["/a/public", "/a/system"])).toEqual(["/a/public/app", "/a/system/app"]);
    expect(ciFolder("<?php\n$system_path = $x;", "system_path", ["/a/public"])).toEqual([]);
    // a plain PHP site with an index.php is not mistaken for CodeIgniter
    const plain = env([["/var/www/p", "d"], ["/var/www/p/index.php", "f", "<?php echo 1;"]]);
    expect(await plain.r.resolve(vhost({ documentRoot: "/var/www/p" }), "/x")).toBeNull();
  });

  it("WordPress: admin-ajax action -> wp_ajax_ callback, wp-json / rest_route -> register_rest_route, else guess index.php", async () => {
    const W = "/var/www/blog";
    const PLUGIN = [
      "<?php",
      "add_action( 'wp_ajax_nopriv_upload_file', 'myplug_upload' );",
      "add_action('wp_ajax_save', array($this, 'save_it'));",
      "function myplug_upload() {",
      "  move_uploaded_file($_FILES['f']['tmp_name'], $_POST['p']);",
      "}",
      "class P { public function save_it() {} }",
      "add_action('rest_api_init', function () {",
      "  register_rest_route( 'myplug/v1', '/item/(?P<id>\\d+)', array(",
      "    'methods'  => 'GET',",
      "    'callback' => array( $this, 'get_item' ),",
      "  ) );",
      "});",
      "function get_item() {}",
    ].join("\n");
    const { r, id } = env([
      [W, "d"], [`${W}/index.php`, "f", "<?php"], [`${W}/wp-includes/version.php`, "f", "<?php"],
      [`${W}/wp-admin/admin-ajax.php`, "f", "<?php"], [`${W}/wp-content/plugins/myplug/myplug.php`, "f", PLUGIN],
      [`${W}/wp-content/plugins/other/readme.txt`, "f", "wp_ajax_fake"],
    ]);
    const vh = vhost({ documentRoot: W });
    const P = id(`${W}/wp-content/plugins/myplug/myplug.php`);
    expect(await r.resolve(vh, "/wp-admin/admin-ajax.php", { key: "upload_file" })).toEqual({ fileId: P, line: 4, symbol: "myplug_upload", method: "route" });
    expect(await r.resolve(vh, "/wp-admin/admin-ajax.php", { key: "save" })).toMatchObject({ fileId: P, line: 7, symbol: "save_it" });
    expect(await r.resolve(vh, "/wp-admin/admin-ajax.php", { key: "nosuch" })).toMatchObject({ method: "exact", symbol: "admin-ajax.php" });
    expect(await r.resolve(vh, "/wp-admin/admin-ajax.php")).toMatchObject({ method: "exact" }); // action in the POST body: not logged
    expect(await r.resolve(vh, "/wp-json/myplug/v1/item/5")).toMatchObject({ fileId: P, line: 14, symbol: "get_item", method: "route" });
    expect(await r.resolve(vh, "/", { key: "%2Fmyplug%2Fv1%2Fitem%2F5" })).toMatchObject({ symbol: "get_item" });
    expect(await r.resolve(vh, "/wp-json/wp/v2/users")).toMatchObject({ fileId: id(`${W}/index.php`), method: "guess" });
    expect(await r.resolve(vh, "/2025/12/hello-world/")).toMatchObject({ method: "guess", symbol: "index.php" });
  });

  it("WordPress REST: names from constants, properties and variables across lines, the callback for the verb, never permission_callback", async () => {
    const W = "/var/www/blog";
    const LAB = [ // a string callback followed by permission_callback on the next line
      "<?php",
      "add_action('rest_api_init', function () {",
      "    register_rest_route('lab/v1', '/items', [",
      "        'methods' => 'GET',",
      "        'callback' => 'lab_tools_items',",
      "        'permission_callback' => '__return_true',",
      "    ]);",
      "});",
      "function lab_tools_items() { return []; }",
    ].join("\n");
    const CF7 = [ // contact-form-7 includes/rest-api.php: class constant, arguments on separate lines, one endpoint per verb
      "<?php",
      "class WPCF7_REST_Controller {",
      "\tconst route_namespace = 'contact-form-7/v1';",
      "\tpublic function register_routes() {",
      "\t\tregister_rest_route( self::route_namespace,",
      "\t\t\t'/contact-forms',",
      "\t\t\tarray(",
      "\t\t\t\tarray(",
      "\t\t\t\t\t'methods' => WP_REST_Server::READABLE,",
      "\t\t\t\t\t'callback' => array( $this, 'get_contact_forms' ),",
      "\t\t\t\t\t'permission_callback' => function () { return current_user_can( 'wpcf7_read_contact_forms' ); },",
      "\t\t\t\t),",
      "\t\t\t\tarray(",
      "\t\t\t\t\t'callback' => array( $this, 'create_contact_form' ),",
      "\t\t\t\t\t'methods' => WP_REST_Server::CREATABLE,",
      "\t\t\t\t),",
      "\t\t\t)",
      "\t\t);",
      "\t\tregister_rest_route( self::route_namespace,",
      "\t\t\t'/contact-forms/(?P<id>\\d+)/feedback',",
      "\t\t\tarray( 'methods' => WP_REST_Server::CREATABLE, 'callback' => array( $this, 'create_feedback' ) )",
      "\t\t);",
      "\t}",
      "\tpublic function get_contact_forms( WP_REST_Request $request ) {}",
      "\tpublic function create_contact_form( WP_REST_Request $request ) {}",
      "\tpublic function create_feedback( WP_REST_Request $request ) {}",
      "}",
    ].join("\n");
    const SHOP = [ // WooCommerce style: properties, concatenation; a variable; a closure; a namespace defined in another file
      "<?php",
      "class Orders extends Base {",
      "  protected $namespace = 'shop/v3';",
      "  protected $rest_base = 'orders';",
      "  public function register_routes() {",
      "    register_rest_route( $this->namespace, '/' . $this->rest_base . '/(?P<id>[\\d]+)', array(",
      "      array( 'methods' => 'DELETE', 'callback' => [ $this, 'delete_item' ] ),",
      "      array( 'methods' => 'GET, POST', 'callback' => [ $this, 'get_item' ] ),",
      "    ) );",
      "    $ns = 'hooks/v1';",
      "    register_rest_route( $ns, '/ping', array( 'methods' => 'GET', 'callback' => function () { return 1; } ) );",
      "    register_rest_route( $this->parent_ns, '/x', array( 'callback' => 'nope' ) );",
      "  }",
      "  public function get_item() {}",
      "  public function delete_item() {}",
      "}",
    ].join("\n");
    const { r, id } = env([
      [W, "d"], [`${W}/index.php`, "f", "<?php"], [`${W}/wp-includes/version.php`, "f", "<?php"],
      [`${W}/wp-content/plugins/lab-tools/lab-tools.php`, "f", LAB],
      [`${W}/wp-content/plugins/contact-form-7/includes/rest-api.php`, "f", CF7],
      [`${W}/wp-content/plugins/shop/orders.php`, "f", SHOP],
    ]);
    const vh = vhost({ documentRoot: W });
    const L = id(`${W}/wp-content/plugins/lab-tools/lab-tools.php`), C = id(`${W}/wp-content/plugins/contact-form-7/includes/rest-api.php`), S = id(`${W}/wp-content/plugins/shop/orders.php`);
    expect(await r.resolve(vh, "/wp-json/lab/v1/items", { method: "GET" })).toEqual({ fileId: L, line: 9, symbol: "lab_tools_items", method: "route" });
    expect(await r.resolve(vh, "/wp-json/contact-form-7/v1/contact-forms", { method: "GET" })).toEqual({ fileId: C, line: 24, symbol: "get_contact_forms", method: "route" });
    expect(await r.resolve(vh, "/wp-json/contact-forms/x", { method: "GET" })).toMatchObject({ method: "guess" });
    expect(await r.resolve(vh, "/wp-json/contact-form-7/v1/contact-forms", { method: "POST" })).toMatchObject({ fileId: C, line: 25, symbol: "create_contact_form" }); // 'methods' after 'callback'
    expect(await r.resolve(vh, "/wp-json/contact-form-7/v1/contact-forms/6/feedback", { method: "POST" })).toMatchObject({ fileId: C, line: 26, symbol: "create_feedback" });
    expect(await r.resolve(vh, "/wp-json/contact-form-7/v1/contact-forms/6/feedback", { method: "OPTIONS" })).toMatchObject({ symbol: "create_feedback" }); // no verb match: the first
    expect(await r.resolve(vh, "/wp-json/shop/v3/orders/12", { method: "DELETE" })).toMatchObject({ fileId: S, line: 15, symbol: "delete_item" });
    expect(await r.resolve(vh, "/wp-json/shop/v3/orders/12", { method: "POST" })).toMatchObject({ fileId: S, line: 14, symbol: "get_item" });
    expect(await r.resolve(vh, "/wp-json/shop/v3/orders/12", { method: "HEAD" })).toMatchObject({ symbol: "get_item" });
    expect(await r.resolve(vh, "/wp-json/hooks/v1/ping", { method: "GET" })).toMatchObject({ fileId: S, line: 11, symbol: "hooks/v1/ping" }); // closure: the callback line
    expect(await r.resolve(vh, "/", { key: "/hooks/v1/ping", method: "GET" })).toMatchObject({ symbol: "hooks/v1/ping" });
    expect(await r.resolve(vh, "/wp-json/x", { method: "GET" })).toMatchObject({ method: "guess", symbol: "index.php" }); // $this->parent_ns: not in this file
  });

  it("reads each controller once however many requests hit it", async () => {
    const { r, reads } = env([...CI, [`${R}/modules/settings/controllers/Settings.php`, "f", SETTINGS]]);
    for (let i = 0; i < 200; i++) await r.resolve(vhost(), `/index.php/settings/get_list/${i}`);
    expect(reads()).toBe(2); // routes.php + the controller
  });

  it("custom PHP front controller (nginx SCRIPT_FILENAME): resolves router/sub-router routes, keeps direct files exact and unknown extensions missing", async () => {
    const B = "/var/www/custom";
    const ROUTER = [
      "<?php",
      "$uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';",
      "if (str_starts_with($uriPath, '/api/') || $uriPath === '/api') {",
      "    require __DIR__ . '/src/api.php';",
      "    return true;",
      "}",
      "if ($uriPath === '/dashboard' || $uriPath === '/dashboard.html') { header('Location: /login'); }",
      "$pages = ['/' => '/index.html', '/login' => '/login.html'];",
      "if (isset($pages[$uriPath])) { readfile(__DIR__ . '/public' . $pages[$uriPath]); }",
    ].join("\n");
    const API = [
      "<?php",
      "if ($path === '/auth/login' && $method === 'POST') { echo 1; }",
      "if (preg_match('#^/users/(\\d+)$#', $path, $m)) {",
      "    if ($method === 'DELETE') { echo 2; }",
      "}",
    ].join("\n");
    const { r, id, reads } = env([
      [`${B}/router.php`, "f", ROUTER],
      [`${B}/src/api.php`, "f", API],
      [`${B}/public`, "d"],
      [`${B}/public/index.html`, "f", "<h1>hi</h1>"],
      [`${B}/public/assets/app.js`, "f", "console.log(1);"],
      [`${B}/public/uploads/shell.php`, "f", "<?php system($_GET['c']);"],
    ]);
    const vh = vhost({ documentRoot: `${B}/public`, frontController: `${B}/router.php`, directoryIndex: ["index.html"] });
    const RF = id(`${B}/router.php`), AF = id(`${B}/src/api.php`);
    expect(await r.resolve(vh, "/", { method: "GET" })).toEqual({ fileId: RF, line: 8, symbol: "router.php", method: "route" });
    expect(await r.resolve(vh, "/login", { method: "GET" })).toEqual({ fileId: RF, line: 8, symbol: "router.php", method: "route" });
    expect(await r.resolve(vh, "/dashboard.html", { method: "GET" })).toEqual({ fileId: RF, line: 7, symbol: "router.php", method: "route" });
    expect(await r.resolve(vh, "/api/auth/login", { method: "POST" })).toEqual({ fileId: AF, line: 2, symbol: "api.php", method: "route" });
    expect(await r.resolve(vh, "/api/users/9", { method: "DELETE" })).toEqual({ fileId: AF, line: 4, symbol: "api.php", method: "route" });
    expect(await r.resolve(vh, "/api/users/9", { method: "GET" })).toEqual({ fileId: AF, line: 3, symbol: "api.php", method: "route" });
    // direct files under docroot stay exact; unknown file extensions stay missing (IoC)
    expect(await r.resolve(vh, "/assets/app.js", { method: "GET" })).toEqual({ fileId: id(`${B}/public/assets/app.js`), line: 1, symbol: "app.js", method: "exact" });
    expect(await r.resolve(vh, "/uploads/shell.php", { method: "GET" })).toEqual({ fileId: id(`${B}/public/uploads/shell.php`), line: 1, symbol: "shell.php", method: "exact" });
    expect(await r.resolve(vh, "/uploads/deleted.php", { method: "GET" })).toEqual({ fileId: null, line: null, symbol: "deleted.php", method: "missing" });
    // unmatched extension-less paths fall back to guess on the matching sub-router or front controller
    expect(await r.resolve(vh, "/api/auth/login", { method: "GET" })).toEqual({ fileId: AF, line: 1, symbol: "api.php", method: "guess" });
    expect(await r.resolve(vh, "/api/unknown", { method: "GET" })).toEqual({ fileId: AF, line: 1, symbol: "api.php", method: "guess" });
    expect(await r.resolve(vh, "/unknown", { method: "GET" })).toEqual({ fileId: RF, line: 1, symbol: "router.php", method: "guess" });
    expect(reads()).toBe(2); // router.php + src/api.php read once each
  });
});

describe("resolver on the imported fixture", () => {
  async function imported() {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Res" } });
    await app.inject({ method: "POST", url: "/api/incidents/res/import", payload: { path: FIXTURE } });
    await idle("res");
    const search = async (q: string) => (await app.inject({ url: "/api/incidents/res/events/search", query: { q, limit: "500" } })).json().rows as Record<string, any>[];
    return { app, search };
  }
  const SET = "/var/www/html/shop/modules/settings/controllers/Settings.php";

  it("resolves every case in the fixture", async () => {
    const { app, search } = await imported();
    const one = async (q: string) => {
      const r = await search(q);
      expect(r.length, q).toBe(1);
      return r[0];
    };
    expect(await one(`path:/index.php/settings/get_list`)).toMatchObject({ "ir.code.method": "route", "ir.code.symbol": "Settings::get_list", "ir.code.line": 16, "ir.code.path": SET });
    expect(await one(`path:/index.php/my/settings`)).toMatchObject({ "ir.code.method": "route", "ir.code.symbol": "Settings::get_list", "ir.code.line": 16, "ir.code.path": SET });
    expect(await one(`path:/uploads/x.php`)).toMatchObject({ "ir.code.method": "exact", "ir.code.symbol": "x.php", "ir.code.line": 1, "ir.code.path": "/var/www/html/shop/uploads/x.php",
      "ir.code.mtime": expect.stringMatching(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z$/) }); // for the "changed after the request" warning
    expect(await one(`path:/index.php/orders/show/12`)).toMatchObject({
      "ir.code.method": "route", "ir.code.symbol": "Orders::show", "ir.code.line": null, "ir.code.path": "/var/www/html/shop/modules/orders/controllers/Orders.php",
    });
    expect(await one(`path:/nonexistent_backdoor.php`)).toMatchObject({ "ir.code.method": "missing", "ir.code.file_id": null, "http.response.status_code": 200 });
    expect(await one(`path:/index.php/nosuchmodule/run`)).toMatchObject({ "ir.code.method": "guess", "ir.code.symbol": "index.php" });
    expect(await one(`url:"/uploads/../index.php"`)).toMatchObject({ "ir.code.method": "exact", "ir.code.symbol": "index.php" });
    const trav = await one(`path:/../../../etc/passwd`);
    expect(trav["ir.code.method"]).toBeNull(); // never escapes the docroot
    expect(trav["ir.vhost_id"]).not.toBeNull();
    const slash = await search(`path:/ AND status:200`);
    expect(slash.length).toBeGreaterThan(1);
    expect(slash.every((e) => e["ir.code.method"] === "exact" && e["ir.code.symbol"] === "index.php")).toBe(true);

    // generated lines: login.php exists, search.php (200) is missing, missing.php (404) is just a 404
    expect((await search(`path:/login.php`)).every((e) => e["ir.code.method"] === "exact")).toBe(true);
    expect((await search(`path:/search.php AND status:200`)).every((e) => e["ir.code.method"] === "missing")).toBe(true);
    expect((await search(`path:/missing.php`)).every((e) => e["ir.code.method"] === null)).toBe(true);

    // error_log: PHP "in <file> on line N" -> exact when acquired, missing when not; local time read with the host offset learnt from the access logs
    expect(await one(`event.dataset:apache.error AND log.level:warn`)).toMatchObject({
      "ir.code.method": "exact", "ir.code.path": "/var/www/html/shop/uploads/x.php", "ir.code.line": 1, "source.ip": "192.0.2.66", "@timestamp": "2026-01-01T00:30:05.123456Z",
    });
    expect(await one(`event.dataset:apache.error AND log.level:error`)).toMatchObject({ "ir.code.method": "missing", "ir.code.symbol": "gone.php", "ir.code.file_id": null });
    expect(await search(`event.dataset:apache.error.unparsed`)).toHaveLength(3);
    expect((await app.inject({ url: "/api/incidents/res" })).json().hosts[0].timezone).toBe("+07:00");
    await app.close();
  });

  it("vhosts: the active config only, conf_file:line kept, logs matched by name through rotation and the symlinked path", async () => {
    const { app, search } = await imported();
    const v = (await app.inject({ url: "/api/incidents/res/vhosts" })).json();
    expect(v.map((x: any) => x.server_name).sort()).toEqual(["(default)", "blog.example.test", "shop.example.test"]);
    expect(v.find((x: any) => x.document_root === "/var/www/old/shop")).toBeUndefined(); // ssl.conf.ORG is not included
    const shop = v.find((x: any) => x.server_name === "shop.example.test");
    expect(shop).toMatchObject({ document_root: "/var/www/html/shop", conf_file: "/etc/httpd/conf.d/ssl.conf", conf_line: 2, hostname: "WEB01", server_aliases: ["www.shop.example.test", "m.shop.example.test"] });
    expect(shop.conf_file_id).toBeTruthy();
    // every ingested access log (plain, rotated plain, rotated gz) belongs to the shop vhost
    const ev = await search("event.dataset:apache.access*"); // error logs are not matched to a vhost
    expect(new Set(ev.map((e) => e["ir.vhost_id"]))).toEqual(new Set([shop.id]));
    await app.close();
  });

  it("runs once per unique (vhost, method, path), and POST /resolve re-runs only the resolver, idempotently", async () => {
    const { app, search } = await imported();
    const jobs = (await app.inject({ url: "/api/incidents/res/jobs" })).json();
    const m = /resolver WEB01: (\d+) vhosts, (\d+) unique requests, exact (\d+), route (\d+), guess (\d+), missing (\d+), unresolved (\d+) events, (\d+) ms/.exec(jobs[0].log);
    expect(m).not.toBeNull();
    const inc = await incidentDb("res");
    const uniq = Number((await rows(inc, `SELECT count(*) AS n FROM (SELECT DISTINCT COALESCE("ir.vhost_id", ''), COALESCE("http.request.method", ''), "url.path" FROM events WHERE "url.path" IS NOT NULL)`))[0].n);
    const total = Number((await rows(inc, `SELECT count(*) AS n FROM events`))[0].n);
    expect(Number(m![2])).toBe(uniq);
    expect(uniq).toBeLessThan(total / 2); // many events share a path: far fewer resolutions than events
    expect(Number(m![3]) + Number(m![4]) + Number(m![5]) + Number(m![6]) + Number(m![7])).toBe(total);

    const before = JSON.stringify(await search(""));
    const r = await app.inject({ method: "POST", url: "/api/incidents/res/resolve" });
    expect(r.statusCode).toBe(202);
    await idle("res");
    const after = (await app.inject({ url: "/api/incidents/res/jobs" })).json();
    expect(after[0]).toMatchObject({ kind: "resolve", status: "done" });
    expect(after[0].log).toContain(`${uniq} unique requests`);
    expect(JSON.stringify(await search(""))).toBe(before);
    expect((await app.inject({ method: "POST", url: "/api/incidents/nope/resolve" })).statusCode).toBe(404);
    await app.close();
  });

  it("KQL aliases code and code.method", async () => {
    const { app, search } = await imported();
    expect((await search(`code:Settings::get_list`)).length).toBe(2);
    expect((await search(`code.method:missing`)).length).toBeGreaterThan(0);
    expect((await search(`ir.code.method:missing`)).length).toBe((await search(`code.method:missing`)).length);
    expect((await search(`code:x.php`)).length).toBe(2); // the request and the PHP warning it caused in error_log
    await app.close();
  });
});

describe("ROUTE_KEY (part of the unique request)", () => {
  it("action only for admin-ajax.php, rest_route anywhere else, '' when absent", async () => {
    const c = await (await DuckDBInstance.create(":memory:")).connect();
    const got = (await c.runAndReadAll(`SELECT ${ROUTE_KEY} AS k FROM (VALUES
      ('/wp-admin/admin-ajax.php', 'x=1&action=save&y=2'), ('/wp-admin/admin-ajax.php', NULL), ('/other.php', 'action=save'),
      ('/', 'rest_route=%2Fwp%2Fv2%2Fusers'), ('/index.php', 'foo=1')) t("url.path", "url.query")`)).getRowObjectsJson().map((r) => r.k);
    expect(got).toEqual(["save", "", "", "%2Fwp%2Fv2%2Fusers", ""]);
    c.closeSync();
  });
});
