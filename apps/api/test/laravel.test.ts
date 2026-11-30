import { describe, expect, it } from "vitest";
import { addRoute, classTraits, mask, matchLaravel, packageProviders, parseLaravelRoutes, parsePsr4, val, type LaravelRoute } from "../src/laravel.js";

const routes = (php: string, opts = {}) => parseLaravelRoutes(php, opts).routes.map((r) => ({ v: r.verbs.join(","), uri: r.uri, ctl: r.ctl, action: r.action, line: r.line, ns: r.ns }));

describe("mask", () => {
  it("blanks comments and string contents, keeps length, quotes and newlines", () => {
    const php = `a('x;)' ); // b(\n# c(\n/* d(\n */ e("y\\"(")`;
    const m = mask(php);
    expect(m).toHaveLength(php.length);
    expect(m.split("\n")).toHaveLength(php.split("\n").length);
    expect(m).toBe(`a('___' );      \n    \n     \n    e("____")`);
  });
  it("PHP 8 attributes are code, not comments", () => expect(mask("#[Attr] x")).toBe("#[Attr] x"));
});

describe("val", () => {
  it("literals, RoutePath::for, config() and env() defaults; null when not literal", () => {
    expect(val(` 'a\\'b' `)).toBe("a'b");
    expect(val(`"x"`)).toBe("x");
    expect(val(`"$x"`)).toBeNull();
    expect(val(`RoutePath::for('login', '/login')`)).toBe("/login");
    expect(val(`config('fortify.prefix')`, (k) => (k === "fortify.prefix" ? "auth" : null))).toBe("auth");
    expect(val(`config('sanctum.prefix', 'sanctum')`)).toBe("sanctum");
    expect(val(`env('X', 'dflt')`)).toBe("dflt");
    expect(val(`$prefix`)).toBeNull();
    expect(val(`'a' . 'b'`)).toBeNull();
  });
});

describe("parseLaravelRoutes", () => {
  it("one-liners keep their old meaning: verbs, handlers, closures, line numbers", () => {
    const php = [
      "<?php",
      "Route::get('/', function () { return view('welcome'); });",
      "Route::post('/users/{id?}', 'Admin\\UserController@store');",
      "Route::match(['get', 'post'], '/upload', \\App\\Http\\Controllers\\UploadController::class);",
      "Route::get('/users/{id}', [UserController::class, 'show'])->name('u');",
      "route::delete('x', ['uses' => 'C@gone']);",
    ].join("\n");
    expect(routes(php)).toEqual([
      { v: "GET,HEAD", uri: "", ctl: null, action: null, line: 2, ns: null },
      { v: "POST", uri: "users/{id?}", ctl: "Admin\\UserController", action: "store", line: 3, ns: null },
      { v: "GET,POST,HEAD", uri: "upload", ctl: "App\\Http\\Controllers\\UploadController", action: "__invoke", line: 4, ns: null },
      { v: "GET,HEAD", uri: "users/{id}", ctl: "UserController", action: "show", line: 5, ns: null },
      { v: "DELETE", uri: "x", ctl: "C", action: "gone", line: 6, ns: null },
    ]);
  });

  it("commented-out routes are not routes; strings with brackets or ; do not confuse the scanner", () => {
    const php = [
      "<?php", "#Route::get('/menu', 'A@b');", "// Route::get('/old', 'A@b');", "/* Route::get('/older', 'A@b'); */",
      "Route::get('/a;{b}', [X::class, 'y']); Route::get('/c', [X::class, 'z']);",
    ].join("\n");
    expect(routes(php).map((r) => r.uri)).toEqual(["a;{b}", "c"]);
  });

  it("group prefixes (array and chain, nested), namespace, controller groups, chained middleware before the verb, multi-line calls", () => {
    const php = [
      "<?php",
      "Route::group(['prefix' => 'clients', 'middleware' => ['client']], function(){",
      "    route::get('/profile', [ClientController::class, 'profile']);",
      "    Route::prefix('trips')->middleware('auth')->group(function () {",
      "        Route::get('list/{id}', [TripController::class, 'list']);",
      "    });",
      "});",
      "Route::group(['middleware' => ['auth']], function () {",
      "    Route::get('profile', 'App\\Http\\Controllers\\ProfileController@index');",
      "});",
      "Route::middleware(['auth:sanctum', 'verified'])->get('/dashboard', function () {",
      "    return view('dashboard');",
      "})->name('dashboard');",
      "Route::group(['namespace' => 'Admin', 'prefix' => 'admin'], function () { Route::get('home', 'HomeController@index'); });",
      "Route::controller(OrderController::class)->prefix('orders')->group(function () {",
      "    Route::get('/{id}', 'show');",
      "    Route::post('/',",
      "        'store'",
      "    );",
      "});",
      "Route::prefix('x')->group(fn () => Route::get('y', [Y::class, 'z']));",
    ].join("\n");
    expect(routes(php, { ns: "App\\Http\\Controllers" })).toEqual([
      { v: "GET,HEAD", uri: "clients/profile", ctl: "ClientController", action: "profile", line: 3, ns: "App\\Http\\Controllers" },
      { v: "GET,HEAD", uri: "clients/trips/list/{id}", ctl: "TripController", action: "list", line: 5, ns: "App\\Http\\Controllers" },
      { v: "GET,HEAD", uri: "profile", ctl: "App\\Http\\Controllers\\ProfileController", action: "index", line: 9, ns: "App\\Http\\Controllers" },
      { v: "GET,HEAD", uri: "dashboard", ctl: null, action: null, line: 11, ns: "App\\Http\\Controllers" },
      { v: "GET,HEAD", uri: "admin/home", ctl: "HomeController", action: "index", line: 14, ns: "App\\Http\\Controllers\\Admin" },
      { v: "GET,HEAD", uri: "orders/{id}", ctl: "OrderController", action: "show", line: 16, ns: "App\\Http\\Controllers" },
      { v: "POST", uri: "orders", ctl: "OrderController", action: "store", line: 17, ns: "App\\Http\\Controllers" },
      { v: "GET,HEAD", uri: "x/y", ctl: "Y", action: "z", line: 21, ns: "App\\Http\\Controllers" },
    ]);
  });

  it("resource / apiResource / resources expand in Laravel's order, only/except as chain or option, nested names", () => {
    const php = [
      "<?php",
      "Route::resource('vehicles', VehicleController::class);",
      "Route::resource('blogs', BlogController::class)->except(['show'])->middleware(['auth']);",
      "Route::resource('blogs', BlogController::class)->only(['show']);",
      "Route::apiResource('photos.comments', 'CommentController');",
      "Route::resource('tags', TagController::class, ['only' => ['index', 'store']]);",
      "Route::resources(['a' => AController::class]);",
    ].join("\n");
    const r = routes(php);
    expect(r.filter((x) => x.ctl === "VehicleController").map((x) => `${x.v} ${x.uri} ${x.action}`)).toEqual([
      "GET,HEAD vehicles index", "GET,HEAD vehicles/create create", "POST vehicles store", "GET,HEAD vehicles/{id} show",
      "GET,HEAD vehicles/{id}/edit edit", "PUT,PATCH vehicles/{id} update", "DELETE vehicles/{id} destroy",
    ]);
    expect(r.filter((x) => x.ctl === "BlogController").map((x) => x.action)).toEqual(["index", "create", "store", "edit", "update", "destroy", "show"]);
    expect(r.filter((x) => x.ctl === "CommentController").map((x) => `${x.uri} ${x.action}`)).toEqual([
      "photos/{photos}/comments index", "photos/{photos}/comments store", "photos/{photos}/comments/{id} show", "photos/{photos}/comments/{id} update", "photos/{photos}/comments/{id} destroy",
    ]);
    expect(r.filter((x) => x.ctl === "TagController").map((x) => x.action)).toEqual(["index", "store"]);
    expect(r.filter((x) => x.ctl === "AController")).toHaveLength(7);
    expect(r.every((x) => x.line > 1)).toBe(true);
  });

  it("Auth::routes() is laravel/ui's list, with its options; Route::view / redirect", () => {
    const r = routes("<?php\nAuth::routes(['register' => false, 'verify' => true]);\nRoute::view('/about', 'about');\nRoute::redirect('/here', '/there');");
    const auth = r.filter((x) => x.line === 2).map((x) => `${x.v} ${x.uri} ${x.ctl}@${x.action}`);
    expect(auth).toContain("GET,HEAD login Auth\\LoginController@showLoginForm");
    expect(auth).toContain("POST logout Auth\\LoginController@logout");
    expect(auth).toContain("POST password/email Auth\\ForgotPasswordController@sendResetLinkEmail");
    expect(auth).toContain("GET,HEAD email/verify/{id}/{hash} Auth\\VerificationController@verify");
    expect(auth.some((x) => x.includes("register"))).toBe(false);
    expect(routes("<?php Auth::routes();").some((x) => x.uri.startsWith("email/"))).toBe(false);
    expect(r.slice(-2)).toMatchObject([{ v: "GET,HEAD", uri: "about", ctl: null, action: "view" }, { v: "", uri: "here", action: "redirect" }]);
  });

  it("service providers: an aliased facade, RoutePath::for, config() prefixes and loadRoutesFrom targets with the group around them", () => {
    const php = [
      "<?php", "namespace Livewire;", "use Illuminate\\Support\\Facades\\Route as RouteFacade;",
      "class P {", "  function boot() {",
      "    RouteFacade::get('/livewire/livewire.js', [LivewireJavaScriptAssets::class, 'source']);",
      "    Route::group(['namespace' => 'Laravel\\Fortify\\Http\\Controllers', 'prefix' => config('fortify.prefix')], function () {",
      "      $this->loadRoutesFrom(__DIR__.'/../routes/'.config('jetstream.stack').'.php');",
      "    });",
      "    $this->loadRoutesFrom($dynamic);",
      "    if (Route::has('x')) {}",
      "  }", "}",
    ].join("\n");
    const config = (k: string) => ({ "fortify.prefix": "auth", "jetstream.stack": "livewire" })[k] ?? null;
    const r = parseLaravelRoutes(php, { config, dir: "/app/vendor/x/src" });
    expect(r.routes).toMatchObject([{ uri: "livewire/livewire.js", ctl: "LivewireJavaScriptAssets", action: "source", line: 6 }]);
    expect(r.includes).toEqual([{ path: "/app/vendor/x/routes/livewire.php", prefix: "auth", ns: "Laravel\\Fortify\\Http\\Controllers" }]);
    expect(routes("<?php\nRoute::get(RoutePath::for('login', '/login'), [A::class, 'create']);")).toMatchObject([{ uri: "login", action: "create" }]);
  });
});

describe("route table", () => {
  it("a later registration of the same verbs + URI replaces the earlier one in its place", () => {
    const list: LaravelRoute[] = [];
    const keys = new Map<string, number>();
    const r = (uri: string, action: string): LaravelRoute => ({ verbs: ["GET", "HEAD"], uri, line: 1, ctl: "C", action, ns: null });
    for (const x of [r("a", "first"), r("b", "b"), r("a", "second")]) addRoute(list, keys, x);
    expect(list.map((x) => x.action)).toEqual(["second", "b"]);
    expect(matchLaravel(list, "GET", "a")?.action).toBe("second");
  });
});

describe("composer and providers", () => {
  it("packageProviders: discovered providers (not aliases) + non-App, non-framework ones from config/app.php, comments ignored", () => {
    const packages = "<?php return array (\n 'a/b' => array ( 'aliases' => array ( 'PDF' => 'X\\\\Pdf', ), 'providers' => array ( 0 => 'Laravel\\\\Fortify\\\\FortifyServiceProvider', ), ),\n);";
    const app = "<?php return ['providers' => [\n Illuminate\\Auth\\AuthServiceProvider::class,\n App\\Providers\\RouteServiceProvider::class,\n // Old\\FooServiceProvider::class,\n Vendor\\BarServiceProvider::class,\n]];";
    expect(packageProviders(packages, app)).toEqual(["Laravel\\Fortify\\FortifyServiceProvider", "Vendor\\BarServiceProvider"]);
  });
  it("parsePsr4: vendor and base dirs, longest prefix first", () => {
    const php = "<?php\n$vendorDir = dirname(__DIR__);\nreturn array(\n    'Laravel\\\\Fortify\\\\' => array($vendorDir . '/laravel/fortify/src'),\n    'App\\\\' => array($baseDir . '/app', $baseDir . '/lib'),\n);";
    expect(parsePsr4(php, "/var/www/x")).toEqual([["Laravel\\Fortify\\", ["/var/www/x/vendor/laravel/fortify/src"]], ["App\\", ["/var/www/x/app", "/var/www/x/lib"]]]);
  });
  it("classTraits: use lines inside the class body only", () => {
    expect(classTraits(["<?php", "use Foo\\Bar;", "class LoginController extends Controller", "{", "    use AuthenticatesUsers, \\X\\Y;", "    use Z { a as b; }"])).toEqual(["AuthenticatesUsers", "\\X\\Y", "Z"]);
  });
});
