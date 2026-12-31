/**
 * The examples the conformance suite drives, and how to start each one.
 *
 * Everything else is the same for every example: the suite opens "/", clicks
 * the standard "Sign in with One" button (`.one-signin`), and signs out with
 * the control labelled "Log out" or "Sign out". Each command runs in the
 * example's directory with PORT, APP_BASE_URL, ULTIDEM_ISSUER_URI,
 * ULTIDEM_CLIENT_ID/SECRET, ULTIDEM_FACTS_URL, ULTIDEM_VERIFIER_URL and
 * SESSION_SECRET set (run.mjs). `build` runs once before the suite, in CI only
 * when --build is passed. `perRequest`: the app has no startup (PHP), so the
 * insecure-origin rule is checked on a request instead of at boot.
 */
export const EXAMPLES = {
  "node-express": {
    source: "/server.js",
    session: "connect.sid",
    secret: "SESSION_SECRET",
    ageGate: true,
    extraPosts: ["/verify/request", "/verify/submit"],
    port: 4001,
    start: ["node", "server.js"],
  },
  "nextjs-authjs": {
    source: "/auth.ts",
    logout: "/api/auth/signout",
    logoutAction: "/",
    extraPosts: ["/api/auth/signin/ultidem", "/api/auth/callback/ultidem", "/api/auth/session"],
    session: "authjs.session-token",
    secret: "AUTH_SECRET",
    port: 4002,
    build: ["npm", "run", "build"],
    start: ["npx", "next", "start", "-p", "4002"],
    callback: "/api/auth/callback/ultidem",
  },
  "python-flask": {
    source: "/app.py",
    session: "session",
    secret: "SESSION_SECRET",
    port: 4003,
    start: ["python", "app.py"],
  },
  "java-spring-boot": {
    source: "/src/main/java/com/ultidem/examples/ProfileController.java",
    session: "JSESSIONID",
    login: "/oauth2/authorization/ultidem",
    port: 4004,
    build: ["./mvnw", "-q", "-B", "-DskipTests", "package"],
    start: ["java", "-jar", "target/ultidem-spring-boot-example-1.0.0.jar"],
    callback: "/login/oauth2/code/ultidem",
    readyTimeout: 240,
  },
  "go-stdlib": {
    source: "/main.go",
    session: "session",
    port: 4005,
    build: ["go", "build", "-o", "go-stdlib", "."],
    start: ["./go-stdlib"],
  },
  "spa-vanilla-pkce": {
    source: "/server.js",
    extraPosts: ["/token"],
    port: 4006,
    start: ["node", "server.js"],
  },
  "python-django": {
    source: "/ultidem_example/views.py",
    enforceHost: true,
    session: "sessionid",
    secret: "SESSION_SECRET",
    port: 4008,
    start: ["python", "manage.py", "runserver", "--noreload", "127.0.0.1:4008"],
  },
  "python-fastapi": {
    source: "/main.py",
    session: "session",
    secret: "SESSION_SECRET",
    port: 4009,
    start: ["uvicorn", "main:app", "--host", "127.0.0.1", "--port", "4009"],
  },
  "ruby-rails": {
    source: "/app/controllers/home_controller.rb",
    session: "_ultidem_example",
    secret: "SESSION_SECRET",
    extraPosts: ["/auth/ultidem"],
    port: 4010,
    start: ["bundle", "exec", "puma", "-b", "tcp://127.0.0.1:4010"],
    callback: "/auth/ultidem/callback",
  },
  "php-plain": {
    source: "/index.php",
    session: "PHPSESSID",
    login: "/login.php",
    port: 4011,
    start: ["php", "-S", "127.0.0.1:4011", "router.php"],
    callback: "/login.php",
    perRequest: true,
  },
  "dotnet-aspnetcore": {
    source: "/Program.cs",
    session: ".AspNetCore.Cookies",
    port: 4012,
    build: ["dotnet", "build", "-c", "Release"],
    start: ["dotnet", "run", "--no-build", "-c", "Release"],
    readyTimeout: 240,
  },
  "react-spa": {
    source: "/server.js",
    extraPosts: ["/token"],
    port: 4013,
    build: ["npm", "run", "build"],
    start: ["node", "server.js"],
  },
  "tor-onion": {
    confirmation: true,
    identityOnly: true,
    source: "/server.js",
    session: "connect.sid",
    secret: "SESSION_SECRET",
    port: 4017,
    start: ["node", "server.js"],
  },
};
