The repository is a small Java web application (embedded Jetty) used for a security assignment. This file gives focused, actionable guidance so an AI coding agent can be productive quickly.

1) Big picture (what runs where)
- Main entry: `IKT222.Assignment4.AppServer` (see `patients/src/main/java/.../AppServer.java`). It starts an embedded Jetty Server on port 8080 and maps `AppServlet` to `/*`.
- Core HTTP logic: `AppServlet` (patients/src/main/java/IKT222/Assignment4/AppServlet.java). It handles GET (renders `login.html`) and POST (auth + search -> `details.html` or `invalid.html`).
- Templates: Freemarker templates live in `patients/templates/` and the servlet expects `./templates` as the working directory at runtime.
- Database: SQLite file `db.sqlite3` is present at repo root and also in `patients/`; `AppServlet` uses JDBC url `jdbc:sqlite:db.sqlite3` (relative path). Ensure working directory is `patients/` when running so the expected `templates/` and `db.sqlite3` are resolvable.

2) How to build, run, and debug
- Build & run (recommended, Windows PowerShell):
  - cd into the `patients` folder first.
  - Run the app: `./gradlew.bat run` (PowerShell) or `./gradlew run` on Unix.
  - The `application` plugin sets mainClass to `IKT222.Assignment4.AppServer` in `patients/build.gradle`.
- Debugging in IDE: import `patients` as a Gradle project and run the main class `IKT222.Assignment4.AppServer`. Set working directory to the `patients` project root so `./templates` and `db.sqlite3` resolve correctly.

3) Important project-specific conventions & patterns
- Templates: Freemarker templates use expressions like `${record.surname}` (see `details.html`). FreeMarker auto-escaping is NOT configured in `AppServlet` — treat template output as potentially unescaped HTML.
- Database access: `AppServlet` uses raw JDBC `Statement` with `String.format` to build SQL using constants `AUTH_QUERY` and `SEARCH_QUERY` (see `AppServlet.java`). This is the primary hotspot for SQL injection vulnerabilities.
- Resource locations are relative: `fm.setDirectoryForTemplateLoading(new File("./templates"));` and `CONNECTION_URL = "jdbc:sqlite:db.sqlite3"`. Tests or runs must use `patients` as CWD for correct behavior.
- Error handling: the servlet typically responds with HTTP 500 on exceptions and uses Freemarker's HTML debug handler; there are no unit tests in the project.

4) Hotspots that an agent should inspect/modify first (with examples)
- SQL injection: replace `Statement` + `String.format(AUTH_QUERY, ...)` with `PreparedStatement`. Example: change

  String query = String.format(AUTH_QUERY, username, password);
  try (Statement stmt = database.createStatement()) {
    ResultSet results = stmt.executeQuery(query);
  }

  to using `PreparedStatement` with `?` parameters and `LIKE` safely for `SEARCH_QUERY`.

- XSS in templates: FreeMarker expressions are unescaped. Use `?html` or enable output auto-escaping, e.g. `${record.surname?html}` or configure the Freemarker `TemplateConfiguration` to auto-escape HTML. Validate/encode user-supplied data before rendering.

- Working directory assumptions: when editing `build.gradle` or automation, keep the `application.mainClass` intact and preserve relative paths unless intentionally changing resource lookup.

5) Useful file references (examples to open)
- `patients/src/main/java/IKT222/Assignment4/AppServlet.java` — main HTTP + DB logic and first review point for security fixes
- `patients/src/main/java/IKT222/Assignment4/AppServer.java` — Jetty setup and servlet mapping
- `patients/build.gradle` — how to build/run (gradle wrapper) and dependencies (Jetty, FreeMarker, SQLite)
- `patients/templates/*.html` — UI output and places to add escaping
- `patients/db.sqlite3` (or repo root `db.sqlite3`) — sample DB used at runtime

6) Practical goals for small PRs an agent can open
- Convert vulnerable SQL uses to `PreparedStatement` with parameter binding (auth and search). Add a short unit/integration test if feasible.
- Add HTML escaping in templates (either change templates to `${...?html}` or enable FreeMarker HTML auto-escaping in `configureTemplateEngine`).
- Make DB path configurable (system property or env var) and document how to run in README.

7) Edge cases & constraints for code changes
- Changing working-directory assumptions will affect where `templates/` and `db.sqlite3` are found. If you change those, update `patients/build.gradle` `run` configuration or the README with run instructions.
- Keep `application.mainClass` unchanged unless you also update `build.gradle` and CI assumptions.

If any of the above is unclear or you'd like the doc to include examples of automated tests or a PR checklist, tell me which parts to expand and I'll iterate.
