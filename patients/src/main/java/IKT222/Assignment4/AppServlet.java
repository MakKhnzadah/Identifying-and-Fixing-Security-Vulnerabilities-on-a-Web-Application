package IKT222.Assignment4;

import java.io.File;
import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateException;
import freemarker.template.TemplateExceptionHandler;
import org.mindrot.jbcrypt.BCrypt;

@SuppressWarnings("serial")
public class AppServlet extends HttpServlet {

  private static final String CONNECTION_URL = "jdbc:sqlite:db.sqlite3";
  private static final String AUTH_FETCH = "select password_hash from user where username=?";
  private static final String SEARCH_QUERY = "select * from patient where surname like ?";
  private static final String DEFAULT_INVALID_MESSAGE = "The login credentials you supplied are not valid.";
  private static final int STATUS_TOO_MANY_REQUESTS = 429;
  private static final long RATE_LIMIT_WINDOW_MILLIS = TimeUnit.MINUTES.toMillis(10);
  private static final int RATE_LIMIT_PER_PRINCIPAL = 4;
  private static final int RATE_LIMIT_PER_IP = 12;
  private static final long RATE_LIMIT_BACKOFF_BASE_MILLIS = 1_000L;
  private static final long RATE_LIMIT_BACKOFF_MAX_MILLIS = TimeUnit.SECONDS.toMillis(15);
  private static final int MAX_FAILED_ATTEMPTS = 4;
  private static final long LOCKOUT_DURATION_MILLIS = TimeUnit.MINUTES.toMillis(10);

  private final Configuration fm = new Configuration(Configuration.VERSION_2_3_28);
  private Connection database;
  private final RateLimiter rateLimiter = new RateLimiter(
      RATE_LIMIT_WINDOW_MILLIS,
      RATE_LIMIT_PER_PRINCIPAL,
      RATE_LIMIT_PER_IP,
      RATE_LIMIT_BACKOFF_BASE_MILLIS,
      RATE_LIMIT_BACKOFF_MAX_MILLIS);
  private final ConcurrentMap<String, LoginAttemptState> loginAttempts = new ConcurrentHashMap<>();

  @Override
  public void init() throws ServletException {
    configureTemplateEngine();
    connectToDatabase();
    migratePlaintextPasswords();
  }

  private void configureTemplateEngine() throws ServletException {
    try {
      fm.setDirectoryForTemplateLoading(new File("./templates"));
      fm.setDefaultEncoding("UTF-8");
      fm.setTemplateExceptionHandler(TemplateExceptionHandler.HTML_DEBUG_HANDLER);
      fm.setLogTemplateExceptions(false);
      fm.setWrapUncheckedExceptions(true);
    } catch (IOException error) {
      throw new ServletException(error.getMessage());
    }
  }

  private void connectToDatabase() throws ServletException {
    try {
      database = DriverManager.getConnection(CONNECTION_URL);
    } catch (SQLException error) {
      throw new ServletException(error.getMessage());
    }
  }

  @Override
  protected void doGet(HttpServletRequest request, HttpServletResponse response)
      throws ServletException, IOException {
    try {
      Template template = fm.getTemplate("login.html");
      template.process(null, response.getWriter());
      response.setContentType("text/html");
      response.setStatus(HttpServletResponse.SC_OK);
    } catch (TemplateException error) {
      response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
    }
  }

  @Override
  protected void doPost(HttpServletRequest request, HttpServletResponse response)
      throws ServletException, IOException {
    // Get form parameters
    String username = request.getParameter("username");
    String password = request.getParameter("password");
    String surname = request.getParameter("surname");
    String clientIp = request.getRemoteAddr();

    try {
      response.setContentType("text/html");
      RateLimiter.RateLimitStatus limiterStatus = rateLimiter.beforeAttempt(username, clientIp);
      if (limiterStatus.isBlocked()) {
  response.setStatus(STATUS_TOO_MANY_REQUESTS);
        renderInvalid(response, buildThrottleMessage(limiterStatus.getRetryAfterMillis()));
        return;
      }
      long delayMillis = limiterStatus.getDelayMillis();
      if (delayMillis > 0L) {
        try {
          Thread.sleep(delayMillis);
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
        }
      }
      if (isAccountLocked(username)) {
        rateLimiter.onFailure(username, clientIp);
        renderInvalid(response, buildLockoutMessage(username));
      } else if (authenticated(username, password)) {
        rateLimiter.onSuccess(username, clientIp);
        resetFailures(username);
        // Get search results and merge with template
        Map<String, Object> model = new HashMap<>();
        model.put("records", searchResults(surname));
        Template template = fm.getTemplate("details.html");
        template.process(model, response.getWriter());
      } else {
        rateLimiter.onFailure(username, clientIp);
        long lockoutMillis = recordFailure(username);
        if (lockoutMillis > 0) {
          renderInvalid(response, buildLockoutMessage(username));
        } else {
          renderInvalid(response, DEFAULT_INVALID_MESSAGE);
        }
      }
      response.setStatus(HttpServletResponse.SC_OK);
    } catch (Exception error) {
      response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
    }
  }

  private boolean authenticated(String username, String password) throws SQLException {
    if (username == null || password == null) {
      return false;
    }
    try (PreparedStatement stmt = database.prepareStatement(AUTH_FETCH)) {
      stmt.setString(1, username);
      try (ResultSet rs = stmt.executeQuery()) {
        if (!rs.next()) {
          return false;
        }
        String stored = rs.getString(1);
        if (stored == null || stored.isBlank()) {
          return false;
        }
        return BCrypt.checkpw(password, stored);
      }
    }
  }

  private List<Record> searchResults(String surname) throws SQLException {
    List<Record> records = new ArrayList<>();
    String searchTerm = surname == null ? "" : surname;
    try (PreparedStatement stmt = database.prepareStatement(SEARCH_QUERY)) {
      stmt.setString(1, searchTerm);
      try (ResultSet results = stmt.executeQuery()) {
        while (results.next()) {
          Record rec = new Record();
          rec.setSurname(results.getString(2));
          rec.setForename(results.getString(3));
          rec.setAddress(results.getString(4));
          rec.setDateOfBirth(results.getString(5));
          rec.setDoctorId(results.getString(6));
          rec.setDiagnosis(results.getString(7));
          records.add(rec);
        }
      }
    }
    return records;
  }

  private void renderInvalid(HttpServletResponse response, String message)
      throws IOException, TemplateException {
    Template template = fm.getTemplate("invalid.html");
    Map<String, Object> model = new HashMap<>();
    model.put("message", message);
    template.process(model, response.getWriter());
  }

  private boolean isAccountLocked(String username) {
    LoginAttemptState state = stateFor(username, false);
    if (state == null) {
      return false;
    }
    long now = System.currentTimeMillis();
    synchronized (state) {
      if (state.lockoutUntil > now) {
        return true;
      }
      if (state.lockoutUntil != 0 && state.lockoutUntil <= now) {
        state.lockoutUntil = 0;
        state.failures = 0;
      }
      return false;
    }
  }

  private void resetFailures(String username) {
    if (username == null) {
      return;
    }
    loginAttempts.remove(normalize(username));
  }

  private long recordFailure(String username) {
    LoginAttemptState state = stateFor(username, true);
    if (state == null) {
      return 0L;
    }
    long now = System.currentTimeMillis();
    synchronized (state) {
      if (state.lockoutUntil > now) {
        return state.lockoutUntil - now;
      }
      if (state.lockoutUntil != 0 && state.lockoutUntil <= now) {
        state.lockoutUntil = 0;
        state.failures = 0;
      }
      state.failures++;
      if (state.failures >= MAX_FAILED_ATTEMPTS) {
        state.lockoutUntil = now + LOCKOUT_DURATION_MILLIS;
        state.failures = 0;
        return state.lockoutUntil - now;
      }
      return 0L;
    }
  }

  private long lockoutMillisRemaining(String username) {
    LoginAttemptState state = stateFor(username, false);
    if (state == null) {
      return 0L;
    }
    long now = System.currentTimeMillis();
    synchronized (state) {
      if (state.lockoutUntil > now) {
        return state.lockoutUntil - now;
      }
      return 0L;
    }
  }

  private String buildLockoutMessage(String username) {
    long remainingMillis = lockoutMillisRemaining(username);
    if (remainingMillis <= 0) {
      remainingMillis = LOCKOUT_DURATION_MILLIS;
    }
    long minutes = TimeUnit.MILLISECONDS.toMinutes(remainingMillis);
    long seconds = TimeUnit.MILLISECONDS.toSeconds(remainingMillis) - TimeUnit.MINUTES.toSeconds(minutes);
    return String.format(
        "Too many failed login attempts. Your account is locked for %d minute(s) and %d second(s).",
        minutes, seconds);
  }

  private String buildThrottleMessage(long retryAfterMillis) {
    long millis = retryAfterMillis > 0 ? retryAfterMillis : RATE_LIMIT_WINDOW_MILLIS;
    long minutes = TimeUnit.MILLISECONDS.toMinutes(millis);
    long seconds = TimeUnit.MILLISECONDS.toSeconds(millis) - TimeUnit.MINUTES.toSeconds(minutes);
    return String.format(
        "Too many login attempts from your network. Please wait %d minute(s) and %d second(s) before trying again.",
        minutes, seconds);
  }

  private LoginAttemptState stateFor(String username, boolean create) {
    if (username == null || username.isBlank()) {
      return null;
    }
    String key = normalize(username);
    if (create) {
      return loginAttempts.computeIfAbsent(key, ignored -> new LoginAttemptState());
    }
    return loginAttempts.get(key);
  }

  private String normalize(String username) {
    return username.trim().toLowerCase();
  }

  private static final class LoginAttemptState {
    private int failures;
    private long lockoutUntil;
  }

  // ---- Password migration helpers ----
  private void migratePlaintextPasswords() throws ServletException {
    try {
      ensurePasswordHashColumn();
      // Hash any rows that still have plaintext and a null hash
      String selectSql = "select rowid, password, password_hash from user";
      String updateSql = "update user set password_hash=? where rowid=?";
      try (PreparedStatement sel = database.prepareStatement(selectSql);
           PreparedStatement upd = database.prepareStatement(updateSql);
           ResultSet rs = sel.executeQuery()) {
        while (rs.next()) {
          long rowId = rs.getLong(1);
          String plain = rs.getString(2);
          String hash = rs.getString(3);
          if ((hash == null || hash.isBlank()) && plain != null && !plain.isBlank()) {
            String bcrypt = BCrypt.hashpw(plain, BCrypt.gensalt(12));
            upd.setString(1, bcrypt);
            upd.setLong(2, rowId);
            upd.addBatch();
          }
        }
        upd.executeBatch();
      }
      // If all rows now have a password_hash, drop the insecure plaintext column when supported
      if (allAccountsHashed()) {
        dropPlaintextPasswordColumnIfExists();
      }
    } catch (SQLException e) {
      throw new ServletException(e.getMessage());
    }
  }

  private void ensurePasswordHashColumn() throws SQLException {
    if (!columnExists("user", "password_hash")) {
      try (Statement st = database.createStatement()) {
        st.executeUpdate("alter table user add column password_hash text");
      }
    }
  }

  private boolean columnExists(String table, String column) throws SQLException {
    // table and column are constant strings here (not user input)
    String pragma = "PRAGMA table_info(" + table + ")";
    try (Statement st = database.createStatement(); ResultSet rs = st.executeQuery(pragma)) {
      while (rs.next()) {
        String colName = rs.getString("name");
        if (column.equalsIgnoreCase(colName)) {
          return true;
        }
      }
      return false;
    }
  }

  private boolean allAccountsHashed() throws SQLException {
    final String countSql = "select count(*) from user where password_hash is null or trim(password_hash)=''";
    try (Statement st = database.createStatement(); ResultSet rs = st.executeQuery(countSql)) {
      if (rs.next()) {
        int missing = rs.getInt(1);
        return missing == 0;
      }
      return false;
    }
  }

  private void dropPlaintextPasswordColumnIfExists() throws SQLException {
    if (!columnExists("user", "password")) {
      return; // already dropped
    }
    try (Statement st = database.createStatement()) {
      // SQLite 3.35+ supports DROP COLUMN
      st.executeUpdate("alter table user drop column password");
    } catch (SQLException e) {
      // If DROP COLUMN is unsupported by the runtime SQLite, skip dropping to avoid breaking startup
      // (optional: could implement table rebuild here). For this assignment we fail open.
    }
  }
}
