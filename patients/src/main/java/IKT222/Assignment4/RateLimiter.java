package IKT222.Assignment4;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ThreadLocalRandom;


final class RateLimiter {

  private static final int MAX_BACKOFF_EXPONENT = 4;

  private final long windowMillis;
  private final int perPrincipalLimit;
  private final int perIpLimit;
  private final long backoffBaseMillis;
  private final long backoffMaxMillis;

  private final ConcurrentMap<String, State> states = new ConcurrentHashMap<>();

  RateLimiter(long windowMillis, int perPrincipalLimit, int perIpLimit,
      long backoffBaseMillis, long backoffMaxMillis) {
    this.windowMillis = Math.max(1L, windowMillis);
    this.perPrincipalLimit = Math.max(1, perPrincipalLimit);
    this.perIpLimit = Math.max(1, perIpLimit);
    this.backoffBaseMillis = Math.max(0L, backoffBaseMillis);
    this.backoffMaxMillis = Math.max(backoffBaseMillis, backoffMaxMillis);
  }

  RateLimitStatus beforeAttempt(String username, String clientIp) {
    long now = System.currentTimeMillis();
    RateLimitStatus status = RateLimitStatus.idle();

    State principalState = states.get(keyForPrincipal(username, clientIp));
    if (principalState != null) {
      RateStateSnapshot snapshot = principalState.snapshot(now, windowMillis);
      if (snapshot.empty) {
        states.remove(keyForPrincipal(username, clientIp), principalState);
      } else {
        status = status.merge(snapshot.status);
      }
    }

    State ipState = states.get(keyForIp(clientIp));
    if (ipState != null) {
      RateStateSnapshot snapshot = ipState.snapshot(now, windowMillis);
      if (snapshot.empty) {
        states.remove(keyForIp(clientIp), ipState);
      } else {
        status = status.merge(snapshot.status);
      }
    }

    return status;
  }

  void onSuccess(String username, String clientIp) {
    State principalState = states.get(keyForPrincipal(username, clientIp));
    if (principalState != null) {
      principalState.reset();
      states.remove(keyForPrincipal(username, clientIp), principalState);
    }
    State ipState = states.get(keyForIp(clientIp));
    if (ipState != null) {
      ipState.reset();
      states.remove(keyForIp(clientIp), ipState);
    }
  }

  void onFailure(String username, String clientIp) {
    long now = System.currentTimeMillis();

    State principalState = states.computeIfAbsent(
        keyForPrincipal(username, clientIp), ignored -> new State());
    principalState.recordFailure(now, perPrincipalLimit, windowMillis,
        backoffBaseMillis, backoffMaxMillis);

    State ipState = states.computeIfAbsent(keyForIp(clientIp), ignored -> new State());
    ipState.recordFailure(now, perIpLimit, windowMillis, backoffBaseMillis, backoffMaxMillis);
  }

  private static String keyForPrincipal(String username, String clientIp) {
    return "principal:" + normalize(username) + "|ip:" + normalizeIp(clientIp);
  }

  private static String keyForIp(String clientIp) {
    return "ip:" + normalizeIp(clientIp);
  }

  private static String normalize(String value) {
    if (value == null) {
      return "(anonymous)";
    }
    String trimmed = value.trim().toLowerCase();
    return trimmed.isEmpty() ? "(anonymous)" : trimmed;
  }

  private static String normalizeIp(String ip) {
    if (ip == null) {
      return "(unknown)";
    }
    String trimmed = ip.trim();
    return trimmed.isEmpty() ? "(unknown)" : trimmed;
  }

  static final class RateLimitStatus {
    private final boolean blocked;
    private final long retryAfterMillis;
    private final long delayMillis;

    private RateLimitStatus(boolean blocked, long retryAfterMillis, long delayMillis) {
      this.blocked = blocked;
      this.retryAfterMillis = Math.max(0L, retryAfterMillis);
      this.delayMillis = Math.max(0L, delayMillis);
    }

    static RateLimitStatus idle() {
      return new RateLimitStatus(false, 0L, 0L);
    }

    RateLimitStatus merge(RateLimitStatus other) {
      Objects.requireNonNull(other, "other");
      boolean combinedBlocked = this.blocked || other.blocked;
      long combinedRetry = combinedBlocked
          ? Math.max(this.retryAfterMillis, other.retryAfterMillis)
          : 0L;
      long combinedDelay = Math.max(this.delayMillis, other.delayMillis);
      return new RateLimitStatus(combinedBlocked, combinedRetry, combinedDelay);
    }

    boolean isBlocked() {
      return blocked;
    }

    long getRetryAfterMillis() {
      return retryAfterMillis;
    }

    long getDelayMillis() {
      return delayMillis;
    }
  }

  private static final class RateStateSnapshot {
    final RateLimitStatus status;
    final boolean empty;

    private RateStateSnapshot(RateLimitStatus status, boolean empty) {
      this.status = status;
      this.empty = empty;
    }
  }

  private static final class State {
    private final Deque<Long> failureTimestamps = new ArrayDeque<>();
    private int consecutiveFailures;
    private long cooldownUntil;
    private long blockedUntil;

    synchronized RateStateSnapshot snapshot(long now, long windowMillis) {
      prune(now, windowMillis);
      if (blockedUntil <= now) {
        blockedUntil = 0L;
      }
      if (cooldownUntil <= now) {
        cooldownUntil = 0L;
      }
      boolean isBlocked = blockedUntil > now;
      long retryAfter = isBlocked ? blockedUntil - now : 0L;
      long delay = cooldownUntil > now ? cooldownUntil - now : 0L;
      boolean emptyState = failureTimestamps.isEmpty() && consecutiveFailures == 0
          && cooldownUntil == 0L && blockedUntil == 0L;
      return new RateStateSnapshot(new RateLimitStatus(isBlocked, retryAfter, delay), emptyState);
    }

    synchronized void recordFailure(long now, int limit, long windowMillis,
        long backoffBaseMillis, long backoffMaxMillis) {
      prune(now, windowMillis);
      failureTimestamps.addLast(now);
      consecutiveFailures++;
      if (failureTimestamps.size() > limit) {
        long earliest = failureTimestamps.peekFirst();
        blockedUntil = Math.max(blockedUntil, earliest + windowMillis);
      }
      long delay = 0L;
      if (backoffBaseMillis > 0L) {
        int exponent = Math.min(consecutiveFailures - 1, MAX_BACKOFF_EXPONENT);
        delay = backoffBaseMillis * (1L << exponent);
        delay = Math.min(delay, backoffMaxMillis);
        long jitter = ThreadLocalRandom.current().nextLong(
            Math.max(1L, Math.min(250L, delay / 2L + 1L)));
        delay = Math.min(backoffMaxMillis, delay + jitter);
      }
      if (delay > 0L) {
        cooldownUntil = Math.max(cooldownUntil, now + delay);
      }
    }

    synchronized void reset() {
      failureTimestamps.clear();
      consecutiveFailures = 0;
      cooldownUntil = 0L;
      blockedUntil = 0L;
    }

    private void prune(long now, long windowMillis) {
      while (!failureTimestamps.isEmpty()) {
        long earliest = failureTimestamps.peekFirst();
        if (now - earliest > windowMillis) {
          failureTimestamps.removeFirst();
        } else {
          break;
        }
      }
      if (failureTimestamps.isEmpty()) {
        consecutiveFailures = 0;
      }
    }
  }
}
