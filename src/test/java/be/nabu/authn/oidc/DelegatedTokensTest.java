package be.nabu.authn.oidc;

import be.nabu.authn.oauth2.DelegatedTokens;
import be.nabu.authn.oauth2.DelegatedTokens.AccountEndpoint;
import be.nabu.authn.oauth2.DelegatedTokens.Callback;
import be.nabu.authn.oauth2.DelegatedTokens.Clients;
import be.nabu.authn.oauth2.DelegatedTokens.Configuration;
import be.nabu.authn.oauth2.DelegatedTokens.Disconnect;
import be.nabu.authn.oauth2.DelegatedTokens.Selection;
import be.nabu.authn.oauth2.OAuthClient;
import be.nabu.authn.oauth2.OAuthTokens.Access;
import be.nabu.authn.oauth2.OAuthTokens.Outcome;
import be.nabu.authn.oauth2.OAuthTokens.Target;
import be.nabu.authn.oauth2.ServiceTokens;
import be.nabu.authn.DelegatedGrantKey;
import be.nabu.authn.PasswordProvider;
import be.nabu.authn.DelegatedAuthorizations.Authorization;
import be.nabu.authn.DelegatedAuthorizations.Time;
import be.nabu.authn.Directory.EvidencePath;
import be.nabu.authn.Directory.Requirement;
import be.nabu.authn.api.Factor;
import be.nabu.authn.api.ProofProvider.Key;
import be.nabu.authn.persistence.Oauth2Authorization;

import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.pkce.CodeChallenge;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsServer;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.inject.Specializes;
import jakarta.transaction.Status;
import jakarta.transaction.Synchronization;
import jakarta.transaction.TransactionSynchronizationRegistry;
import jakarta.enterprise.inject.Alternative;
import jakarta.enterprise.inject.Produces;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocketFactory;
import org.jboss.weld.environment.se.Weld;
import org.jboss.weld.environment.se.WeldContainer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

class DelegatedTokensTest {
	private static final Key CLIENT = new Key("fixture.outbound");
	private static final Authorization ALLOW = (action, binding, id) -> true;
	private static final Authorization DENY = (action, binding, id) -> false;
	private static final ThreadLocal<Clients> CONFIG = new ThreadLocal<>();
	private static final String VERIFIER = "k".repeat(42) + "A";
	private static final String WRONG = "o".repeat(42) + "A";
	private static final String APPLICATION = "fixture.application";
	@TempDir private Path temp;
	private HttpsServer server;
	private ExecutorService provider;
	private FixtureTime time;
	private long renewal = 60;
	private boolean revocationEndpoint = true;
	private volatile boolean rejectRevocation;
	private volatile long accessLife = 30;
	private volatile long tokenDelay;
	private volatile long accountDelay;
	private volatile Runnable onDroppedAccount = () -> {};
	private volatile int dropAccountAt;
	private volatile boolean redirectAccount;
	private final AtomicInteger redirected = new AtomicInteger();
	private volatile Long echoedLifetime;
	private volatile boolean trickleToken;
	private volatile boolean trickleAccount;
	private volatile Runnable beforeTokenBody = () -> {};
	private SSLSocketFactory originalFactory;
	private URI origin;
	private OAuthClient client;
	private Target target;
	private Target otherTarget;
	private final AtomicInteger tokens = new AtomicInteger();
	private final AtomicInteger accounts = new AtomicInteger();
	private final List<String> revoked = new CopyOnWriteArrayList<>();
	private volatile String challenge;
	private volatile String refresh = "initial-refresh";
	private volatile String mode = "valid";
	private volatile CountDownLatch entered;
	private volatile CountDownLatch release;

	@BeforeEach
	void setup() throws Exception {
		originalFactory = HTTPRequest.getDefaultSSLSocketFactory();
		server = HttpsFixture.open(temp);
		provider = Executors.newVirtualThreadPerTaskExecutor();
		server.setExecutor(provider);
		origin = URI.create("https://localhost:" + server.getAddress().getPort());
		client = new OAuthClient(CLIENT, origin.resolve("/token"), "outbound", "fixture-secret");
		target = new Target(origin.resolve("/resource"), Set.of("read", "write"));
		otherTarget = new Target(origin.resolve("/resource"), Set.of("read"));
		server.createContext("/token", this::token);
		server.createContext("/account", request -> {
			if (accounts.incrementAndGet() == dropAccountAt) {
				onDroppedAccount.run();
				request.close();
				return;
			}
			if (redirectAccount) {
				request.getResponseHeaders().set("Location", origin.resolve("/redirected").toString());
				json(request, 307, "");
				return;
			}
			var bearer = request.getRequestHeaders().getFirst("Authorization");
			var authenticated = "GET".equals(request.getRequestMethod()) && bearer != null && bearer.matches("Bearer access-[0-9]+");
			respond(request, authenticated ? 200 : 401, "{\"account_id\":\"" + ("wrong-account".equals(mode) ? "other" : "Account-123") + "\"}", accountDelay, trickleAccount);
		});
		server.createContext("/redirected", request -> {
			redirected.incrementAndGet();
			json(request, 200, "{\"account_id\":\"Account-123\"}");
		});
		server.createContext("/revoke", request -> {
			var form = form(request);
			var valid = basic(request) && form.getOrDefault("token", List.of("")).getFirst().matches("access-[0-9]+|initial-refresh|rotated-refresh");
			if (valid) {
				revoked.add(form.get("token").getFirst());
			}
			json(request, valid && !rejectRevocation ? 200 : 400, "");
		});
		server.start();
	}

	@AfterEach
	void stop() {
		if (server != null) {
			server.stop(0);
			provider.shutdownNow();
			HTTPRequest.setDefaultSSLSocketFactory(originalFactory);
		}
		CONFIG.remove();
	}

	@Test
	void cachesOnlyExactServiceTargetsAndRenewsOnBoundary() {
		var clock = new Clock() {
			private Instant time = Instant.now();
			@Override public ZoneId getZone() { return ZoneOffset.UTC; }
			@Override public Clock withZone(ZoneId zone) { throw new UnsupportedOperationException(); }
			@Override public Instant instant() { return time; }
		};
		var second = new OAuthClient(new Key("fixture.second"), client.tokenEndpoint(), client.clientId(), client.clientSecret());
		var service = new ServiceTokens(Set.of(new ServiceTokens.Configuration(client, Set.of(target, otherTarget)),
			new ServiceTokens.Configuration(second, Set.of(target))), clock, Duration.ofSeconds(2));
		var first = assertInstanceOf(Access.class, service.access(CLIENT, target));
		assertSame(first, service.access(CLIENT, target));
		assertNotEquals(first, service.access(CLIENT, otherTarget));
		assertNotEquals(first, service.access(second.name(), target));
		assertEquals(Outcome.DENIED, service.access(second.name(), otherTarget));
		assertEquals(Outcome.DENIED, service.access(CLIENT, new Target(URI.create(target.resource().toString().replace("localhost", "LOCALHOST")), target.scopes())));
		assertEquals(3, tokens.get());
		clock.time = first.expiresAt().minusSeconds(2);
		mode = "wrong-scope";
		assertEquals(Outcome.UNAVAILABLE, service.access(CLIENT, target));
		mode = "valid";
		assertNotEquals(first, assertInstanceOf(Access.class, service.access(CLIENT, target)));
		assertEquals(5, tokens.get());
		assertEquals(0, accounts.get());
	}

	@Test
	void verifiesConsentBindingAndAccountBeforeExposingOnlyGrantId() throws Exception {
		configure(false, "r1");
		try (var core = new CoreFixture(); var node = core.node(Host.class)) {
			var grants = node.select(DelegatedTokens.class).get();
			var selection = subject(core);
			assertNull(grants.start(selection, initiator(), DENY));
			var attempt = start(grants, selection);
			assertNull(grants.complete(selection, new Callback(attempt.state(), WRONG, attempt.issuer(), attempt.code(), null), ALLOW));
			assertEquals(0, tokens.get());
			assertNull(grants.complete(selection, new Callback(attempt.state(), VERIFIER, origin + "/another", attempt.code(), null), ALLOW));
			assertNull(grants.complete(selection, attempt, ALLOW));
			assertEquals(0, tokens.get());
			mode = "wrong-account";
			assertNull(grants.complete(selection, start(grants, selection), ALLOW));
			assertEquals(1, accounts.get());
			mode = "valid";
			attempt = start(grants, selection);
			var id = assertNotNullId(grants.complete(selection, attempt, ALLOW));
			assertNull(grants.complete(selection, attempt, ALLOW));
			core.read(em -> {
				var row = em.find(Oauth2Authorization.class, id);
				assertNull(row.getAuthentication());
				assertNull(row.getProvider());
				assertNull(row.getStateDigest());
				assertNull(row.getSealedVerifier());
				assertFalse(new String(row.getSealedRefresh(), StandardCharsets.UTF_8).contains("initial-refresh"));
				assertFalse(new String(row.getSealedAccess(), StandardCharsets.UTF_8).contains("access-2"));
				return null;
			});
			assertEquals(Outcome.DENIED, grants.access(selection, UUID.randomUUID(), ALLOW));
			assertEquals(Outcome.DENIED, grants.access(selection, id, DENY));
			for (var wrong : List.of(subject(core), new Selection(selection.subject(), APPLICATION, CLIENT, otherTarget, selection.externalAccount()),
					new Selection(selection.subject(), APPLICATION, CLIENT, target, "other"),
					new Selection(selection.subject(), "fixture.other", CLIENT, target, selection.externalAccount()))) {
				assertEquals(Outcome.DENIED, grants.access(wrong, id, ALLOW));
			}
			configure(false, "r2");
			assertEquals(Outcome.DENIED, grants.access(selection, id, ALLOW));
			configure(false, "r1");
			assertEquals(Disconnect.DENIED, grants.disconnect(selection, id, DENY));
			assertEquals(Disconnect.REVOKED, grants.disconnect(selection, id, ALLOW));
			assertEquals(List.of("initial-refresh", "access-1", "initial-refresh", "access-2"), revoked);
			assertEquals(Outcome.RECONNECT, grants.access(selection, id, ALLOW));
		}
	}

	@Test
	void outboundAccessDoesNotCreateLocalUserCredentials() throws Exception {
		configure(false, "r1");
		try (var core = new CoreFixture(); var node = core.node(Host.class)) {
			var selection = subject(core);
			core.directory().setLoginMfaMandated(selection.subject(), true);
			var grants = node.select(DelegatedTokens.class).get();
			var id = assertNotNullId(grants.complete(selection, start(grants, selection), ALLOW));
			var delegated = assertInstanceOf(Access.class, grants.access(selection, id, ALLOW));
			var service = new ServiceTokens(Set.of(new ServiceTokens.Configuration(client, Set.of(target))), Clock.systemUTC(), Duration.ZERO);
			var application = assertInstanceOf(Access.class, service.access(CLIENT, target));
			var boundary = be.nabu.authn.SignIn.Boundary.builder(APPLICATION, 120, 120).realms(Set.of(), true).refresh(120).build();
			for (var credential : List.of(delegated.value(), application.value())) {
				assertTrue(core.signIn().validate(boundary, credential, null).isEmpty());
				assertTrue(core.signIn().refresh(boundary, credential, null).isEmpty());
			}
			core.read(em -> {
				assertEquals(0L, em.createQuery("select count(a) from SubjectAuthentication a", Long.class).getSingleResult().longValue());
				assertEquals(0L, em.createQuery("select count(t) from SubjectToken t", Long.class).getSingleResult().longValue());
				assertEquals(1L, em.createQuery("select count(a) from Oauth2Authorization a", Long.class).getSingleResult().longValue());
				return null;
			});
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"rotate", "disconnect", "abandoned", "invalid", "ambiguous", "reuse", "no-reuse"})
	void serializesConsumptiveRefreshAcrossNodes(String scenario) throws Exception {
		configure("reuse".equals(scenario), "r1");
		try (var core = new CoreFixture(); var a = core.node(Host.class); var b = core.node(Host.class);
				var workers = Executors.newSingleThreadExecutor()) {
			var first = a.select(DelegatedTokens.class).get();
			var second = b.select(DelegatedTokens.class).get();
			var selected = subject(core);
			var id = assertNotNullId(first.complete(selected, start(first, selected), ALLOW));
			mode = scenario;
			// The producer configuration is host-owned; give the worker the same immutable snapshot.
			var config = CONFIG.get();
			entered = new CountDownLatch(1);
			release = new CountDownLatch(1);
			var pending = workers.submit(() -> {
				CONFIG.set(config);
				try {
					return first.access(selected, id, ALLOW);
				}
				finally {
					CONFIG.remove();
				}
			});
			try {
				assertTrue(entered.await(5, TimeUnit.SECONDS));
				assertEquals(Outcome.BUSY, second.access(selected, id, ALLOW));
				assertEquals(2, tokens.get());
				core.read(em -> {
					var row = em.find(Oauth2Authorization.class, id);
					assertNull(row.getSealedRefresh());
					assertNull(row.getSealedAccess());
					if ("abandoned".equals(scenario)) {
						row.setRefreshClaimExpiresAt(Instant.now().minusSeconds(1));
					}
					return null;
				});
				if ("disconnect".equals(scenario)) {
					assertEquals(Disconnect.LOCAL_ONLY, second.disconnect(selected, id, ALLOW));
				}
				if ("abandoned".equals(scenario)) {
					assertEquals(1, b.select(be.nabu.authn.DelegatedAuthorizations.class).get().expireGrants());
				}
			}
			finally {
				release.countDown();
			}
			var result = pending.get(5, TimeUnit.SECONDS);
			if (Set.of("disconnect", "abandoned", "invalid", "ambiguous").contains(scenario)) {
				assertEquals(Outcome.RECONNECT, result);
				assertEquals(Outcome.RECONNECT, second.access(selected, id, ALLOW));
				assertEquals(2, tokens.get());
				assertEquals(Set.of("disconnect", "abandoned").contains(scenario) ? List.of("rotated-refresh", "access-2") : List.of(), revoked);
			}
			else {
				var access = assertInstanceOf(Access.class, result);
				var next = assertInstanceOf(Access.class, second.access(selected, id, ALLOW));
				assertEquals("no-reuse".equals(scenario) ? 2 : 3, tokens.get());
				assertEquals("no-reuse".equals(scenario), access.equals(next));
			}
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"wrong-scope", "wrong-resource", "duplicate", "malformed", "trailing", "error-body"})
	void cleansUpOnlyTrustworthyRejectedResponses(String scenario) throws Exception {
		configure(false, "r1");
		try (var core = new CoreFixture(); var node = core.node(Host.class)) {
			var grants = node.select(DelegatedTokens.class).get();
			var selected = subject(core);
			mode = scenario;
			var callback = start(grants, selected);
			assertNull(grants.complete(selected, callback, ALLOW));
			assertNull(grants.complete(selected, callback, ALLOW));
			assertEquals(1, tokens.get());
			assertEquals(0, accounts.get());
			assertEquals(Set.of("wrong-scope", "wrong-resource").contains(scenario)
				? List.of("initial-refresh", "access-1") : List.of(), revoked);
			assertEquals(Outcome.DENIED, grants.access(selected, flow(callback), ALLOW));
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"consent-token", "consent-account", "consent-shared", "refresh-token", "refresh-account", "refresh-shared"})
	void enforcesOneHardBudgetAcrossProviderCalls(String scenario) throws Exception {
		configure(false, "r1");
		try (var core = new CoreFixture(); var node = timedNode()) {
			var grants = node.select(DelegatedTokens.class).get();
			var selected = subject(core);
			var callback = start(grants, selected);
			var id = flow(callback);
			var refreshing = scenario.startsWith("refresh");
			if (refreshing) {
				assertEquals(id, grants.complete(selected, callback, ALLOW));
			}
			var cutoff = core.read(em -> {
				var row = em.find(Oauth2Authorization.class, id);
				return refreshing ? row.getGrantExpiresAt() : row.getExpiresAt();
			});
			time.set(cutoff.minusMillis(1600));
			trickleToken = scenario.endsWith("token");
			trickleAccount = scenario.endsWith("account");
			if (scenario.endsWith("shared")) {
				// Each stage fits on its own; together they exceed the persisted claim budget.
				tokenDelay = 900;
				accountDelay = 1300;
			}
			var started = System.nanoTime();
			if (refreshing) {
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
			}
			else {
				assertNull(grants.complete(selected, callback, ALLOW));
				assertNull(grants.complete(selected, callback, ALLOW));
			}
			assertTrue(Duration.ofNanos(System.nanoTime() - started).toMillis() < 2600);
			assertEquals(refreshing ? 2 : 1, tokens.get());
			assertEquals((refreshing ? 1 : 0) + (trickleToken ? 0 : 1), accounts.get());
			assertEquals(trickleToken ? List.of() : refreshing ? List.of("rotated-refresh", "access-2") : List.of("initial-refresh", "access-1"), revoked);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"claim-before-account", "access-before-account", "claim-policy", "grant-policy", "policy-veto"})
	void rejectsAtExactBoundariesAndCleansUp(String scenario) throws Exception {
		configure(false, "r1");
		try (var core = new CoreFixture(); var node = timedNode()) {
			var grants = node.select(DelegatedTokens.class).get();
			var selected = subject(core);
			var callback = start(grants, selected);
			var id = flow(callback);
			var refreshing = "grant-policy".equals(scenario);
			if (refreshing) {
				assertEquals(id, grants.complete(selected, callback, ALLOW));
			}
			var cutoff = core.read(em -> {
				var row = em.find(Oauth2Authorization.class, id);
				return refreshing ? row.getGrantExpiresAt() : row.getExpiresAt();
			});
			var claimedAt = cutoff.minusSeconds(5);
			time.set(claimedAt);
			if (scenario.endsWith("before-account")) {
				if ("access-before-account".equals(scenario)) {
					accessLife = 1;
				}
				beforeTokenBody = () -> time.set("access-before-account".equals(scenario) ? claimedAt.plusSeconds(1) : cutoff);
			}
			Authorization policy = (action, binding, ignored) -> {
				if (accounts.get() == (refreshing ? 2 : 1)) {
					if ("policy-veto".equals(scenario)) {
						return false;
					}
					if (scenario.endsWith("policy")) {
						time.set(cutoff);
					}
				}
				return true;
			};
			if (refreshing) {
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, policy));
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
			}
			else {
				assertNull(grants.complete(selected, callback, policy));
				assertNull(grants.complete(selected, callback, ALLOW));
				assertEquals(cutoff, core.read(em -> em.find(Oauth2Authorization.class, id).getClaimExpiresAt()));
			}
			assertEquals(refreshing ? 2 : 1, tokens.get());
			assertEquals(refreshing ? 2 : scenario.endsWith("before-account") ? 0 : 1, accounts.get());
			assertEquals(refreshing ? List.of("rotated-refresh", "access-2") : List.of("initial-refresh", "access-1"), revoked);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"absent", "expired", "margin", "before-dispatch", "expired-rotation", "omit", "omit-expired", "malformed-refresh", "reused-rejected"})
	void honorsRefreshLifetimeIndependentlyOfAccess(String scenario) throws Exception {
		renewal = 10;
		configure(true, "r1");
		try (var core = new CoreFixture(); var node = timedNode()) {
			var grants = node.select(DelegatedTokens.class).get();
			var selected = subject(core);
			var now = time.now();
			time.set(now);
			mode = scenario;
			var id = assertNotNullId(grants.complete(selected, start(grants, selected), ALLOW));
			assertEquals(now.plusSeconds(20), core.read(em -> em.find(Oauth2Authorization.class, id).getClaimExpiresAt()));
			var initial = assertInstanceOf(Access.class, grants.access(selected, id, ALLOW));
			var margin = initial.expiresAt().minusSeconds(10);
			var predecessorExpiry = margin.plusSeconds(3);
			if (Set.of("expired", "before-dispatch", "omit", "omit-expired").contains(scenario)) {
				var expiry = "expired".equals(scenario) ? margin : predecessorExpiry;
				core.read(em -> {
					em.find(Oauth2Authorization.class, id).setRefreshExpiresAt(expiry);
					return null;
				});
			}
			time.set(margin.minusNanos(1000));
			assertEquals(initial, grants.access(selected, id, ALLOW));
			assertEquals(1, tokens.get());
			time.set(margin);
			if (Set.of("absent", "expired").contains(scenario)) {
				assertEquals(initial, grants.access(selected, id, ALLOW));
				time.set(initial.expiresAt());
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
				assertEquals(1, tokens.get());
				return;
			}
			if ("before-dispatch".equals(scenario)) {
				var tx = node.select(TransactionSynchronizationRegistry.class).get();
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, (action, binding, ignored) -> {
					afterCompletion(tx, () -> time.set(predecessorExpiry));
					return true;
				}));
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
				assertEquals(1, tokens.get());
				assertEquals(List.of(), revoked);
				return;
			}
			if ("margin".equals(scenario)) {
				beforeTokenBody = () -> assertEquals(margin.plusSeconds(20),
					core.read(em -> em.find(Oauth2Authorization.class, id).getRefreshClaimExpiresAt()));
			}
			if ("omit-expired".equals(scenario)) {
				mode = "omit";
				beforeTokenBody = () -> time.set(predecessorExpiry);
			}
			if ("reused-rejected".equals(scenario)) {
				mode = "omit";
				beforeTokenBody = () -> mode = "wrong-account";
			}
			var renewed = grants.access(selected, id, (action, binding, ignored) -> {
				if ("expired-rotation".equals(scenario) && accounts.get() == 2) {
					time.set(margin.plusSeconds(2));
				}
				return true;
			});
			assertEquals(2, tokens.get());
			if (Set.of("malformed-refresh", "reused-rejected").contains(scenario)) {
				assertEquals(Outcome.RECONNECT, renewed);
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
				assertEquals("malformed-refresh".equals(scenario) ? List.of("access-2") : List.of("initial-refresh", "access-2"), revoked);
				return;
			}
			var access = assertInstanceOf(Access.class, renewed);
			assertEquals("access-2", access.value());
			var storedExpiry = core.read(em -> {
				var row = em.find(Oauth2Authorization.class, id);
				assertEquals(Set.of("expired-rotation", "omit-expired").contains(scenario), row.getSealedRefresh() == null);
				return row.getRefreshExpiresAt();
			});
			assertEquals("omit".equals(scenario) ? predecessorExpiry : null, storedExpiry);
		}
	}

	@ParameterizedTest
	@ValueSource(booleans = {false, true})
	void preservesLocalTerminationWhenRevocationCannotSucceed(boolean missing) throws Exception {
		revocationEndpoint = !missing;
		rejectRevocation = true;
		configure(false, "r1");
		try (var core = new CoreFixture(); var node = core.node(Host.class)) {
			var grants = node.select(DelegatedTokens.class).get();
			var selected = subject(core);
			var id = assertNotNullId(grants.complete(selected, start(grants, selected), ALLOW));
			assertEquals(Disconnect.LOCAL_ONLY, grants.disconnect(selected, id, ALLOW));
			assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
			assertEquals(Disconnect.LOCAL_ONLY, grants.disconnect(selected, id, ALLOW));
			assertEquals(1, tokens.get());
			assertEquals(missing ? List.of() : List.of("initial-refresh", "access-1"), revoked);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"consent-rollback", "refresh-rollback", "consent-commit", "refresh-commit"})
	void reconcilesUncertainPublicationWithoutReplayingOrRevokingOwnedTokens(String scenario) throws Exception {
		configure(false, "r1");
		try (var core = new CoreFixture(); var node = core.node(Host.class)) {
			var grants = node.select(DelegatedTokens.class).get();
			var selected = subject(core);
			var callback = start(grants, selected);
			var id = flow(callback);
			var refreshing = scenario.startsWith("refresh");
			var rollback = scenario.endsWith("rollback");
			if (refreshing) {
				assertEquals(id, grants.complete(selected, callback, ALLOW));
			}
			var tx = node.select(TransactionSynchronizationRegistry.class).get();
			Authorization failPublication = (action, binding, ignored) -> {
				if (accounts.get() == (refreshing ? 2 : 1)) {
					if (rollback) {
						throw new IllegalStateException("Fixture rollback");
					}
					else {
						afterCompletion(tx, () -> { throw new IllegalStateException("Fixture lost commit acknowledgement"); });
					}
				}
				return true;
			};
			if (refreshing) {
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, failPublication));
			}
			else {
				assertNull(grants.complete(selected, callback, failPublication));
				assertNull(grants.complete(selected, callback, ALLOW));
			}
			core.read(em -> {
				var row = em.find(Oauth2Authorization.class, id);
				assertEquals(rollback, row.getSealedAccess() == null);
				assertNull(row.getRefreshClaim());
				return null;
			});
			assertEquals(refreshing ? 2 : 1, tokens.get());
			assertEquals(!rollback ? List.of() : refreshing ? List.of("rotated-refresh", "access-2") : List.of("initial-refresh", "access-1"), revoked);
		}
	}

	private static void afterCompletion(TransactionSynchronizationRegistry registry, Runnable operation) {
		registry.registerInterposedSynchronization(new Synchronization() {
			@Override public void beforeCompletion() {}
			@Override public void afterCompletion(int status) {
				if (status == Status.STATUS_COMMITTED) {
					operation.run();
				}
			}
		});
	}

	@ParameterizedTest
	@ValueSource(strings = {"consent-drop", "refresh-drop", "consent-expired", "refresh-expired", "consent-redirect", "refresh-redirect"})
	void accountVerificationDispatchesAtMostOnce(String scenario) throws Exception {
		configure(false, "r1");
		try (var core = new CoreFixture(); var node = timedNode()) {
			var grants = node.select(DelegatedTokens.class).get();
			var selected = subject(core);
			var now = time.now();
			time.set(now);
			var callback = start(grants, selected);
			var id = flow(callback);
			var refreshing = scenario.startsWith("refresh");
			if (refreshing) {
				assertEquals(id, grants.complete(selected, callback, ALLOW));
			}
			redirectAccount = scenario.endsWith("redirect");
			if (!redirectAccount) {
				dropAccountAt = refreshing ? 2 : 1;
			}
			if (scenario.endsWith("expired")) {
				onDroppedAccount = () -> time.set(now.plusSeconds(20));
			}
			if (refreshing) {
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
			}
			else {
				assertNull(grants.complete(selected, callback, ALLOW));
				assertNull(grants.complete(selected, callback, ALLOW));
			}
			assertEquals(refreshing ? 2 : 1, tokens.get());
			assertEquals(refreshing ? 2 : 1, accounts.get());
			assertEquals(0, redirected.get());
			assertEquals(refreshing ? List.of("rotated-refresh", "access-2") : List.of("initial-refresh", "access-1"), revoked);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"disabled", "longer", "omitted", "shorter", "expired-response", "expired-publication", "rejected", "rejected-disabled"})
	void echoedRefreshNeverRotatesOrExtendsPredecessor(String scenario) throws Exception {
		renewal = 10;
		var reuse = !scenario.endsWith("disabled");
		configure(reuse, "r1");
		try (var core = new CoreFixture(); var node = timedNode()) {
			var grants = node.select(DelegatedTokens.class).get();
			var selected = subject(core);
			var now = time.now();
			time.set(now);
			var id = assertNotNullId(grants.complete(selected, start(grants, selected), ALLOW));
			var margin = now.plusSeconds(20);
			var originalExpiry = margin.plusSeconds(3);
			core.read(em -> {
				em.find(Oauth2Authorization.class, id).setRefreshExpiresAt(originalExpiry);
				return null;
			});
			time.set(margin);
			mode = "echo";
			echoedLifetime = "omitted".equals(scenario) ? null : Long.valueOf("shorter".equals(scenario) ? 2 : 600);
			if ("expired-response".equals(scenario)) {
				beforeTokenBody = () -> time.set(originalExpiry);
			}
			if (scenario.startsWith("rejected")) {
				beforeTokenBody = () -> mode = "wrong-account";
			}
			var renewed = grants.access(selected, id, (action, binding, ignored) -> {
				if ("expired-publication".equals(scenario) && accounts.get() == 2) {
					time.set(originalExpiry);
				}
				return true;
			});
			if (scenario.startsWith("rejected")) {
				assertEquals(Outcome.RECONNECT, renewed);
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
				assertEquals(List.of("initial-refresh", "access-2"), revoked);
			}
			else {
				var access = assertInstanceOf(Access.class, renewed);
				assertEquals("access-2", access.value());
				var expected = !reuse || scenario.startsWith("expired") ? null : "shorter".equals(scenario) ? margin.plusSeconds(2) : originalExpiry;
				core.read(em -> {
					var row = em.find(Oauth2Authorization.class, id);
					assertEquals(expected, row.getRefreshExpiresAt());
					assertEquals(expected == null, row.getSealedRefresh() == null);
					return null;
				});
				time.set(access.expiresAt().minusSeconds(1));
				assertEquals(access, grants.access(selected, id, ALLOW));
				time.set(access.expiresAt());
				assertEquals(Outcome.RECONNECT, grants.access(selected, id, ALLOW));
				assertEquals(List.of(), revoked);
			}
			assertEquals(2, tokens.get());
			assertEquals(2, accounts.get());
		}
	}

	private void configure(boolean reuse, String revision) {
		var endpoint = new AccountEndpoint(origin.resolve("/account"), "account_id");
		CONFIG.set(new Clients(Map.of(CLIENT, new Configuration(client, origin.resolve("/issuer"), origin.resolve("/auth"),
			origin.resolve("/return"), Map.of(target, endpoint, otherTarget, endpoint), revocationEndpoint ? origin.resolve("/revoke") : null, revision, 600, renewal, reuse))));
	}

	@Dependent
	public static class Host {
		@Produces Clients clients() { return CONFIG.get(); }
		@Produces DelegatedGrantKey key() { return new DelegatedGrantKey(new byte[32]); }
	}

	@Specializes
	@Alternative
	@Priority(1)
	@ApplicationScoped
	public static class FixtureTime extends Time {
		private volatile Instant now;
		public void set(Instant value) { now = value; }
		@Override public Instant now() { return now == null ? super.now() : now; }
	}

	private WeldContainer timedNode() {
		var node = new Weld().addBeanClasses(CoreFixture.Beans.class, CoreFixture.LocalTransaction.class,
			Host.class, FixtureTime.class).initialize();
		time = node.select(FixtureTime.class).get();
		return node;
	}

	private static UUID flow(Callback callback) {
		return UUID.fromString(callback.state().substring(0, 36));
	}

	private static UUID assertNotNullId(UUID id) {
		assertNotNull(id);
		return id;
	}

	private Selection subject(CoreFixture core) {
		var directory = core.directory();
		var policy = directory.publishPolicy("fixture.policy", Map.of("login", List.of(new EvidencePath(false,
			List.of(new Requirement(1, Factor.KNOWLEDGE, PasswordProvider.KEY.name(), 90, Set.of(PasswordProvider.KEY)))))), null);
		return new Selection(directory.provision(policy, null, null), APPLICATION, CLIENT, target, "Account-123");
	}

	private static String initiator() throws Exception {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
	}

	private Callback start(DelegatedTokens grants, Selection selection) throws Exception {
		var redirect = grants.start(selection, initiator(), ALLOW);
		assertNotNull(redirect);
		var query = URLUtils.parseParameters(redirect.getRawQuery());
		assertEquals(List.of("S256"), query.get("code_challenge_method"));
		assertEquals(List.of(target.resource().toString()), query.get("resource"));
		assertEquals(List.of(target.scopeValue()), query.get("scope"));
		assertFalse(query.containsKey("nonce"));
		challenge = query.get("code_challenge").getFirst();
		return new Callback(query.get("state").getFirst(), VERIFIER, origin + "/issuer", "fixture-code", null);
	}

	private void token(HttpExchange request) throws IOException {
		var sequence = tokens.incrementAndGet();
		var form = form(request);
		var grant = form.getOrDefault("grant_type", List.of("")).getFirst();
		var scope = form.getOrDefault("scope", List.of("authorization_code".equals(grant) ? target.scopeValue() : "")).getFirst();
		if (!basic(request) || !List.of(target.resource().toString()).equals(form.get("resource"))
				|| !Set.of(target.scopeValue(), otherTarget.scopeValue()).contains(scope)) {
			json(request, 400, "{}");
			return;
		}
		String replacement = "";
		if ("authorization_code".equals(grant) && List.of("fixture-code").equals(form.get("code"))
				&& List.of(origin + "/return").equals(form.get("redirect_uri"))
				&& challenge.equals(CodeChallenge.compute(CodeChallengeMethod.S256, new CodeVerifier(form.get("code_verifier").getFirst())).getValue())) {
			if (!"absent".equals(mode)) {
				replacement = ",\"refresh_token\":\"initial-refresh\",\"refresh_expires_in\":600";
			}
		}
		else if ("refresh_token".equals(grant) && List.of(refresh).equals(form.get("refresh_token"))) {
			if (entered != null) {
				entered.countDown();
				await(release, 5000);
			}
			if ("invalid".equals(mode)) {
				json(request, 400, "{\"error\":\"invalid_grant\"}");
				return;
			}
			if ("ambiguous".equals(mode)) {
				request.close();
				return;
			}
			if ("malformed-refresh".equals(mode)) {
				replacement = ",\"refresh_token\":null";
			}
			else if ("echo".equals(mode)) {
				replacement = ",\"refresh_token\":\"" + refresh + "\"";
				if (echoedLifetime != null) {
					replacement += ",\"refresh_expires_in\":" + echoedLifetime;
				}
			}
			else if (!Set.of("reuse", "no-reuse", "omit").contains(mode)) {
				refresh = "rotated-refresh";
				replacement = ",\"refresh_token\":\"rotated-refresh\"";
				if ("expired-rotation".equals(mode)) {
					replacement += ",\"refresh_expires_in\":2";
				}
			}
		}
		else if (!"client_credentials".equals(grant)) {
			json(request, 400, "{}");
			return;
		}
		var body = "{\"access_token\":\"access-" + sequence + "\",\"expires_in\":" + accessLife + ",\"token_type\":\"Bearer\",\"scope\":\""
			+ ("wrong-scope".equals(mode) ? "read unexpected" : scope) + "\"" + replacement;
		body += switch (mode) {
			case "wrong-resource" -> ",\"resource\":\"https://localhost/other\"}";
			case "duplicate" -> ",\"access_token\":\"access-900\"}";
			case "malformed" -> ",";
			case "trailing" -> "}{}";
			case "error-body" -> ",\"error\":\"invalid_grant\"}";
			default -> "}";
		};
		beforeTokenBody.run();
		respond(request, 200, body, tokenDelay, trickleToken);
	}

	private static void respond(HttpExchange request, int status, String body, long delay, boolean trickle) throws IOException {
		if (!trickle) {
			if (delay != 0) {
				await(new CountDownLatch(1), delay);
			}
			json(request, status, body);
			return;
		}
		try (request) {
			request.getResponseHeaders().set("Content-Type", "application/json");
			request.sendResponseHeaders(status, 0);
			for (var value : body.getBytes(StandardCharsets.UTF_8)) {
				request.getResponseBody().write(value);
				request.getResponseBody().flush();
				await(new CountDownLatch(1), 150);
			}
		}
		catch (IOException exception) {
			System.getLogger(DelegatedTokensTest.class.getName()).log(System.Logger.Level.DEBUG, "Fixture response cancelled ({0})", exception.getClass().getSimpleName());
		}
	}

	private static void await(CountDownLatch latch, long millis) throws IOException {
		try {
			if (!latch.await(millis, TimeUnit.MILLISECONDS) && millis == 5000) {
				throw new IOException("Fixture latch expired");
			}
		}
		catch (InterruptedException exception) {
			Thread.currentThread().interrupt();
			System.getLogger(DelegatedTokensTest.class.getName()).log(System.Logger.Level.DEBUG, "Fixture response interrupted");
			throw new IOException(exception);
		}
	}

	private static Map<String, List<String>> form(HttpExchange request) throws IOException {
		return URLUtils.parseParameters(new String(request.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
	}

	private static boolean basic(HttpExchange request) {
		var basic = "Basic " + Base64.getEncoder().encodeToString("outbound:fixture-secret".getBytes(StandardCharsets.US_ASCII));
		return "POST".equals(request.getRequestMethod()) && basic.equals(request.getRequestHeaders().getFirst("Authorization"));
	}

	private static void json(HttpExchange request, int status, String body) throws IOException {
		try (request) {
			var bytes = body.getBytes(StandardCharsets.UTF_8);
			request.getResponseHeaders().set("Content-Type", "application/json");
			request.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
			request.getResponseBody().write(bytes);
		}
	}
}
