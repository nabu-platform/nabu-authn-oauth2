package be.nabu.authn.oidc;

import be.nabu.authn.OidcAuthorizations;
import be.nabu.authn.OidcFlowKey;
import be.nabu.authn.PasswordProvider;
import be.nabu.authn.SignIn;
import be.nabu.authn.AttemptLimiter.Decision;
import be.nabu.authn.Directory.EvidencePath;
import be.nabu.authn.Directory.Requirement;
import be.nabu.authn.api.ProofProvider.Key;
import be.nabu.authn.persistence.Oauth2Authorization;
import be.nabu.authn.rest.DeviceBootstrapResource;
import be.nabu.authn.rest.LoginResource;
import be.nabu.authn.rest.TokenTransport;
import be.nabu.authn.oidc.rest.OidcLoginResource;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.pkce.CodeChallenge;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsServer;
import jakarta.json.Json;
import java.io.IOException;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocketFactory;
import org.glassfish.jersey.jdkhttp.JdkHttpServerFactory;
import org.glassfish.jersey.server.ResourceConfig;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

class OidcLoginTest {
	@TempDir
	private static Path temp;
	private static HttpsServer provider;
	private static SSLSocketFactory originalFactory;
	private static String origin;
	private static String issuer;
	private static OidcLogin.Configuration config;
	private static OidcLogin.Configuration second;
	private static final AtomicInteger EXCHANGES = new AtomicInteger();
	private static final AtomicInteger REDIRECTS = new AtomicInteger();
	private static volatile String variant;
	private static volatile String nonce;
	private static volatile String challenge;

	@BeforeAll
	static void provider() throws Exception {
		originalFactory = HTTPRequest.getDefaultSSLSocketFactory();
		provider = HttpsFixture.open(temp);
		origin = "https://localhost:" + provider.getAddress().getPort();
		issuer = origin + "/realm";
		config = new OidcLogin.Configuration(issuer, URI.create(issuer + "/auth"), URI.create(issuer + "/token"),
			URI.create(issuer + "/keys"), "fixture-client", "fixture-secret", URI.create(origin + "/oidc-return"));
		var secondIssuer = origin + "/second";
		second = new OidcLogin.Configuration(secondIssuer, URI.create(secondIssuer + "/auth"), URI.create(secondIssuer + "/token"),
			URI.create(secondIssuer + "/keys"), "second-client", "second-secret", URI.create(origin + "/bff-return"), true);
		var key = new RSAKeyGenerator(2048).keyID("fixture").generate();
		var otherKey = new RSAKeyGenerator(2048).keyID("fixture").generate();
		provider.createContext("/realm/keys", exchange -> {
			if ("keys-redirect".equals(variant)) {
				exchange.getResponseHeaders().set("Location", origin + "/unexpected");
				exchange.sendResponseHeaders(302, -1);
				exchange.close();
			}
			else {
				json(exchange, 200, new JWKSet(key.toPublicJWK()).toString());
			}
		});
		provider.createContext("/unexpected", exchange -> {
			REDIRECTS.incrementAndGet();
			json(exchange, 500, "{}");
		});
		provider.createContext("/second/keys", exchange -> json(exchange, 200, new JWKSet(otherKey.toPublicJWK()).toString()));
		com.sun.net.httpserver.HttpHandler tokenHandler = exchange -> {
			var selected = exchange.getRequestURI().getPath().equals("/second/token") ? second : config;
			EXCHANGES.incrementAndGet();
			var form = URLUtils.parseParameters(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
			var basic = "Basic " + Base64.getEncoder().encodeToString((selected.clientId() + ":" + selected.clientSecret()).getBytes(StandardCharsets.UTF_8));
			if (!"POST".equals(exchange.getRequestMethod()) || !basic.equals(exchange.getRequestHeaders().getFirst("Authorization"))
					|| !List.of(selected.redirectUri().toString()).equals(form.get("redirect_uri"))
					|| !List.of("authorization_code").equals(form.get("grant_type")) || !List.of("fixture-code").equals(form.get("code"))
					|| !challenge.equals(CodeChallenge.compute(CodeChallengeMethod.S256, new CodeVerifier(form.get("code_verifier").getFirst())).getValue())) {
				json(exchange, 400, "{\"error\":\"invalid_grant\"}");
				return;
			}
			try {
				if ("disconnect".equals(variant)) {
					exchange.close();
					return;
				}
				if ("error".equals(variant)) {
					json(exchange, 400, "{\"error\":\"invalid_grant\"}");
					return;
				}
				if ("redirect".equals(variant)) {
					exchange.getResponseHeaders().set("Location", origin + "/unexpected");
					exchange.sendResponseHeaders(307, -1);
					exchange.close();
					return;
				}
				if ("oversize".equals(variant)) {
					json(exchange, 200, "x".repeat(65537));
					return;
				}
				var now = Instant.now();
				var claims = new JWTClaimsSet.Builder().issuer("issuer".equals(variant) ? selected.issuer() + "/other" : selected.issuer())
					.subject("missing-sub".equals(variant) ? null : " Exact-Subject ").claim("email", "local@example.test")
					.claim("email_verified", true).claim("acr", "mapped".equals(variant) ? "issuer-verified-password" : "upstream-mfa").claim("amr", List.of("pwd", "otp"))
					.audience("multiple-aud".equals(variant) ? List.of(selected.clientId(), "other") : List.of("aud".equals(variant) ? "other" : selected.clientId()))
					.expirationTime(Date.from(now.plusSeconds("expired".equals(variant) ? -1 : 60)))
					.issueTime(Date.from(now.plusSeconds("future".equals(variant) ? 60 : "old".equals(variant) ? -60 : 0)))
					.claim("auth_time", "missing-auth-time".equals(variant) ? null : now.minusSeconds("old-auth-time".equals(variant) ? 250 : 0).getEpochSecond())
					.claim("nonce", "missing-nonce".equals(variant) ? null : "nonce".equals(variant) ? "other" : nonce);
				if ("azp".equals(variant) || "azp-space".equals(variant)) {
					claims.claim("azp", "azp".equals(variant) ? "other" : " fixture-client ");
				}
				if ("access-hash".equals(variant)) {
					claims.claim("at_hash", "unexpected");
				}
				if ("nbf".equals(variant)) {
					claims.notBeforeTime(Date.from(now.plusSeconds(60)));
				}
				var jwt = new SignedJWT(new JWSHeader.Builder("algorithm".equals(variant) ? JWSAlgorithm.RS512 : JWSAlgorithm.RS256)
					.keyID("fixture").build(), claims.build());
				jwt.sign(new RSASSASigner(selected == second || "signature".equals(variant) ? otherKey : key));
				var token = "unsigned".equals(variant) ? new PlainJWT(claims.build()).serialize() : jwt.serialize();
				json(exchange, 200, "{\"access_token\":\"upstream-access\",\"refresh_token\":\"upstream-refresh\",\"token_type\":\"Bearer\",\"id_token\":\"" + token + "\"}");
			}
			catch (com.nimbusds.jose.JOSEException exception) {
				throw new AssertionError("Fixture signing failed", exception);
			}
		};
		provider.createContext("/realm/token", tokenHandler);
		provider.createContext("/second/token", tokenHandler);
		provider.start();
	}

	@AfterAll
	static void stop() {
		if (provider != null) {
			provider.stop(0);
			HTTPRequest.setDefaultSSLSocketFactory(originalFactory);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"valid", "issuer", "aud", "multiple-aud", "azp", "azp-space", "expired", "future", "old", "nbf", "nonce", "missing-nonce",
		"missing-sub", "missing-auth-time", "old-auth-time", "signature", "algorithm", "unsigned", "access-hash", "error", "disconnect", "redirect", "keys-redirect", "oversize", "mapped"})
	void validatesProtocolAndExactAssurance(String variantName) throws Exception {
		var assurance = new OidcLogin.Assurance(be.nabu.authn.api.Factor.KNOWLEDGE, "test.attested");
		var login = new OidcLogin(config, Map.of("issuer-verified-password", assurance), Set.of("email_verified", "acr"));
		var verifier = new CodeVerifier();
		var expected = new Nonce(32);
		var location = login.location("fixture-state", expected, verifier);
		prepare(location, variantName);
		var now = Instant.now();
		var claim = new OidcAuthorizations.Claim(java.util.UUID.randomUUID(), login.description(new Key("test.first")), now, now.plusSeconds(20),
			verifier.getValue(), java.security.MessageDigest.getInstance("SHA-256").digest(expected.getValue().getBytes(StandardCharsets.UTF_8)));
		var before = EXCHANGES.get();
		var result = login.verify(claim, "fixture-code");
		assertEquals(before + 1, EXCHANGES.get());
		assertEquals(0, REDIRECTS.get());
		if (List.of("valid", "mapped").contains(variantName)) {
			var identity = result.orElseThrow();
			assertEquals(issuer, identity.issuer());
			assertEquals(" Exact-Subject ", identity.subject());
			assertEquals("mapped".equals(variantName) ? assurance : null, identity.assurance());
			assertEquals("true", identity.attributes().get("email_verified"));
		}
		else {
			assertTrue(result.isEmpty());
		}
	}

	@Test
	void rejectsUnsafeClientConfiguration() {
		var first = new Key("test.first");
		var other = new Key("test.second");
		assertThrows(IllegalArgumentException.class, () -> new OidcLogin.Clients(Map.of(), null));
		assertThrows(IllegalArgumentException.class, () -> new OidcLogin.Clients(Map.of(first, new OidcLogin(config)), other));
		assertThrows(IllegalArgumentException.class, () -> new OidcLogin.Clients(Map.of(first, new OidcLogin(config), other, new OidcLogin(second)), first));
		assertThrows(IllegalArgumentException.class, () -> new OidcLogin.Clients(Map.of(first, identified(config, URI.create("https://different.test/return")),
			other, new OidcLogin(second)), null));
		for (var endpoint : List.of("http://localhost/token", "https://localhost/token?other=endpoint", "https://user@localhost/token", "https://localhost/token#other")) {
			assertThrows(IllegalArgumentException.class, () -> new OidcLogin.Configuration(issuer, config.authorizationEndpoint(),
				URI.create(endpoint), config.jwksEndpoint(), config.clientId(), config.clientSecret(), config.redirectUri()));
		}
	}

	@ParameterizedTest
	@EnumSource(TokenTransport.Mode.class)
	void durableAcrossNodesAndAdapterRestartWithLocalContinuation(TokenTransport.Mode mode) throws Exception {
		var first = new Key("test.first");
		var other = new Key("test.second");
		var direct = Set.of(PasswordProvider.KEY);
		var admissions = new AtomicInteger();
		var transport = new TokenTransport(mode, URI.create(origin));
		try (var core = new CoreFixture(); var http = HttpClient.newHttpClient()) {
			var directory = core.directory();
			for (var entry : Map.of(first, config, other, second).entrySet()) {
				var key = entry.getKey();
				var client = entry.getValue();
				directory.configureOidcProvider(key, client.issuer(), client.clientId());
				var requirements = new java.util.ArrayList<>(List.of(Requirement.providerLogin(1, key, 180)));
				if (key.equals(other)) {
					requirements.add(new Requirement(2, be.nabu.authn.api.Factor.KNOWLEDGE, "nabu.password", 90, direct));
				}
				var policy = directory.publishPolicy(key.name(), Map.of("login", List.of(new EvidencePath(false, requirements))), null);
				var subject = directory.provision(policy, null, null);
				directory.bindOidcIdentity(subject, key, client.issuer(), " Exact-Subject ");
				if (key.equals(other)) {
					directory.enroll(subject, PasswordProvider.KEY, "disposable-local-password".toCharArray());
				}
			}
			var boundary = boundary(admissions, SignIn.DeviceMode.ON);
			var device = directory.createDevice();
			var deviceCookie = "__Host-nabu-device=" + device;
			var a = endpoint(core.signIn(), core.authorizations(), core.key(), boundary, direct, transport, null);
			Attempt tabOne;
			Attempt tabTwo;
			Attempt deviceTab;
			try {
				for (var query : List.of("", "?provider=", "?provider", "?provider=Test.first", "?provider=https%3A%2F%2Fexample.test",
					"?provider=test.first&%70rovider=test.second")) {
					var rejected = start(http, base(a), query, null);
					assertEquals(400, rejected.statusCode(), query);
					assertTrue(rejected.headers().firstValue("Location").isEmpty());
				}
				assertEquals(403, start(http, base(a), "?provider=test.first", "__Host-nabu-device=invalid").statusCode());
				for (var request : List.of(post(base(a) + "oidc/start?provider=test.first", null, null, true),
					post(base(a) + "oidc/start?provider=test.first&challenge=invalid&challenge=" + challenge(verifier()), null, null, true))) {
					var invalid = http.send(request, HttpResponse.BodyHandlers.discarding());
					assertEquals(400, invalid.statusCode());
					noCookies(invalid);
				}
				tabOne = start(http, base(a), "?provider=test.first", null);
				tabTwo = start(http, base(a), "?provider=test.second", null);
				deviceTab = start(http, base(a), "?provider=test.first", deviceCookie);
				assertEquals(303, deviceTab.statusCode());
			}
			finally {
				a.stop(0);
			}
			String continuation;
			String deviceContinuation;
			String continuationDevice = "__Host-nabu-device=" + directory.createDevice();
			try (var node = core.node()) {
				var auth = node.select(OidcAuthorizations.class).get();
				var b = endpoint(node.select(SignIn.class).get(), auth, node.select(OidcFlowKey.class).get(),
					boundary(admissions, SignIn.DeviceMode.ON), direct, transport, other);
				try {
					var base = base(b);
					assertNotEquals(tabOne.verifier(), tabTwo.verifier());
					var one = reply(tabOne, config);
					var before = EXCHANGES.get();
					assertEquals(401, complete(http, base, one.replace(tabOne.verifier(), tabTwo.verifier()), null, true).statusCode());
					assertEquals(403, complete(http, base, one, null, false).statusCode());
					List<HttpResponse<String>> results;
					try (var competing = core.node()) {
						var peer = endpoint(competing.select(SignIn.class).get(), competing.select(OidcAuthorizations.class).get(),
							competing.select(OidcFlowKey.class).get(), boundary(admissions, SignIn.DeviceMode.ON), direct, transport, other);
						try {
							var firstCall = http.sendAsync(post(base + "oidc/complete", one, null, true), HttpResponse.BodyHandlers.ofString());
							var secondCall = http.sendAsync(post(base(peer) + "oidc/complete", one, null, true), HttpResponse.BodyHandlers.ofString());
							results = List.of(firstCall.get(), secondCall.get());
						}
						finally {
							peer.stop(0);
						}
					}
					assertEquals(List.of(200, 401), results.stream().map(HttpResponse::statusCode).sorted().toList());
					assertEquals(before + 1, EXCHANGES.get());
					results.stream().filter(r -> r.statusCode() == 401).forEach(OidcLoginTest::noCookies);
					var token = active(results.stream().filter(r -> r.statusCode() == 200).findFirst().orElseThrow(), mode);
					assertNull(node.select(SignIn.class).get().validate(boundary, token, null).orElseThrow().deviceId());
					var two = reply(tabTwo, second);
					var providerReturn = URI.create(second.redirectUri().toString() + "?" + URLUtils.serializeParameters(Map.of(
						"state", URLUtils.parseParameters(URI.create(tabTwo.headers().firstValue("Location").orElseThrow()).getRawQuery()).get("state"),
						"code", List.of("fixture-code"), "iss", List.of(second.issuer()))));
					var wrongTab = forwardBff(http, base, providerReturn, tabOne, deviceCookie);
					assertEquals(401, wrongTab.statusCode());
					noCookies(wrongTab);
					var pending = forwardBff(http, base, providerReturn, tabTwo, deviceCookie);
					assertEquals(202, pending.statusCode());
					noCookies(pending);
					try (var reader = Json.createReader(new StringReader(pending.body()))) {
						continuation = reader.readObject().getString("flow");
					}
					assertEquals(1, admissions.get());
					assertEquals(401, complete(http, base, two, null, true).statusCode());
					var providerError = start(http, base, "", null);
					var error = reply(providerError, second).replace("\"code\":\"fixture-code\"", "\"error\":\"access_denied\"");
					assertEquals(401, complete(http, base, error, null, true).statusCode());
					assertEquals(Oauth2Authorization.Status.ERROR, core.read(em -> em.find(Oauth2Authorization.class,
						java.util.UUID.fromString(URLUtils.parseParameters(URI.create(providerError.headers().firstValue("Location").orElseThrow())
							.getRawQuery()).get("state").getFirst().substring(0, 36))).getStatus()));
					var bound = reply(deviceTab, config);
					assertEquals(401, complete(http, base, bound, null, true).statusCode());
					assertEquals(401, complete(http, base, bound, "__Host-nabu-device=" + directory.createDevice(), true).statusCode());
					assertEquals(401, complete(http, base, bound.replace(deviceTab.verifier(), tabTwo.verifier()), deviceCookie, true).statusCode());
					var boundReply = complete(http, base, bound, deviceCookie, true);
					assertEquals(200, boundReply.statusCode());
					var boundToken = active(boundReply, mode);
					assertTrue(node.select(SignIn.class).get().validate(boundary, boundToken, null).isEmpty());
					var rotation = start(http, base, "?provider=test.first", deviceCookie);
					var deviceId = directory.recognizeDevice(device).orElseThrow();
					var replacement = new byte[32];
					new java.security.SecureRandom().nextBytes(replacement);
					var replacementDigest = java.security.MessageDigest.getInstance("SHA-256").digest(replacement);
					core.read(em -> {
						em.find(be.nabu.authn.persistence.Device.class, deviceId).setRecognitionDigest(replacementDigest);
						return null;
					});
					var rotated = deviceId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(replacement);
					var rotatedCookie = "__Host-nabu-device=" + rotated;
					assertEquals(deviceId, directory.recognizeDevice(rotated).orElseThrow());
					assertEquals(401, complete(http, base, reply(rotation, config), rotatedCookie, true).statusCode());
					var revoked = start(http, base, "?provider=test.first", rotatedCookie);
					directory.revokeDevice(deviceId);
					assertEquals(401, complete(http, base, reply(revoked, config), rotatedCookie, true).statusCode());
					var mandatoryBoundary = boundary(new AtomicInteger(), SignIn.DeviceMode.MANDATORY);
					var mandatoryLogin = node.select(SignIn.class).get();
					var bootstrap = new DeviceBootstrapResource(directory, mandatoryBoundary.deviceMode(), URI.create(origin));
					var mandatory = endpoint(mandatoryLogin, auth, node.select(OidcFlowKey.class).get(), mandatoryBoundary, direct, transport, first, bootstrap);
					try {
						var mandatoryBase = base(mandatory);
						assertEquals(403, start(http, mandatoryBase, "", rotatedCookie).statusCode());
						var bootstrapped = http.send(post(mandatoryBase + "device/bootstrap", null, null, true), HttpResponse.BodyHandlers.discarding());
						assertEquals(204, bootstrapped.statusCode());
						assertEquals("no-store", bootstrapped.headers().firstValue("Cache-Control").orElseThrow());
						var cookies = bootstrapped.headers().allValues("Set-Cookie");
						assertEquals(1, cookies.size());
						var parsed = java.net.HttpCookie.parse(cookies.getFirst()).getFirst();
						assertEquals(DeviceBootstrapResource.COOKIE_NAME, parsed.getName());
						assertEquals("/", parsed.getPath());
						assertNull(parsed.getDomain());
						assertTrue(parsed.getSecure());
						assertTrue(parsed.isHttpOnly());
						var returnedCookie = parsed.getName() + "=" + parsed.getValue();
						assertEquals(403, start(http, mandatoryBase, "", null).statusCode());
						var recognized = start(http, mandatoryBase, "", returnedCookie);
						var completion = reply(recognized, config);
						var beforeMissingCookie = EXCHANGES.get();
						assertEquals(401, complete(http, mandatoryBase, completion, null, true).statusCode());
						assertEquals(beforeMissingCookie, EXCHANGES.get());
						var authenticated = complete(http, mandatoryBase, completion, returnedCookie, true);
						assertEquals(200, authenticated.statusCode());
						assertEquals(beforeMissingCookie + 1, EXCHANGES.get());
						var active = active(authenticated, mode);
						assertTrue(mandatoryLogin.validate(mandatoryBoundary, active, null).isEmpty());
						assertEquals(directory.recognizeDevice(parsed.getValue()).orElseThrow(),
							mandatoryLogin.validate(mandatoryBoundary, active, parsed.getValue()).orElseThrow().deviceId());
					}
					finally {
						mandatory.stop(0);
					}
					var defaulted = start(http, base, "", null);
					var beforeMismatch = EXCHANGES.get();
					var valid = reply(defaulted, second);
					assertEquals(401, complete(http, base, valid.replace(second.issuer(), issuer), null, true).statusCode());
					assertEquals(401, complete(http, base, valid, null, true).statusCode());
					for (var bad : List.of("", ",\"iss\":\"" + second.issuer() + "\",\"iss\":\"" + second.issuer() + "\"")) {
						var fresh = start(http, base, "", null);
						var raw = reply(fresh, second);
						var stripped = raw.substring(0, raw.indexOf(",\"iss\":"));
						assertEquals(bad.isEmpty() ? 401 : 400, complete(http, base, stripped + bad + "}", null, true).statusCode());
					}
					assertEquals(beforeMismatch, EXCHANGES.get());
					var deviceMfa = start(http, base, "", continuationDevice);
					var devicePending = complete(http, base, reply(deviceMfa, second), continuationDevice, true);
					assertEquals(202, devicePending.statusCode());
					try (var reader = Json.createReader(new StringReader(devicePending.body()))) {
						deviceContinuation = reader.readObject().getString("flow");
					}
					var off = endpoint(node.select(SignIn.class).get(), auth, node.select(OidcFlowKey.class).get(),
						boundary(admissions, SignIn.DeviceMode.OFF), direct, transport, first);
					try {
						for (var presented : java.util.Arrays.asList(null, "__Host-nabu-device=" + directory.createDevice())) {
							var started = start(http, base(off), "", presented);
							var result = complete(http, base(off), reply(started, config), presented, true);
							assertEquals(200, result.statusCode());
							assertNull(node.select(SignIn.class).get().validate(boundary, active(result, mode), null).orElseThrow().deviceId());
						}
					}
					finally {
						off.stop(0);
					}
					assertEquals(404, http.send(HttpRequest.newBuilder(URI.create(base + "oidc/callback")).build(), HttpResponse.BodyHandlers.discarding()).statusCode());
				}
				finally {
					b.stop(0);
				}
			}
			try (var restarted = core.node()) {
				var signIn = restarted.select(SignIn.class).get();
				var c = endpoint(signIn, restarted.select(OidcAuthorizations.class).get(), restarted.select(OidcFlowKey.class).get(),
					boundary(admissions, SignIn.DeviceMode.ON), direct, transport, other);
				try {
					var proof = Json.createObjectBuilder().add("flow", continuation).add("method", PasswordProvider.KEY.name())
						.add("response", "disposable-local-password").build().toString();
					var result = http.send(post(base(c) + "login/proofs", proof, null, true), HttpResponse.BodyHandlers.ofString());
					var replay = http.send(post(base(c) + "login/proofs", proof, null, true), HttpResponse.BodyHandlers.ofString());
					assertEquals(401, replay.statusCode());
					noCookies(replay);
					assertEquals(200, result.statusCode());
					var identity = signIn.validate(boundary, active(result, mode), null).orElseThrow();
					assertEquals(2, identity.proofs().size());
					assertEquals(other, identity.proofs().stream().filter(SignIn.Proof::federated).findFirst().orElseThrow().provider());
					assertEquals(5, admissions.get());
					var boundProof = proof.replace(continuation, deviceContinuation);
					for (var presented : java.util.Arrays.asList(null, "__Host-nabu-device=" + directory.createDevice())) {
						var rejected = http.send(post(base(c) + "login/proofs", boundProof, presented, true), HttpResponse.BodyHandlers.ofString());
						assertEquals(401, rejected.statusCode());
						noCookies(rejected);
					}
					var boundFinal = http.send(post(base(c) + "login/proofs", boundProof, continuationDevice, true), HttpResponse.BodyHandlers.ofString());
					assertEquals(200, boundFinal.statusCode());
					assertNotNull(signIn.validate(boundary, active(boundFinal, mode), continuationDevice.split("=", 2)[1]).orElseThrow().deviceId());
					assertEquals(6, admissions.get());
					assertEquals(0L, core.read(em -> em.createQuery("select count(a) from SubjectAuthentication a where a.oidcProjection is not null", Long.class)
						.getSingleResult()).longValue());
					core.read(em -> {
						var row = em.createQuery("select o from Oauth2Authorization o where o.authentication.id = :id", Oauth2Authorization.class)
							.setParameter("id", identity.authenticationId()).getSingleResult();
						assertEquals(Oauth2Authorization.Status.EXCHANGED, row.getStatus());
						assertEquals(second.redirectUri().toString(), row.getRedirect());
						assertNull(row.getSealedVerifier());
						assertNull(row.getBindingDigest());
						return null;
					});
				}
				finally {
					c.stop(0);
				}
			}
		}
	}

	private static SignIn.Boundary boundary(AtomicInteger calls, SignIn.DeviceMode mode) {
		return SignIn.Boundary.builder("test.portal", 120, 120).realms(Set.of(), true).deviceMode(mode)
			.oidcAdmissionRevision("test.admission").loginAdmissionFilter(context -> {
				assertEquals(Map.of("email_verified", "true"), context.federatedIdentity().orElseThrow().attributes());
				assertNull(context.proofs().stream().filter(be.nabu.authn.api.LoginAdmissionFilter.VerifiedProof::federated).findFirst().orElseThrow().factor());
				calls.incrementAndGet();
				return be.nabu.authn.api.LoginAdmissionFilter.Decision.ALLOW;
			}).build();
	}

	private static com.sun.net.httpserver.HttpServer endpoint(SignIn signIn, OidcAuthorizations store, OidcFlowKey key,
			SignIn.Boundary boundary, Set<Key> direct, TokenTransport transport, Key defaultProvider, Object... extraResources) {
		var clients = new OidcLogin.Clients(Map.of(new Key("test.first"), identified(config, config.redirectUri()),
			new Key("test.second"), new OidcLogin(second, Map.of(), Set.of("email_verified"))), defaultProvider);
		var resource = new OidcLoginResource(new OidcLoginResource.Configuration(clients), signIn, boundary, direct,
			InetAddress::getLoopbackAddress, transport, store, key);
		var resources = new ResourceConfig().registerInstances(resource,
			new LoginResource(signIn, boundary, null, direct, Runnable::run, InetAddress::getLoopbackAddress, transport));
		resources.registerInstances(extraResources);
		return JdkHttpServerFactory.createHttpServer(URI.create("http://127.0.0.1:0/"), resources);
	}

	private static OidcLogin identified(OidcLogin.Configuration client, URI redirect) {
		return new OidcLogin(new OidcLogin.Configuration(client.issuer(), client.authorizationEndpoint(), client.tokenEndpoint(),
			client.jwksEndpoint(), client.clientId(), client.clientSecret(), redirect, true), Map.of(), Set.of("email_verified"));
	}

	private static String base(com.sun.net.httpserver.HttpServer server) {
		return "http://127.0.0.1:" + server.getAddress().getPort() + "/api/auth/";
	}

	private record Attempt(HttpResponse<Void> response, String verifier) {
		int statusCode() { return response.statusCode(); }
		java.net.http.HttpHeaders headers() { return response.headers(); }
	}

	static String verifier() {
		var bytes = new byte[32];
		new java.security.SecureRandom().nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	static String challenge(String verifier) throws Exception {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(java.security.MessageDigest.getInstance("SHA-256")
			.digest(verifier.getBytes(StandardCharsets.US_ASCII)));
	}

	static void noCookies(HttpResponse<?> response) {
		assertEquals(List.of(), response.headers().allValues("Set-Cookie"));
	}

	private static Attempt start(HttpClient http, String base, String query, String cookie) throws Exception {
		var verifier = verifier();
		var response = http.send(post(base + "oidc/start" + query + (query.isEmpty() ? "?" : "&") + "challenge=" + challenge(verifier),
			null, cookie, true), HttpResponse.BodyHandlers.discarding());
		noCookies(response);
		return new Attempt(response, verifier);
	}

	private static HttpResponse<String> complete(HttpClient http, String base, String body, String cookie, boolean csrf) throws Exception {
		var result = http.send(post(base + "oidc/complete", body, cookie, csrf), HttpResponse.BodyHandlers.ofString());
		if (result.statusCode() != 200) {
			noCookies(result);
		}
		return result;
	}

	// Exercise the tab-to-BFF POST after the BFF serves the return page. Only the tab has the verifier.
	// The relay uses a fixed backend target and preserves any actual device cookie.
	private static HttpResponse<String> forwardBff(HttpClient http, String base, URI returned, Attempt attempt, String cookies) throws Exception {
		assertEquals(second.redirectUri().toString(), returned.toString().split("\\?", 2)[0]);
		var bff = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		bff.createContext("/bff-return", exchange -> {
			try (exchange) {
				assertEquals("POST", exchange.getRequestMethod());
				assertEquals(origin, exchange.getRequestHeaders().getFirst("Origin"));
				assertEquals("1", exchange.getRequestHeaders().getFirst(TokenTransport.CSRF_HEADER));
				var body = new String(exchange.getRequestBody().readNBytes(8192), StandardCharsets.UTF_8);
				var forwarded = complete(http, base, body, exchange.getRequestHeaders().getFirst("Cookie"), true);
				forwarded.headers().allValues("Set-Cookie").forEach(value -> exchange.getResponseHeaders().add("Set-Cookie", value));
				exchange.getResponseHeaders().set("Cache-Control", "no-store");
				exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");
				var bytes = forwarded.body().getBytes(StandardCharsets.UTF_8);
				exchange.sendResponseHeaders(forwarded.statusCode(), bytes.length);
				exchange.getResponseBody().write(bytes);
			}
			catch (Exception exception) {
				throw new AssertionError("Fixture BFF forwarding failed", exception);
			}
		});
		bff.start();
		try {
			var fields = URLUtils.parseParameters(returned.getRawQuery());
			assertEquals(Set.of("state", "code", "iss"), fields.keySet());
			assertTrue(fields.values().stream().allMatch(values -> values.size() == 1));
			var body = Json.createObjectBuilder().add("verifier", attempt.verifier());
			fields.forEach((name, values) -> body.add(name, values.getFirst()));
			var target = "http://127.0.0.1:" + bff.getAddress().getPort() + returned.getRawPath();
			return http.send(post(target, body.build().toString(), cookies, true), HttpResponse.BodyHandlers.ofString());
		}
		finally {
			bff.stop(0);
		}
	}

	private static HttpRequest post(String uri, String body, String cookie, boolean csrf) {
		var request = HttpRequest.newBuilder(URI.create(uri)).header("Origin", origin);
		if (cookie != null) {
			request.header("Cookie", cookie);
		}
		if (csrf) {
			request.header(TokenTransport.CSRF_HEADER, "1");
		}
		if (body != null) {
			request.header("Content-Type", "application/json");
		}
		return request.POST(body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build();
	}

	private static String reply(Attempt start, OidcLogin.Configuration client) {
		assertEquals(303, start.statusCode());
		var location = URI.create(start.headers().firstValue("Location").orElseThrow());
		assertEquals(client.authorizationEndpoint().toString(), location.toString().split("\\?", 2)[0]);
		var params = URLUtils.parseParameters(location.getRawQuery());
		assertEquals(List.of(client.clientId()), params.get("client_id"));
		assertFalse(params.containsKey("challenge"));
		assertFalse(location.toString().contains(start.verifier()));
		assertEquals(List.of(client.redirectUri().toString()), params.get("redirect_uri"));
		var state = prepare(location, "valid").get("state").getFirst();
		return Json.createObjectBuilder().add("state", state).add("code", "fixture-code").add("verifier", start.verifier()).add("iss", client.issuer()).build().toString();
	}

	private static String active(HttpResponse<String> result, TokenTransport.Mode mode) {
		try (var reader = Json.createReader(new StringReader(result.body()))) {
			var body = reader.readObject();
			var cookies = result.headers().allValues("Set-Cookie");
			assertEquals(mode == TokenTransport.Mode.WEB ? Set.of("status") : Set.of("status", "token"), body.keySet());
			if (mode == TokenTransport.Mode.SYSTEM) {
				assertEquals(List.of(), cookies);
				return body.getString("token");
			}
			assertEquals(1, cookies.size());
			assertTrue(cookies.getFirst().startsWith(TokenTransport.ACTIVE_COOKIE + "="));
			return cookies.getFirst().split("[=;]", 3)[1];
		}
	}

	private static Map<String, List<String>> prepare(URI location, String test) {
		variant = test;
		var params = URLUtils.parseParameters(location.getRawQuery());
		assertEquals(List.of("S256"), params.get("code_challenge_method"));
		assertEquals(List.of("code"), params.get("response_type"));
		assertEquals(List.of("openid"), params.get("scope"));
		assertFalse(params.containsKey("client_secret"));
		nonce = params.get("nonce").getFirst();
		challenge = params.get("code_challenge").getFirst();
		return Map.of("code", List.of("fixture-code"), "state", params.get("state"), "iss", List.of(issuer));
	}

	private static void json(HttpExchange exchange, int status, String body) throws IOException {
		try (exchange) {
			var bytes = body.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().set("Content-Type", "application/json");
			exchange.sendResponseHeaders(status, bytes.length);
			exchange.getResponseBody().write(bytes);
		}
	}
}
