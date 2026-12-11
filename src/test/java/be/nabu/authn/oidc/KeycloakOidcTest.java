package be.nabu.authn.oidc;

import be.nabu.authn.PasswordProvider;
import be.nabu.authn.SignIn;
import be.nabu.authn.Directory.EvidencePath;
import be.nabu.authn.Directory.Requirement;
import be.nabu.authn.api.Factor;
import be.nabu.authn.api.LoginAdmissionFilter;
import be.nabu.authn.api.ProofProvider.Key;
import be.nabu.authn.rest.LoginResource;
import be.nabu.authn.rest.RefreshResource;
import be.nabu.authn.rest.TokenTransport;
import be.nabu.authn.oidc.rest.OidcLoginResource;
import jakarta.json.Json;
import java.io.StringReader;
import java.net.InetAddress;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import org.glassfish.jersey.server.ResourceConfig;
import org.glassfish.jersey.jdkhttp.JdkHttpServerFactory;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "nabu.fixture.keycloak.port", matches = "[0-9]{4,5}")
class KeycloakOidcTest {
	@Test
	void verifiesRealKeycloakCallbackWithCoreBindingPolicyValidationAndReplayDenials() throws Exception {
		var origin = "https://localhost:" + Integer.parseInt(System.getProperty("nabu.fixture.keycloak.port"));
		var issuer = origin + "/realms/nabu-oidc-fixture";
		var protocol = issuer + "/protocol/openid-connect";
		var redirect = URI.create("https://nabu.example.test/oidc-return");
		var login = new OidcLogin(new OidcLogin.Configuration(issuer, URI.create(protocol + "/auth"), URI.create(protocol + "/token"),
			URI.create(protocol + "/certs"), "nabu-fixture", "disposable-oidc-client-secret", redirect), Map.of(), Set.of("preferred_username"));
		var method = new Key("test.keycloak");
		var admission = new java.util.concurrent.atomic.AtomicReference<LoginAdmissionFilter.Context>();
		var veto = new java.util.concurrent.atomic.AtomicBoolean();
		var system = Boolean.getBoolean("nabu.fixture.keycloak.system");
		var boundary = SignIn.Boundary.builder("test.portal", 120, 120).realms(Set.of(), true).refresh(120).oidcAdmissionRevision("test.keycloak-admission")
			.loginAdmissionFilter(context -> {
				assertNull(admission.getAndSet(context));
				return veto.get() ? LoginAdmissionFilter.Decision.DENY : LoginAdmissionFilter.Decision.ALLOW;
			}).build();
		try (var core = new CoreFixture()) {
			var directory = core.directory();
			var signIn = core.signIn();
			directory.configureOidcProvider(method, issuer, "nabu-fixture");
			var direct = Set.of(PasswordProvider.KEY);
			var transport = new TokenTransport(system ? TokenTransport.Mode.SYSTEM : TokenTransport.Mode.WEB, URI.create("https://nabu.example.test"));
			var resource = new OidcLoginResource(new OidcLoginResource.Configuration(login, method), signIn, boundary, direct,
				InetAddress::getLoopbackAddress, transport, core.authorizations(), core.key());
			var server = JdkHttpServerFactory.createHttpServer(URI.create("http://127.0.0.1:0/"), new ResourceConfig().registerInstances(resource,
				new LoginResource(signIn, boundary, null, direct, Runnable::run, InetAddress::getLoopbackAddress, transport),
				new RefreshResource(signIn, boundary, transport)));
			try (var http = HttpClient.newHttpClient()) {
				var base = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/auth/";
				var password = new Requirement(2, Factor.KNOWLEDGE, "nabu.password", 90, Set.of(new Key("nabu.password")));
				var provider = Requirement.providerLogin(1, method, 180);
				var allow = directory.publishPolicy("test.federated", Map.of("login", List.of(new EvidencePath(false, List.of(provider)))), null);
				var insufficient = directory.publishPolicy("test.federated-local", Map.of("login", List.of(new EvidencePath(false, List.of(provider, password)))), null);
				var subject = directory.provision(insufficient, null, null);
				assertEquals(401, callback(base + "oidc/", redirect, issuer, false).statusCode());
				var binding = directory.bindOidcIdentity(subject, method, issuer, "54d66988-5570-4b6a-9492-de8c80bb2669");
				assertEquals(401, callback(base + "oidc/", redirect, issuer, false).statusCode());
				assertEquals(0L, core.read(em -> em.createQuery("select count(t) from SubjectToken t", Long.class).getSingleResult()).longValue());
				directory.assignPolicy(subject, allow);
				var before = Instant.now().minusSeconds(1);
				var success = callback(base + "oidc/", redirect, issuer, true);
				assertEquals(200, success.statusCode());
				assertEquals("no-store", success.headers().firstValue("Cache-Control").orElseThrow());
				var token = active(success, system, true);
				var identity = signIn.validate(boundary, token, null).orElseThrow();
				var captured = admission.get();
				assertEquals(java.util.Optional.of(subject), captured.subjectId());
				assertTrue(captured.proofs().getFirst().federated());
				assertEquals(issuer, captured.federatedIdentity().orElseThrow().issuer());
				assertEquals("54d66988-5570-4b6a-9492-de8c80bb2669", captured.federatedIdentity().orElseThrow().subject());
				assertEquals(Map.of("preferred_username", "fixture-user"), captured.federatedIdentity().orElseThrow().attributes());
				var refresh = system ? null : cookie(success, RefreshResource.COOKIE_NAME) + "; " + cookie(success, RefreshResource.BINDING_COOKIE_NAME);
				var refreshBody = system ? Json.createObjectBuilder().add("refreshToken", json(success.body()).getString("refreshToken")).build().toString() : null;
				var refreshed = post(http, base + "refresh", refresh, refreshBody);
				assertEquals(200, refreshed.statusCode());
				var derived = active(refreshed, system, false);
				assertEquals(identity, signIn.validate(boundary, derived, null).orElseThrow());
				assertEquals(401, post(http, base + "refresh", refresh, refreshBody).statusCode());
				assertEquals(subject, identity.subjectId());
				var proof = identity.proofs().getFirst();
				assertEquals(method, proof.provider());
				assertNull(proof.factor());
				assertTrue(proof.federated());
				assertEquals(1L, core.read(em -> em.createQuery("""
					select count(m) from PolicyEvaluationMatch m where m.evaluation.authentication.id = :login and m.reason = :reason
					""", Long.class).setParameter("login", identity.authenticationId())
					.setParameter("reason", be.nabu.authn.persistence.PolicyEvaluationMatch.Reason.COUNTED).getSingleResult()).longValue());
				assertFalse(proof.provedAt().isBefore(before));
				directory.enroll(subject, PasswordProvider.KEY, "disposable-local-password".toCharArray());
				directory.assignPolicy(subject, insufficient);
				admission.set(null);
				var pending = callback(base + "oidc/", redirect, issuer, false);
				assertEquals(202, pending.statusCode());
				assertEquals(Set.of("status", "flow"), json(pending.body()).keySet());
				OidcLoginTest.noCookies(pending);
				assertNull(admission.get());
				var local = Json.createObjectBuilder().add("flow", json(pending.body()).getString("flow"))
					.add("method", PasswordProvider.KEY.name()).add("response", "disposable-local-password").build().toString();
				var completed = post(http, base + "login/proofs", null, local);
				assertEquals(200, completed.statusCode());
				var completedToken = active(completed, system, true);
				assertEquals(2, signIn.validate(boundary, completedToken, null).orElseThrow().proofs().size());
				assertEquals(2, admission.get().proofs().size());
				var replay = post(http, base + "login/proofs", null, local);
				assertEquals(401, replay.statusCode());
				OidcLoginTest.noCookies(replay);
				admission.set(null);
				veto.set(true);
				var denied = callback(base + "oidc/", redirect, issuer, false);
				assertEquals(202, denied.statusCode());
				assertNull(admission.get());
				var deniedBody = Json.createObjectBuilder(json(local)).add("flow", json(denied.body()).getString("flow")).build().toString();
				var deniedCompletion = post(http, base + "login/proofs", null, deniedBody);
				assertEquals(401, deniedCompletion.statusCode());
				assertEquals(Set.of("status"), json(deniedCompletion.body()).keySet());
				assertTrue(deniedCompletion.headers().allValues("Set-Cookie").isEmpty());
				assertEquals(2, admission.get().proofs().size());
				directory.revokeCredential(subject, binding);
				assertTrue(signIn.validate(boundary, token, null).isEmpty());
			}
			finally {
				server.stop(0);
			}
		}
	}

	private static jakarta.json.JsonObject json(String value) {
		try (var reader = Json.createReader(new StringReader(value))) {
			return reader.readObject();
		}
	}

	private static String active(HttpResponse<String> reply, boolean system, boolean login) {
		var body = json(reply.body());
		assertEquals("no-store", reply.headers().firstValue("Cache-Control").orElseThrow());
		assertTrue(reply.headers().firstValue("Location").isEmpty());
		if (system) {
			assertEquals(login ? Set.of("status", "token", "refreshToken") : Set.of("status", "token"), body.keySet());
			OidcLoginTest.noCookies(reply);
			return body.getString("token");
		}
		assertEquals(Set.of("status"), body.keySet());
		assertEquals(Set.of(TokenTransport.ACTIVE_COOKIE, RefreshResource.COOKIE_NAME, RefreshResource.BINDING_COOKIE_NAME),
			reply.headers().allValues("Set-Cookie").stream().map(c -> c.split("=", 2)[0]).collect(java.util.stream.Collectors.toSet()));
		return cookie(reply, TokenTransport.ACTIVE_COOKIE).split("=", 2)[1];
	}

	private static String cookie(HttpResponse<?> reply, String name) {
		return reply.headers().allValues("Set-Cookie").stream().filter(c -> c.startsWith(name + "="))
			.findFirst().orElseThrow().split(";", 2)[0];
	}

	private static HttpResponse<String> post(HttpClient client, String target, String cookies, String body) throws Exception {
		var request = HttpRequest.newBuilder(URI.create(target)).header("Origin", "https://nabu.example.test")
			.header(TokenTransport.CSRF_HEADER, "1");
		if (cookies != null) {
			request.header("Cookie", cookies);
		}
		if (body != null) {
			request.header("Content-Type", "application/json");
		}
		return client.send(request.POST(body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body))
			.build(), HttpResponse.BodyHandlers.ofString());
	}

	private HttpResponse<String> callback(String base, URI redirect, String issuer, boolean replay) throws Exception {
		try (var browser = HttpClient.newBuilder().cookieHandler(new CookieManager()).connectTimeout(Duration.ofSeconds(5)).build()) {
			var verifier = OidcLoginTest.verifier();
			var start = browser.send(HttpRequest.newBuilder(URI.create(base + "start?challenge=" + OidcLoginTest.challenge(verifier)))
				.header("Origin", "https://nabu.example.test").POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.discarding());
			assertEquals(303, start.statusCode());
			var startLocation = URI.create(start.headers().firstValue("Location").orElseThrow());
			OidcLoginTest.noCookies(start);
			var form = browser.send(HttpRequest.newBuilder(startLocation).timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.ofString());
			assertEquals(200, form.statusCode());
			var action = Pattern.compile("<form[^>]*action=\"([^\"]+)\"").matcher(form.body());
			assertTrue(action.find(), "Keycloak login form missing");
			var target = URI.create(action.group(1).replace("&amp;", "&"));
			assertTrue(target.toString().startsWith(issuer + "/login-actions/authenticate?"));
			var body = "username=fixture-user&password=" + URLEncoder.encode("disposable-browser-password", StandardCharsets.UTF_8);
			var authenticated = browser.send(HttpRequest.newBuilder(target).timeout(Duration.ofSeconds(10))
				.header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(body)).build(),
				HttpResponse.BodyHandlers.discarding());
			assertEquals(302, authenticated.statusCode());
			var location = URI.create(authenticated.headers().firstValue("Location").orElseThrow());
			assertEquals(redirect, URI.create(location.toString().split("\\?", 2)[0]));
			var parameters = URLUtils.parseParameters(location.getRawQuery());
			assertEquals(List.of(issuer), parameters.get("iss"));
			var completion = Json.createObjectBuilder().add("state", parameters.get("state").getFirst())
				.add("code", parameters.get("code").getFirst()).add("iss", parameters.get("iss").getFirst()).add("verifier", verifier).build().toString();
			var wrong = post(browser, base + "complete", null, completion.replace(verifier, OidcLoginTest.verifier()));
			assertEquals(401, wrong.statusCode());
			OidcLoginTest.noCookies(wrong);
			try (var sameOrigin = HttpClient.newHttpClient()) {
				var result = post(sameOrigin, base + "complete", null, completion);
				if (result.statusCode() != 200) {
					OidcLoginTest.noCookies(result);
				}
				if (replay) {
					var repeated = post(sameOrigin, base + "complete", null, completion);
					assertEquals(401, repeated.statusCode());
					OidcLoginTest.noCookies(repeated);
				}
				return result;
			}
		}
	}
}
