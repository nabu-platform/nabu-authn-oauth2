package be.nabu.authn.oidc.rest;

import be.nabu.authn.oidc.OidcLogin;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;
import jakarta.json.stream.JsonParser;
import jakarta.ws.rs.Consumes;
import jakarta.transaction.Transactional;
import be.nabu.authn.LimiterUnavailable;
import be.nabu.authn.OidcAuthorizations;
import be.nabu.authn.OidcFlowKey;
import be.nabu.authn.SignIn;
import be.nabu.authn.AttemptLimiter.Decision;
import be.nabu.authn.api.ProofProvider.Key;
import be.nabu.authn.rest.DeviceRequests;
import be.nabu.authn.rest.LoginResource;
import be.nabu.authn.rest.PolicyRuleFilter;
import be.nabu.authn.rest.TokenTransport;
import jakarta.json.Json;
import java.util.Map;
import java.util.Set;

import io.smallrye.common.annotation.Blocking;
import jakarta.inject.Inject;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import java.net.InetAddress;
import java.net.URI;
import java.util.Objects;
import java.util.function.Supplier;

/** Host-registered browser adapter. Only core can authorize login and issue a local token. */
@Blocking
@Path("/api/auth/oidc")
public class OidcLoginResource {
	private static final Pattern STATE = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.[A-Za-z0-9_-]{43}");
	private static final Pattern INITIATOR = Pattern.compile("[A-Za-z0-9_-]{43}");
	private static final System.Logger LOG = System.getLogger(OidcLoginResource.class.getName());
	private final OidcLogin.Clients clients;
	private final SignIn signIn;
	private final OidcAuthorizations authorizations;
	private final OidcFlowKey flowKey;
	private final Supplier<InetAddress> transportPeer;
	private final String origin;
	private final String source;
	private final SignIn.Boundary boundary;
	private final TokenTransport transport;
	private final Set<Key> directMethods;

	public record Configuration(OidcLogin.Clients clients) {
		public Configuration {
			Objects.requireNonNull(clients);
		}

		public Configuration(OidcLogin login, Key method) {
			this(new OidcLogin.Clients(Map.of(method, login), null));
		}
	}

	@Inject
	public OidcLoginResource(SignIn signIn, PolicyRuleFilter.Configuration policy, LoginResource.Configuration login,
			Configuration oidc, TokenTransport transport, OidcAuthorizations authorizations, OidcFlowKey flowKey) {
		this(oidc, signIn, policy.boundary(), login.directMethods(), login.transportPeer(), transport, authorizations, flowKey);
	}

	public OidcLoginResource(Configuration configuration, SignIn signIn, SignIn.Boundary boundary, Set<Key> directMethods,
			Supplier<InetAddress> transportPeer, TokenTransport transport, OidcAuthorizations authorizations, OidcFlowKey flowKey) {
		this.clients = configuration.clients();
		this.signIn = Objects.requireNonNull(signIn);
		this.transportPeer = Objects.requireNonNull(transportPeer);
		this.boundary = Objects.requireNonNull(boundary);
		this.transport = Objects.requireNonNull(transport);
		this.directMethods = Set.copyOf(directMethods);
		this.authorizations = Objects.requireNonNull(authorizations);
		this.flowKey = Objects.requireNonNull(flowKey);
		origin = clients.origin();
		source = origin + "|" + transport.mode().name() + "|" + Objects.toString(boundary.oidcAdmissionRevision(), "");
		if (boundary.loginAdmissionFilter() != null && boundary.oidcAdmissionRevision() == null) {
			throw new IllegalArgumentException("OIDC admission requires a stable revision");
		}
		if (transport.mode() == TokenTransport.Mode.WEB && !transport.credentials().matchesOrigin(URI.create(origin))) {
			throw new IllegalArgumentException("OIDC return must use the configured WEB origin");
		}
	}

	@POST
	@Path("start")
	public Response start(@Context UriInfo uri, @Context HttpHeaders headers) {
		if (!sameOrigin(headers)) {
			return response(403).build();
		}
		var rejection = limit(true);
		if (rejection != null) {
			return rejection;
		}
		var query = uri.getRequestUri().getRawQuery();
		if (query != null && query.length() > 8192) {
			return response(400).build();
		}
		var names = uri.getQueryParameters().get("provider");
		if (names != null && names.size() != 1) {
			return response(400).build();
		}
		var provider = clients.select(names == null ? null : names.getFirst());
		if (provider == null) {
			return response(400).build();
		}
		var challenges = uri.getQueryParameters().get("challenge");
		var challenge = challenges == null || challenges.size() != 1 ? null : decodeInitiator(challenges.getFirst());
		if (challenge == null) {
			return response(400).build();
		}
		var location = clients.start(authorizations, flowKey, boundary, source, provider, device(headers), challenge);
		return location == null ? response(403).build() : response(303).location(location).build();
	}

	@POST
	@Path("complete")
	@Consumes("application/json")
	@Transactional(Transactional.TxType.NEVER)
	public Response complete(@Context HttpHeaders headers, InputStream body) throws IOException {
		if (!sameOrigin(headers) || !"1".equals(PolicyRuleFilter.single(headers.getRequestHeaders(), TokenTransport.CSRF_HEADER))) {
			return response(403).build();
		}
		var rejection = limit(false);
		if (rejection != null) {
			return rejection;
		}
		var bytes = body.readNBytes(8193);
		Map<String, String> fields;
		try {
			if (bytes.length > 8192) {
				return response(413).build();
			}
			fields = fields(bytes);
		}
		catch (jakarta.json.JsonException | java.util.NoSuchElementException exception) {
			LOG.log(System.Logger.Level.DEBUG, "Invalid OIDC completion JSON");
			return response(400).build();
		}
		finally {
			Arrays.fill(bytes, (byte) 0);
		}
		if (fields == null || !STATE.matcher(fields.getOrDefault("state", "")).matches()
				|| fields.containsKey("code") == fields.containsKey("error")
				|| decodeInitiator(fields.get("verifier")) == null) {
			return response(400).build();
		}
		var state = fields.get("state");
		SignIn.FederatedProgress result;
		try {
			result = clients.finish(authorizations, flowKey, boundary, source, directMethods, state, fields.get("code"), fields.get("iss"),
				fields.get("error"), fields.get("verifier"), device(headers));
		}
		catch (java.util.concurrent.RejectedExecutionException exception) {
			LOG.log(System.Logger.Level.DEBUG, "OIDC exchange capacity unavailable");
			return response(503).build();
		}
		var reply = result.tokens() != null ? transport.authenticated(result.tokens(), boundary).header("Referrer-Policy", "no-referrer")
			: result.flow() != null ? response(202).type("application/json")
				.entity(Json.createObjectBuilder().add("status", "continue").add("flow", result.flow()).build().toString())
				: response(401);

		return reply.build();
	}

	private static Map<String, String> fields(byte[] bytes) {
		try (var parser = Json.createParser(new ByteArrayInputStream(bytes))) {
			if (!parser.hasNext() || parser.next() != JsonParser.Event.START_OBJECT) {
				return null;
			}
			var fields = new java.util.HashMap<String, String>();
			while (parser.hasNext()) {
				var event = parser.next();
				if (event == JsonParser.Event.END_OBJECT) {
					return parser.hasNext() ? null : fields;
				}
				if (event != JsonParser.Event.KEY_NAME) {
					return null;
				}
				var key = parser.getString();
				int max = switch (key) {
					case "state" -> 80;
					case "verifier" -> 43;
					case "code" -> 4096;
					case "iss" -> 1024;
					case "error" -> 128;
					default -> 0;
				};
				if (max == 0 || !parser.hasNext() || parser.next() != JsonParser.Event.VALUE_STRING) {
					return null;
				}
				var value = parser.getString();
				if (value.isBlank() || value.length() > max || fields.putIfAbsent(key, value) != null) {
					return null;
				}
			}
			return null;
		}
	}

	private boolean sameOrigin(HttpHeaders headers) {
		var fetchSite = PolicyRuleFilter.single(headers.getRequestHeaders(), "Sec-Fetch-Site");
		return origin.equals(PolicyRuleFilter.single(headers.getRequestHeaders(), "Origin"))
			&& (fetchSite == null || "same-origin".equals(fetchSite));
	}

	private String device(HttpHeaders headers) {
		return boundary.deviceMode() == SignIn.DeviceMode.OFF ? null : DeviceRequests.presentedCredential(headers);
	}

	private Response limit(boolean start) {
		try {
			return signIn.allowHttpRequest(start, transportPeer.get()) == Decision.ALLOWED ? null : response(429).build();
		}
		catch (LimiterUnavailable exception) {
			LOG.log(System.Logger.Level.DEBUG, "OIDC source admission unavailable");
			return response(503).build();
		}
	}

	private static byte[] decodeInitiator(String value) {
		if (value == null || !INITIATOR.matcher(value).matches()) {
			return null;
		}
		var bytes = Base64.getUrlDecoder().decode(value);
		boolean valid = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(value);
		return valid ? bytes : null;
	}

	private static Response.ResponseBuilder response(int status) {
		return Response.status(status).header(HttpHeaders.CACHE_CONTROL, "no-store").header("Referrer-Policy", "no-referrer");
	}
}
