package be.nabu.authn.oidc;

import be.nabu.authn.oauth2.OAuthClient;
import be.nabu.authn.OidcAuthorizations;
import be.nabu.authn.SignIn;
import be.nabu.authn.api.Factor;
import be.nabu.authn.api.ProofProvider.Key;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.claims.AccessTokenHash;
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.HexFormat;
import java.security.NoSuchAlgorithmException;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.regex.Pattern;

/** Verifies an external identity only. It does not resolve a local subject or authorize a Nabu login. */
public final class OidcLogin {
	public static final int TTL_SECONDS = OidcAuthorizations.TTL_SECONDS;
	private static final System.Logger LOG = System.getLogger(OidcLogin.class.getName());

	public record Configuration(String issuer, URI authorizationEndpoint, URI tokenEndpoint, URI jwksEndpoint,
			String clientId, String clientSecret, URI redirectUri, boolean authorizationResponseIssuerSupported) {
		public Configuration(String issuer, URI authorizationEndpoint, URI tokenEndpoint, URI jwksEndpoint,
				String clientId, String clientSecret, URI redirectUri) {
			this(issuer, authorizationEndpoint, tokenEndpoint, jwksEndpoint, clientId, clientSecret, redirectUri, false);
		}

		public Configuration {
			OAuthClient.endpoint(URI.create(issuer));
			OAuthClient.endpoint(authorizationEndpoint);
			OAuthClient.endpoint(tokenEndpoint);
			OAuthClient.endpoint(jwksEndpoint);
			OAuthClient.endpoint(redirectUri);
			if (redirectUri.getRawPath().isEmpty() || redirectUri.getPath().startsWith("/api/") || "/api".equals(redirectUri.getPath())
					|| !redirectUri.normalize().equals(redirectUri) || redirectUri.toString().length() > 2048 || issuer.length() > 1024
					|| clientId.isBlank() || clientId.length() > 255 || !clientId.equals(clientId.trim()) || clientSecret.isBlank()) {
				throw new IllegalArgumentException("Invalid OIDC client configuration");
			}
		}

		@Override
		public String toString() { return "OidcLogin.Configuration[redacted]"; }
	}

	/** A host-reviewed mapping of an exact issuer ACR to one attested factor at auth_time. */
	public record Assurance(Factor factor, String strength) {
		public Assurance {
			Objects.requireNonNull(factor);
			if (strength == null || strength.length() > 100 || !strength.matches("[a-z][a-z0-9-]*(\\.[a-z][a-z0-9-]*)+")
					|| "nabu.oidc".equals(strength)) {
				throw new IllegalArgumentException("Invalid OIDC attestation strength");
			}
		}
	}

	public record VerifiedIdentity(String issuer, String subject, Instant authenticatedAt, Assurance assurance, Map<String, String> attributes) {
		@Override
		public String toString() { return "OidcLogin.VerifiedIdentity[redacted]"; }
	}

	private final Configuration config;
	private final Issuer issuer;
	private final ClientID client;
	private final Clock clock;
	private final Map<String, Assurance> assurance;
	private final Set<String> projectedClaims;
	private final String configurationDigest;

	public OidcLogin(Configuration config) {
		this(config, Map.of(), Set.of());
	}

	public OidcLogin(Configuration config, Map<String, Assurance> assurance) {
		this(config, assurance, Set.of());
	}

	public OidcLogin(Configuration config, Map<String, Assurance> assurance, Set<String> projectedClaims) {
		this(config, Clock.systemUTC(), assurance, projectedClaims);
	}

	OidcLogin(Configuration config, Clock clock) {
		this(config, clock, Map.of(), Set.of());
	}

	private OidcLogin(Configuration config, Clock clock, Map<String, Assurance> assurance, Set<String> projectedClaims) {
		this.config = Objects.requireNonNull(config);
		this.clock = Objects.requireNonNull(clock);
		this.assurance = Map.copyOf(assurance);
		this.projectedClaims = Set.copyOf(projectedClaims);
		if (this.projectedClaims.size() > 8 || this.projectedClaims.stream().anyMatch(name -> !Set.of(
				"email", "email_verified", "preferred_username", "name", "given_name", "family_name", "locale", "acr").contains(name))) {
			throw new IllegalArgumentException("Unsupported OIDC admission projection");
		}
		issuer = new Issuer(config.issuer());
		client = new ClientID(config.clientId());
		var parts = new java.util.ArrayList<String>(List.of(config.authorizationEndpoint().toString(), config.tokenEndpoint().toString(),
			config.jwksEndpoint().toString(), Boolean.toString(config.authorizationResponseIssuerSupported())));
		this.assurance.entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry -> {
			parts.add(entry.getKey());
			parts.add(entry.getValue().factor().name());
			parts.add(entry.getValue().strength());
		});
		parts.add("");
		this.projectedClaims.stream().sorted().forEach(parts::add);
		var encoded = new StringBuilder();
		parts.forEach(part -> encoded.append(part.length()).append(':').append(part));
		configurationDigest = HexFormat.of().formatHex(digest(encoded.toString()));
	}

	/** Immutable host allowlist. Each provider may use its own exact frontend or BFF redirect URI. */
	public static final class Clients {
		private static final Pattern NAME = Pattern.compile("[a-z][a-z0-9-]*(\\.[a-z][a-z0-9-]*)+");
		private final Map<Key, OidcLogin> clients;
		private final Key defaultProvider;
		private final String origin;
		private final Semaphore exchanges = new Semaphore(8);

		public Clients(Map<Key, OidcLogin> clients, Key defaultProvider) {
			this.clients = Map.copyOf(clients);
			if (this.clients.isEmpty() || (defaultProvider != null && !this.clients.containsKey(defaultProvider))
					|| this.clients.keySet().stream().anyMatch(key -> key.name() == null || key.name().length() > 100
						|| !NAME.matcher(key.name()).matches())) {
				throw new IllegalArgumentException("Invalid OIDC provider names or default");
			}
			var first = this.clients.entrySet().iterator().next();
			this.defaultProvider = defaultProvider != null ? defaultProvider : this.clients.size() == 1 ? first.getKey() : null;
			origin = origin(first.getValue());
			for (var login : this.clients.values()) {
				if (!origin.equals(origin(login))) {
					throw new IllegalArgumentException("OIDC return routes must use the same application origin");
				}
				if (this.clients.size() > 1 && !login.config.authorizationResponseIssuerSupported()) {
					throw new IllegalArgumentException("Named OIDC clients require authorization response issuer identification");
				}
			}
		}

		private static String origin(OidcLogin login) { return "https://" + login.config.redirectUri().getRawAuthority(); }
		public String origin() { return origin; }

		public Key select(String name) {
			var key = name == null ? defaultProvider : new Key(name);
			return key != null && clients.containsKey(key) ? key : null;
		}

		public URI start(OidcAuthorizations authorizations, be.nabu.authn.OidcFlowKey key, SignIn.Boundary boundary, String source, Key provider, String device, byte[] challenge) {
			var login = Objects.requireNonNull(clients.get(provider));
			var nonce = new Nonce(32);
			var verifier = new CodeVerifier();
			var state = authorizations.start(boundary, source, login.description(provider), device, challenge, nonce.getValue(), verifier.getValue(), key);
			return state == null ? null : login.location(state, nonce, verifier);
		}

		public SignIn.FederatedProgress finish(OidcAuthorizations authorizations, be.nabu.authn.OidcFlowKey key, SignIn.Boundary boundary,
				String source, Set<Key> directMethods, String state, String code, String issuer, String error, String initiatorVerifier, String device) {
			if (!exchanges.tryAcquire()) {
				throw new java.util.concurrent.RejectedExecutionException("OIDC exchange capacity unavailable");
			}
			try {
				var claim = authorizations.claim(boundary, source, state, initiatorVerifier, device, key);
				if (claim == null) {
					return new SignIn.FederatedProgress(null, null);
				}
				var login = clients.get(claim.client().method());
				SignIn.VerifiedOidc identity = null;
				boolean failure = error != null;
				if (login != null && login.description(claim.client().method()).equals(claim.client()) && login.matchesIssuer(issuer) && !failure) {
					var verified = login.verify(claim, code).orElse(null);
					failure = verified == null;
					if (verified != null) {
						var mapped = verified.assurance();
						identity = new SignIn.VerifiedOidc(claim.client().method(), verified.issuer(), claim.client().client(), verified.subject(),
							verified.authenticatedAt(), mapped == null ? null : mapped.factor(), mapped == null ? null : mapped.strength(), verified.attributes());
					}
				}
				return authorizations.finish(claim.id(), boundary, source, device, identity, directMethods, failure);
			}
			finally {
				exchanges.release();
			}
		}
	}

	OidcAuthorizations.Client description(Key provider) {
		return new OidcAuthorizations.Client(provider, config.issuer(), config.clientId(), config.redirectUri().toString(), configurationDigest);
	}

	URI location(String state, Nonce nonce, CodeVerifier verifier) {
		return new AuthenticationRequest.Builder(ResponseType.CODE, new Scope("openid"), client, config.redirectUri())
			.endpointURI(config.authorizationEndpoint()).state(new State(state)).nonce(nonce)
			.codeChallenge(verifier, CodeChallengeMethod.S256).maxAge(TTL_SECONDS)
			.acrValues(assurance.keySet().stream().sorted().map(ACR::new).toList()).build().toURI();
	}

	boolean matchesIssuer(String responseIssuer) {
		return responseIssuer == null ? !config.authorizationResponseIssuerSupported() : config.issuer().equals(responseIssuer);
	}

	Optional<VerifiedIdentity> verify(OidcAuthorizations.Claim claim, String code) {
		if (!clock.instant().isBefore(claim.expiresAt())) {
			return Optional.empty();
		}
		try {
			var grant = new AuthorizationCodeGrant(new com.nimbusds.oauth2.sdk.AuthorizationCode(code), config.redirectUri(), new CodeVerifier(claim.verifier()));
			var oauth = new OAuthClient(claim.client().method(), config.tokenEndpoint(), config.clientId(), config.clientSecret());
			var response = oauth.exchange(grant, null, null);
			if (response.getStatusCode() != 200) {
				return Optional.empty();
			}
			var tokens = OIDCTokenResponse.parse(response).getOIDCTokens();
			if (!(tokens.getIDToken() instanceof SignedJWT signed) || !JWSAlgorithm.RS256.equals(signed.getHeader().getAlgorithm())) {
				return Optional.empty();
			}
			var keys = OAuthClient.send(new HTTPRequest(HTTPRequest.Method.GET, config.jwksEndpoint()));
			if (keys.getStatusCode() != 200) {
				return Optional.empty();
			}
			var jwks = JWKSet.parse(keys.getBody());
			var validator = new IDTokenValidator(issuer, client, JWSAlgorithm.RS256, jwks);
			validator.setMaxClockSkew(0);
			var claims = validator.validate(signed, null);
			var azp = claims.getClaim("azp");
			var subject = signed.getJWTClaimsSet().getSubject();
			var notBefore = claims.getDateClaim("nbf");
			var accessTokenHash = claims.getClaim("at_hash");
			var now = clock.instant();
			var authTime = claims.getAuthenticationTime();
			var acr = claims.getClaim("acr");
			var nonce = claims.getClaim("nonce");
			// auth_time is required by max_age and is never substituted with iat or verification time.
			if (!(nonce instanceof String nonceValue) || !MessageDigest.isEqual(claim.nonceDigest(), digest(nonceValue))
					|| claims.getAudience().size() != 1 || (azp != null && !client.getValue().equals(azp))
					|| subject.isBlank() || subject.length() > 255 || !subject.chars().allMatch(c -> c >= 0x20 && c <= 0x7e)
					|| authTime == null || authTime.toInstant().isAfter(now) || authTime.after(claims.getIssueTime())
					|| authTime.toInstant().isBefore(now.minusSeconds(TTL_SECONDS))
					|| !now.isBefore(claim.expiresAt())
					|| claims.getIssueTime().toInstant().isBefore(claim.started().minusSeconds(15))
					|| !claims.getExpirationTime().after(claims.getIssueTime())
					|| (accessTokenHash != null && !AccessTokenHash.compute(tokens.getAccessToken(), JWSAlgorithm.RS256, null).getValue().equals(accessTokenHash))
					|| (claims.getClaim("nbf") != null && (notBefore == null || notBefore.toInstant().isAfter(now)))) {
				return Optional.empty();
			}
			var attributes = new HashMap<String, String>();
			for (var name : projectedClaims) {
				var value = claims.getClaim(name);
				if ((value instanceof String || value instanceof Boolean) && value.toString().length() <= 512) {
					attributes.put(name, value.toString());
				}
			}
			return Optional.of(new VerifiedIdentity(claims.getIssuer().getValue(), subject, authTime.toInstant(),
				acr instanceof String value ? assurance.get(value) : null, Map.copyOf(attributes)));
		}
		catch (IOException | ParseException | java.text.ParseException | JOSEException | BadJOSEException | IllegalArgumentException exception) {
			LOG.log(System.Logger.Level.DEBUG, "OIDC response rejected ({0})", exception.getClass().getSimpleName());
			return Optional.empty();
		}
	}

	private static byte[] digest(String value) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
		}
		catch (NoSuchAlgorithmException exception) {
			LOG.log(System.Logger.Level.ERROR, "OIDC digest unavailable", exception);
			throw new IllegalStateException(exception);
		}
	}
}
