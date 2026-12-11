package be.nabu.authn.oauth2;

import com.nimbusds.oauth2.sdk.AccessTokenResponse;
import com.nimbusds.oauth2.sdk.AuthorizationGrant;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.token.AccessTokenType;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import jakarta.json.Json;
import jakarta.json.JsonNumber;
import jakarta.json.JsonObject;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.json.stream.JsonParser;
import java.io.StringReader;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

public final class OAuthTokens {
	private static final System.Logger LOG = System.getLogger(OAuthTokens.class.getName());

	private OAuthTokens() {}

	/** One fixed, host-authorized resource indicator and exact scope set (RFC 8707). */
	public record Target(URI resource, Set<String> scopes) {
		public Target {
			OAuthClient.endpoint(resource);
			scopes = Set.copyOf(scopes);
			if (scopes.isEmpty() || scopes.size() > 32 || scopes.stream().anyMatch(s -> !s.matches("[\\x21\\x23-\\x5b\\x5d-\\x7e]{1,60}"))) {
				throw new IllegalArgumentException("Invalid OAuth scopes");
			}
		}

		@Override public boolean equals(Object other) {
			return other instanceof Target target && resource.toString().equals(target.resource.toString()) && scopes.equals(target.scopes);
		}

		@Override public int hashCode() { return Objects.hash(resource.toString(), scopes); }

		public String scopeValue() { return String.join(" ", scopes.stream().sorted().toList()); }
	}

	public interface Result {}
	public enum Outcome implements Result { DENIED, BUSY, RECONNECT, UNAVAILABLE }

	public record Access(String value, Instant expiresAt) implements Result {
		public Access {
			Objects.requireNonNull(value);
			Objects.requireNonNull(expiresAt);
		}
		@Override public String toString() { return "OAuthTokens.Access[redacted]"; }
	}

	record Exchange(Access access, String refresh, Instant refreshExpiresAt) {
		@Override public String toString() { return "OAuthTokens.Exchange[redacted]"; }
	}

	static Exchange request(OAuthClient client, Target target, AuthorizationGrant grant, Clock clock) {
		try {
			var started = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.MICROS);
			var result = client.exchange(grant, Scope.parse(target.scopeValue()), target.resource());
			if (result.getStatusCode() != 200) {
				// No retry: this includes invalid_grant and unknown provider errors on a consumptive grant.
				LOG.log(System.Logger.Level.DEBUG, "OAuth token endpoint rejected a grant (HTTP {0})", result.getStatusCode());
				return null;
			}
			var response = AccessTokenResponse.parse(result);
			var tokens = response.getTokens();
			var token = tokens.getAccessToken();
			var json = result.getBodyAsJSONObject();
			if (!AccessTokenType.BEARER.equals(token.getType()) || token.getLifetime() <= 0 || !bearer(token.getValue())
					|| (json.containsKey("scope") && (!(json.get("scope") instanceof String scope)
						|| !validScope(scope, target)))
					|| (json.containsKey("resource") && !target.resource().toString().equals(json.get("resource")))) {
				return null;
			}
			var expiry = started.plusSeconds(token.getLifetime());
			if (!clock.instant().isBefore(expiry)) {
				return null;
			}
			var refresh = tokens.getRefreshToken();
			var refreshLife = json.get("refresh_expires_in");
			if ((json.containsKey("refresh_token") && (refresh == null || !refresh.getValue().matches("[\\x21-\\x7e]{1,49152}")))
					|| (json.containsKey("refresh_expires_in") && !(refreshLife instanceof Long || refreshLife instanceof Integer))) {
				return null;
			}
			var refreshExpiry = refreshLife instanceof Number seconds ? started.plusSeconds(Math.max(0, seconds.longValue())) : null;
			return new Exchange(new Access(token.getValue(), expiry), refresh == null ? null : refresh.getValue(), refreshExpiry);
		}
		catch (java.io.IOException | com.nimbusds.oauth2.sdk.ParseException | RuntimeException exception) {
			LOG.log(System.Logger.Level.DEBUG, "OAuth token exchange failed ({0})", exception.getClass().getSimpleName());
			return null;
		}
	}

	/** A trusted response can contain revocable credentials without being eligible for use. */
	record Issued(String access, String refresh, Instant expiresAt, Instant refreshExpiresAt, boolean usable) {
		@Override public String toString() { return "OAuthTokens.Issued[redacted]"; }
	}

	static Issued issued(HTTPResponse response, Target target, Instant started) throws ParseException {
		if (response.getStatusCode() != 200) {
			return null;
		}
		var json = object(response);
		var access = string(json, "access_token");
		if (json.containsKey("error") || !"Bearer".equalsIgnoreCase(string(json, "token_type")) || !bearer(access)) {
			return null;
		}
		var refresh = string(json, "refresh_token");
		if (refresh != null && !refresh.matches("[\\x21-\\x7e]{1,49152}")) {
			refresh = null;
		}
		var expiry = expiry(json, "expires_in", started);
		var refreshExpiry = expiry(json, "refresh_expires_in", started);
		var scope = string(json, "scope");
		var usable = expiry != null && started.isBefore(expiry)
			&& (!json.containsKey("scope") || (scope != null && validScope(scope, target)))
			&& (!json.containsKey("resource") || target.resource().toString().equals(string(json, "resource")))
			&& (!json.containsKey("refresh_token") || refresh != null)
			&& (!json.containsKey("refresh_expires_in") || refreshExpiry != null);
		if (usable) {
			try {
				AccessTokenResponse.parse(response);
			}
			catch (ParseException | RuntimeException exception) {
				LOG.log(System.Logger.Level.DEBUG, "Unusable OAuth token response ({0})", exception.getClass().getSimpleName());
				usable = false;
			}
		}
		return new Issued(access, refresh, expiry, refreshExpiry, usable);
	}

	static JsonObject object(HTTPResponse response) throws ParseException {
		response.ensureEntityContentType(com.nimbusds.common.contenttype.ContentType.APPLICATION_JSON, "json");
		try (var parser = Json.createParser(new StringReader(response.getBody()))) {
			if (!parser.hasNext() || parser.next() != JsonParser.Event.START_OBJECT) {
				throw new ParseException("Expected an OAuth JSON object");
			}
			var keys = new HashSet<String>();
			var object = Json.createObjectBuilder();
			while (parser.hasNext()) {
				var event = parser.next();
				if (event == JsonParser.Event.END_OBJECT && !parser.hasNext()) {
					return object.build();
				}
				if (event != JsonParser.Event.KEY_NAME) {
					break;
				}
				var key = parser.getString();
				var value = switch (parser.next()) {
					case START_OBJECT, START_ARRAY -> parser.getValue();
					case VALUE_STRING -> Json.createValue(parser.getString());
					case VALUE_NUMBER -> Json.createValue(parser.getBigDecimal());
					case VALUE_TRUE -> JsonValue.TRUE;
					case VALUE_FALSE -> JsonValue.FALSE;
					case VALUE_NULL -> JsonValue.NULL;
					default -> throw new ParseException("Malformed OAuth JSON field");
				};
				if (!keys.add(key)) {
					throw new ParseException("Duplicate OAuth JSON field");
				}
				object.add(key, value);
			}
			throw new ParseException("Malformed OAuth JSON object");
		}
	}

	static String string(JsonObject json, String key) {
		return json.get(key) instanceof JsonString string ? string.getString() : null;
	}

	private static Instant expiry(JsonObject json, String field, Instant started) {
		if (!(json.get(field) instanceof JsonNumber seconds) || !seconds.isIntegral()) {
			return null;
		}
		try {
			return started.plusSeconds(Math.max(0, seconds.longValueExact()));
		}
		catch (ArithmeticException | java.time.DateTimeException exception) {
			LOG.log(System.Logger.Level.DEBUG, "Unusable OAuth lifetime ({0})", exception.getClass().getSimpleName());
			return null;
		}
	}

	private static boolean validScope(String scope, Target target) {
		var parts = scope.split(" ", -1);
		return parts.length == target.scopes().size() && target.scopes().equals(Set.copyOf(java.util.List.of(parts)));
	}

	private static boolean bearer(String value) {
		return value != null && value.length() <= 48 * 1024 && value.matches("[A-Za-z0-9._~+/-]+=*");
	}
}
