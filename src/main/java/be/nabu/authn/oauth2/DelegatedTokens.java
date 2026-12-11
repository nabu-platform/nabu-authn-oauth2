package be.nabu.authn.oauth2;

import be.nabu.authn.oauth2.OAuthTokens.Access;
import be.nabu.authn.oauth2.OAuthTokens.Outcome;
import be.nabu.authn.oauth2.OAuthTokens.Result;
import be.nabu.authn.oauth2.OAuthTokens.Target;
import be.nabu.authn.DelegatedAuthorizations;
import be.nabu.authn.DelegatedGrantKey;
import be.nabu.authn.DelegatedAuthorizations.Authorization;
import be.nabu.authn.DelegatedAuthorizations.Binding;
import be.nabu.authn.DelegatedAuthorizations.Read;
import be.nabu.authn.DelegatedAuthorizations.Revocation;
import be.nabu.authn.DelegatedAuthorizations.Time;
import be.nabu.authn.DelegatedAuthorizations.Tokens;
import be.nabu.authn.api.ProofProvider.Key;

import com.nimbusds.oauth2.sdk.AuthorizationCode;
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant;
import com.nimbusds.oauth2.sdk.AuthorizationGrant;
import com.nimbusds.oauth2.sdk.AuthorizationRequest;
import com.nimbusds.oauth2.sdk.RefreshTokenGrant;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.oauth2.sdk.token.RefreshToken;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.Predicate;

/** Server-only delegated OAuth. Hosts own browser transport and actor/operation authorization. */
@ApplicationScoped
@Transactional(Transactional.TxType.NEVER)
public class DelegatedTokens {
	private static final System.Logger LOG = System.getLogger(DelegatedTokens.class.getName());

	/** The account endpoint must authenticate the candidate bearer and return its immutable account ID. */
	public record AccountEndpoint(URI uri, String field) {
		public AccountEndpoint {
			OAuthClient.endpoint(uri);
			if (!field.matches("[A-Za-z][A-Za-z0-9_]{0,63}")) {
				throw new IllegalArgumentException("Invalid OAuth account ID field");
			}
		}
	}

	public record Configuration(OAuthClient client, URI issuer, URI authorizationEndpoint, URI redirect,
			Map<Target, AccountEndpoint> targets, URI revocationEndpoint, String revision,
			long grantSeconds, long renewSeconds, boolean reuseRefresh) {
		public Configuration {
			Objects.requireNonNull(client);
			OAuthClient.endpoint(issuer);
			OAuthClient.endpoint(authorizationEndpoint);
			OAuthClient.endpoint(redirect);
			if (revocationEndpoint != null) {
				OAuthClient.endpoint(revocationEndpoint);
			}
			targets = Map.copyOf(targets);
			if (issuer.toString().length() > 1024 || !redirect.normalize().equals(redirect) || redirect.getRawPath().isEmpty()
					|| targets.isEmpty() || !revision.matches("[A-Za-z0-9.-]{1,100}") || grantSeconds < 180
					|| grantSeconds > 365 * 86400L || renewSeconds < 0 || renewSeconds > 3600) {
				throw new IllegalArgumentException("Invalid delegated OAuth configuration");
			}
			for (var target : targets.entrySet()) {
				var resource = target.getKey().resource();
				var account = target.getValue().uri();
				if (!resource.getHost().equalsIgnoreCase(account.getHost()) || port(resource) != port(account)) {
					throw new IllegalArgumentException("OAuth account endpoint must share the resource origin");
				}
			}
		}

		private static int port(URI uri) { return uri.getPort() < 0 ? 443 : uri.getPort(); }
	}

	public record Clients(Map<Key, Configuration> values) {
		public Clients {
			values = Map.copyOf(values);
			if (values.entrySet().stream().anyMatch(entry -> !entry.getKey().equals(entry.getValue().client().name()))) {
				throw new IllegalArgumentException("OAuth client names must match the configuration keys");
			}
		}
	}

	public record Selection(UUID subject, String application, Key client, Target target, String externalAccount) {
		public Selection {
			Objects.requireNonNull(subject);
			Objects.requireNonNull(client);
			Objects.requireNonNull(target);
			if (application.isBlank() || application.length() > 100 || externalAccount.isBlank()
					|| externalAccount.length() > 255 || externalAccount.codePoints().anyMatch(Character::isISOControl)) {
				throw new IllegalArgumentException("Invalid delegated grant binding");
			}
		}
		@Override public String toString() { return "DelegatedTokens.Selection[redacted]"; }
	}

	public record Callback(String state, String verifier, String issuer, String code, String error) {
		@Override public String toString() { return "DelegatedTokens.Callback[redacted]"; }
	}

	public enum Disconnect { DENIED, LOCAL_ONLY, REVOKED }

	@Inject private Instance<Clients> clients;
	@Inject private Instance<DelegatedGrantKey> keys;
	@Inject private DelegatedAuthorizations authorizations;
	@Inject private Time clock;

	/** Returns only a provider redirect; no local sign-in is started. */
	public URI start(Selection selection, String initiatorChallenge, Authorization policy) {
		var config = configured(selection);
		var challenge = decodeInitiator(initiatorChallenge);
		if (config == null || challenge == null) {
			return null;
		}
		var pkce = new CodeVerifier();
		var state = authorizations.start(binding(selection, config), challenge, pkce.getValue(), config.grantSeconds(), policy, keys.get());
		return state == null ? null : new AuthorizationRequest.Builder(ResponseType.CODE, new ClientID(config.client().clientId()))
			.endpointURI(config.authorizationEndpoint()).redirectionURI(config.redirect()).state(new State(state))
			.scope(Scope.parse(selection.target().scopeValue())).resource(selection.target().resource())
			.codeChallenge(pkce, CodeChallengeMethod.S256).build().toURI();
	}

	/** Callback fields must be single-valued and supplied by the host's trusted same-origin relay. */
	public UUID complete(Selection selection, Callback callback, Authorization policy) {
		var config = configured(selection);
		if (config == null || decodeInitiator(callback.verifier()) == null) {
			return null;
		}
		var binding = binding(selection, config);
		var key = keys.get();
		var code = callback.code();
		var claim = authorizations.claim(binding, callback.state(), callback.verifier(), callback.issuer(),
			callback.error() != null || code == null || !code.matches("[\\x21-\\x7e]{1,4096}"), policy, key);
		if (claim == null) {
			return null;
		}
		var grant = new AuthorizationCodeGrant(new AuthorizationCode(code), config.redirect(), new CodeVerifier(claim.verifier()));
		var result = exchange(selection, config, grant, null, claim.deadline());
		return publish(binding, claim.id(), null, result, config,
			tokens -> authorizations.finish(binding, claim.id(), tokens, policy, key), Boolean.TRUE::equals) == Boolean.TRUE ? claim.id() : null;
	}

	public Result access(Selection selection, UUID id, Authorization policy) {
		var config = configured(selection);
		if (config == null || id == null) {
			return Outcome.DENIED;
		}
		var binding = binding(selection, config);
		var key = keys.get();
		var read = authorizations.read(binding, id, config.renewSeconds(), policy, key);
		if (read.state() == DelegatedAuthorizations.State.REFRESH) {
			var result = exchange(selection, config, new RefreshTokenGrant(new RefreshToken(read.secret())), read, read.deadline());
			var claim = read.claim();
			read = publish(binding, id, claim, result, config, tokens -> authorizations.renew(binding, id, claim, tokens, policy, key),
				value -> value.state() == DelegatedAuthorizations.State.ACCESS);
			if (read == null) {
				return Outcome.RECONNECT;
			}
		}
		return switch (read.state()) {
			case ACCESS -> new Access(read.secret(), read.expiresAt());
			case BUSY -> Outcome.BUSY;
			case DENIED -> Outcome.DENIED;
			case RECONNECT, REFRESH -> Outcome.RECONNECT;
		};
	}

	/** Local disconnect commits before optional, best-effort provider revocation. */
	public Disconnect disconnect(Selection selection, UUID id, Authorization policy) {
		var config = configured(selection);
		if (config == null || id == null) {
			return Disconnect.DENIED;
		}
		var revoked = authorizations.disconnect(binding(selection, config), id, policy, keys.get());
		if (revoked == null) {
			return Disconnect.DENIED;
		}
		return revoke(config, revoked.access(), revoked.refresh()) ? Disconnect.REVOKED : Disconnect.LOCAL_ONLY;
	}

	private Configuration configured(Selection selection) {
		var config = clients.isResolvable() && keys.isResolvable() ? clients.get().values().get(selection.client()) : null;
		return config != null && config.targets().containsKey(selection.target()) ? config : null;
	}

	private record Exchange(Tokens usable, CompletableFuture<Revocation> cleanup) {
		@Override public String toString() { return "DelegatedTokens.Exchange[redacted]"; }
	}

	private Exchange exchange(Selection selection, Configuration config, AuthorizationGrant grant, Read previous, Instant deadline) {
		var now = clock.now();
		var remaining = Duration.between(now, deadline);
		var limit = Duration.ofSeconds(20);
		var budget = new Budget(remaining.compareTo(limit) > 0 ? limit : remaining);
		var known = new CompletableFuture<Revocation>();
		var result = budget.run(() -> {
			var started = clock.now();
			var response = config.client().exchange(grant, Scope.parse(selection.target().scopeValue()), selection.target().resource(),
				() -> budget.live() && before(clock.now(), deadline, previous == null ? null : previous.refreshExpiresAt()));
			var issued = OAuthTokens.issued(response, selection.target(), started);
			if (issued == null) {
				return null;
			}
			var checkedAt = clock.now();
			var refresh = issued.refresh();
			var refreshExpiry = issued.refreshExpiresAt();
			var knownRefresh = refresh;
			if (previous != null && (refresh == null || refresh.equals(previous.secret()))) {
				var originalExpiry = previous.refreshExpiresAt();
				if (originalExpiry != null && (refreshExpiry == null || originalExpiry.isBefore(refreshExpiry))) {
					refreshExpiry = originalExpiry;
				}
				refresh = issued.usable() && config.reuseRefresh() && before(checkedAt, refreshExpiry, null) ? previous.secret() : null;
				if (knownRefresh == null) {
					knownRefresh = refresh;
				}
			}
			known.complete(new Revocation(issued.access(), knownRefresh));
			if (!issued.usable() || !budget.live() || !before(checkedAt, deadline, issued.expiresAt())) {
				return null;
			}
			var endpoint = config.targets().get(selection.target());
			var account = OAuthClient.account(endpoint.uri(), new BearerAccessToken(issued.access()).toAuthorizationHeader(),
				() -> budget.live() && before(clock.now(), deadline, issued.expiresAt()));
			if (account.getStatusCode() != 200 || !selection.externalAccount().equals(OAuthTokens.string(OAuthTokens.object(account), endpoint.field()))
					|| !budget.live() || !before(clock.now(), deadline, issued.expiresAt())) {
				return null;
			}
			return new Tokens(issued.access(), issued.expiresAt(), refresh, refreshExpiry);
		});
		return new Exchange(result != null && budget.live() && before(clock.now(), deadline, result.expiresAt()) ? result : null, known);
	}

	private <T> T publish(Binding binding, UUID id, UUID claim, Exchange result, Configuration config,
			Function<Tokens, T> publication, Predicate<T> published) {
		var candidate = result.usable();
		try {
			var outcome = publication.apply(candidate);
			if (published.test(outcome)) {
				return outcome;
			}
		}
		catch (RuntimeException exception) {
			LOG.log(System.Logger.Level.WARNING, "Delegated OAuth publication failed ({0})", exception.getClass().getSimpleName());
			try {
				if (!authorizations.abandonUnpublished(binding, id, claim) && candidate != null) {
					return null;
				}
			}
			catch (RuntimeException reconciliation) {
				LOG.log(System.Logger.Level.WARNING, "Delegated OAuth publication reconciliation failed ({0})", reconciliation.getClass().getSimpleName());
				if (candidate != null) {
					return null;
				}
			}
		}
		var known = result.cleanup().getNow(null);
		if (known != null) {
			revoke(config, known.access(), known.refresh());
		}
		else if (config.revocationEndpoint() != null) {
			// If parsing raced cancellation, clean up on a fresh worker after the local transaction.
			result.cleanup().thenAccept(late -> Thread.ofVirtual().inheritInheritableThreadLocals(false)
				.start(() -> revoke(config, late.access(), late.refresh())));
		}
		return null;
	}

	private static boolean revoke(Configuration config, String access, String refresh) {
		var endpoint = config.revocationEndpoint();
		if (endpoint == null || (access == null && refresh == null)) {
			return false;
		}
		var budget = new Budget(Duration.ofSeconds(3));
		return Boolean.TRUE.equals(budget.run(() -> {
			var refreshOk = refresh == null || config.client().revoke(endpoint, new RefreshToken(refresh), budget::live);
			var accessOk = access == null || config.client().revoke(endpoint, new BearerAccessToken(access), budget::live);
			return budget.live() && refreshOk && accessOk;
		}));
	}

	private static boolean before(Instant now, Instant first, Instant second) {
		return (first == null || now.isBefore(first)) && (second == null || now.isBefore(second));
	}

	private static final class Budget {
		private final long end;

		private Budget(Duration limit) { end = System.nanoTime() + Math.max(0, limit.toNanos()); }

		private boolean live() { return !Thread.currentThread().isInterrupted() && end - System.nanoTime() > 0; }

		private <T> T run(Callable<T> work) {
			if (!live()) {
				return null;
			}
			// A bounded wait also covers DNS, TLS, trickling bodies and parsing. No credential work is replayed.
			var task = new FutureTask<>(work);
			Thread.ofVirtual().name("delegated-oauth-io").inheritInheritableThreadLocals(false).start(task);
			try {
				return task.get(end - System.nanoTime(), TimeUnit.NANOSECONDS);
			}
			catch (InterruptedException exception) {
				LOG.log(System.Logger.Level.DEBUG, "Delegated OAuth I/O interrupted");
				Thread.currentThread().interrupt();
			}
			catch (TimeoutException | ExecutionException exception) {
				var failure = exception instanceof ExecutionException ? exception.getCause() : exception;
				LOG.log(System.Logger.Level.DEBUG, "Delegated OAuth I/O failed ({0})", failure.getClass().getSimpleName());
			}
			finally {
				task.cancel(true);
			}
			return null;
		}
	}

	private static Binding binding(Selection selection, Configuration config) {
		var account = config.targets().get(selection.target());
		var parts = List.of(config.authorizationEndpoint().toString(), config.client().tokenEndpoint().toString(),
			Objects.toString(config.revocationEndpoint(), ""), account.uri().toString(), account.field(), config.revision(),
			Long.toString(config.grantSeconds()), Long.toString(config.renewSeconds()), Boolean.toString(config.reuseRefresh()));
		var encoded = new StringBuilder();
		parts.forEach(part -> encoded.append(part.length()).append(':').append(part));
		try {
			var digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(encoded.toString().getBytes(StandardCharsets.UTF_8)));
			return new Binding(selection.subject(), selection.application(), selection.client().name(), config.issuer().toString(),
				config.client().clientId(), config.redirect().toString(), digest, selection.target().resource().toString(),
				selection.target().scopeValue(), selection.externalAccount());
		}
		catch (NoSuchAlgorithmException exception) {
			LOG.log(System.Logger.Level.ERROR, "OAuth configuration digest unavailable", exception);
			throw new IllegalStateException(exception);
		}
	}

	private static byte[] decodeInitiator(String value) {
		if (value == null || !value.matches("[A-Za-z0-9_-]{43}")) {
			return null;
		}
		var bytes = Base64.getUrlDecoder().decode(value);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(value) ? bytes : null;
	}
}
