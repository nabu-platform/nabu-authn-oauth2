package be.nabu.authn.oauth2;

import be.nabu.authn.oauth2.OAuthTokens.Access;
import be.nabu.authn.oauth2.OAuthTokens.Outcome;
import be.nabu.authn.oauth2.OAuthTokens.Result;
import be.nabu.authn.oauth2.OAuthTokens.Target;
import be.nabu.authn.api.ProofProvider.Key;

import com.nimbusds.oauth2.sdk.ClientCredentialsGrant;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** A bounded cache: only host-configured client/resource/scope tuples get a slot. */
public final class ServiceTokens {
	public record Configuration(OAuthClient client, Set<Target> targets) {
		public Configuration { targets = Set.copyOf(targets); }
	}

	private record Selection(Key client, Target target) {}
	private static final class Slot {
		private final OAuthClient client;
		private Access access;
		private Slot(OAuthClient client) { this.client = client; }
	}

	private final Map<Selection, Slot> slots;
	private final Clock clock;
	private final Duration renewBefore;

	public ServiceTokens(Set<Configuration> clients, Clock clock, Duration renewBefore) {
		this.clock = Objects.requireNonNull(clock);
		this.renewBefore = Objects.requireNonNull(renewBefore);
		if (renewBefore.isNegative() || renewBefore.compareTo(Duration.ofHours(1)) > 0) {
			throw new IllegalArgumentException("Invalid OAuth renewal margin");
		}
		var configured = new HashMap<Selection, Slot>();
		var names = new java.util.HashSet<Key>();
		for (var configuration : clients) {
			if (!names.add(configuration.client().name())) {
				throw new IllegalArgumentException("Duplicate OAuth client name");
			}
			for (var target : configuration.targets()) {
				configured.put(new Selection(configuration.client().name(), target), new Slot(configuration.client()));
			}
		}
		slots = Map.copyOf(configured);
	}

	public Result access(Key client, Target target) {
		var slot = slots.get(new Selection(client, target));
		if (slot == null) {
			return Outcome.DENIED;
		}
		synchronized (slot) {
			if (slot.access != null && clock.instant().plus(renewBefore).isBefore(slot.access.expiresAt())) {
				return slot.access;
			}
			var response = OAuthTokens.request(slot.client, target, new ClientCredentialsGrant(), clock);
			slot.access = response == null ? null : response.access();
			return slot.access == null ? Outcome.UNAVAILABLE : slot.access;
		}
	}
}
