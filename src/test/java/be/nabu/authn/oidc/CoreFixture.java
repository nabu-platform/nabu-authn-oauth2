package be.nabu.authn.oidc;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.inject.Produces;
import jakarta.interceptor.AroundInvoke;
import jakarta.interceptor.Interceptor;
import jakarta.interceptor.InvocationContext;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Persistence;
import jakarta.transaction.Synchronization;
import jakarta.transaction.TransactionSynchronizationRegistry;
import jakarta.transaction.Transactional;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import org.jboss.weld.environment.se.Weld;
import org.postgresql.ds.PGSimpleDataSource;

import be.nabu.authn.AttemptConfiguration;
import be.nabu.authn.AuthMigrations;
import be.nabu.authn.Catalog;
import be.nabu.authn.Directory;
import be.nabu.authn.OidcAuthorizations;
import be.nabu.authn.OidcFlowKey;
import be.nabu.authn.SignIn;
import be.nabu.authn.AttemptLimiter.Decision;

import org.jboss.weld.environment.se.WeldContainer;

final class CoreFixture implements AutoCloseable {
	private static EntityManagerFactory factory;
	private static final byte[] KEY = new byte[32];
	private static final ThreadLocal<EntityManager> CURRENT = new ThreadLocal<>();
	private final WeldContainer cdi;

	CoreFixture() throws Exception {
		var owned = System.getProperty("nabu.auth.test.pg.root");
		if (owned == null) {
			factory = Persistence.createEntityManagerFactory("nabu-oidc-test", Map.of(
				"jakarta.persistence.jdbc.url", "jdbc:h2:mem:oidc-" + UUID.randomUUID(),
				"jakarta.persistence.schema-generation.database.action", "create", "hibernate.hbm2ddl.halt_on_error", "true"));
		}
		else {
			var root = Path.of(owned).toRealPath();
			var instance = Files.readAllLines(root.resolve("data/postmaster.pid"));
			if (!root.resolve("data").equals(Path.of(instance.get(1)).toRealPath())) {
				throw new IllegalStateException("Expected fixture-owned PostgreSQL data directory");
			}
			var db = new PGSimpleDataSource();
			db.setServerNames(new String[] {"127.0.0.1"});
			db.setPortNumbers(new int[] {Integer.parseInt(instance.get(3))});
			db.setDatabaseName("postgres");
			db.setUser("nabu_auth_fixture");
			db.setPassword(Files.readString(root.resolve("password")).strip());
			try (var connection = db.getConnection(); var query = connection.createStatement();
					var result = query.executeQuery("select current_setting('data_directory'), current_user")) {
				if (!result.next() || !root.resolve("data").equals(Path.of(result.getString(1)).toRealPath())
						|| !"nabu_auth_fixture".equals(result.getString(2))) {
					throw new IllegalStateException("Expected fixture-owned PostgreSQL connection");
				}
			}
			var schema = "oidc_" + UUID.randomUUID().toString().replace("-", "");
			try (var connection = db.getConnection(); var query = connection.createStatement()) {
				query.execute("CREATE SCHEMA " + schema);
				query.execute("CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA public");
			}
			db.setCurrentSchema(schema + ",public");
			var migrations = AuthMigrations.configure(db, schema);
			if (migrations.migrate().migrationsExecuted != 1 || migrations.migrate().migrationsExecuted != 0) {
				throw new IllegalStateException("Expected a fresh OIDC fixture database");
			}
			migrations.validate();
			factory = Persistence.createEntityManagerFactory("nabu-oidc-test", Map.of("jakarta.persistence.nonJtaDataSource", db,
				"jakarta.persistence.schema-generation.database.action", "validate", "hibernate.hbm2ddl.halt_on_error", "true"));
		}
		cdi = node();
		cdi.select(Catalog.class).get().reconcile();
	}

	WeldContainer node(Class<?>... hostBeans) {
		return new Weld().addBeanClasses(Beans.class, LocalTransaction.class).addBeanClasses(hostBeans).initialize();
	}
	OidcFlowKey key() { return cdi.select(OidcFlowKey.class).get(); }
	OidcAuthorizations authorizations() { return cdi.select(OidcAuthorizations.class).get(); }

	Directory directory() { return cdi.select(Directory.class).get(); }
	SignIn signIn() { return cdi.select(SignIn.class).get(); }
	<T> T read(Function<EntityManager, T> operation) { return factory.callInTransaction(operation); }

	@Override
	public void close() {
		cdi.close();
		factory.close();
	}

	@Dependent
	public static class Beans {
		@Produces
		EntityManager em() {
			return (EntityManager) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {EntityManager.class},
				(proxy, method, args) -> java.lang.invoke.MethodHandles.publicLookup().unreflect(method).bindTo(CURRENT.get())
					.invokeWithArguments(args == null ? new Object[0] : args));
		}

		@Produces
		OidcFlowKey key() { return new OidcFlowKey(KEY); }

		@Produces
		AttemptConfiguration attempts() { return AttemptConfiguration.builder().limiter(attempt -> Decision.ALLOWED).build(); }

		@Produces
		TransactionSynchronizationRegistry transactions() {
			return (TransactionSynchronizationRegistry) Proxy.newProxyInstance(getClass().getClassLoader(),
				new Class<?>[] {TransactionSynchronizationRegistry.class}, (proxy, method, args) -> {
					if (method.getName().equals("registerInterposedSynchronization")) {
						CURRENT.get().unwrap(org.hibernate.Session.class).getTransaction().registerSynchronization((Synchronization) args[0]);
						return null;
					}
					throw new UnsupportedOperationException(method.getName());
				});
		}
	}

	@Interceptor
	@Priority(Interceptor.Priority.APPLICATION)
	@Transactional(Transactional.TxType.REQUIRES_NEW)
	public static class LocalTransaction {
		@AroundInvoke
		Object transact(InvocationContext context) throws Exception {
			var previous = CURRENT.get();
			var txType = context.getMethod().getAnnotation(Transactional.class);
			if (txType != null && txType.value() == Transactional.TxType.MANDATORY) {
				if (previous == null || !previous.getTransaction().isActive()) {
					throw new IllegalStateException("Expected joined fixture transaction");
				}
				return context.proceed();
			}
			try (var em = factory.createEntityManager()) {
				var tx = em.getTransaction();
				tx.begin();
				CURRENT.set(em);
				try {
					var result = context.proceed();
					tx.commit();
					return result;
				}
				finally {
					if (tx.isActive()) {
						tx.rollback();
					}
					CURRENT.set(previous);
				}
			}
		}
	}
}
