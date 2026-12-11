package be.nabu.authn.oidc;

import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import static org.junit.jupiter.api.Assertions.assertEquals;

final class HttpsFixture {
	private HttpsFixture() {}

	static HttpsServer open(Path temp) throws Exception {
		var path = temp.resolve("fixture.p12");
		var keytool = Path.of(System.getProperty("java.home"), "bin", "keytool");
		var keygen = new ProcessBuilder(keytool.toString(), "-genkeypair", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
			"-validity", "1", "-dname", "CN=localhost", "-ext", "SAN=dns:localhost", "-keystore", path.toString(),
			"-storepass", "fixture-only").redirectErrorStream(true).start();
		var output = keygen.getInputStream().readAllBytes();
		assertEquals(0, keygen.waitFor(), new String(output, StandardCharsets.UTF_8));
		var store = KeyStore.getInstance("PKCS12");
		try (var input = Files.newInputStream(path)) {
			store.load(input, "fixture-only".toCharArray());
		}
		var keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
		keys.init(store, "fixture-only".toCharArray());
		var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
		trust.init(store);
		var tls = SSLContext.getInstance("TLS");
		tls.init(keys.getKeyManagers(), trust.getTrustManagers(), null);
		var provider = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		provider.setHttpsConfigurator(new HttpsConfigurator(tls));
		HTTPRequest.setDefaultSSLSocketFactory(tls.getSocketFactory());
		return provider;
	}
}
