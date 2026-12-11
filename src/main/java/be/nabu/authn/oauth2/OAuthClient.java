package be.nabu.authn.oauth2;

import com.nimbusds.oauth2.sdk.AuthorizationGrant;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.TokenRequest;
import com.nimbusds.oauth2.sdk.TokenRevocationRequest;
import com.nimbusds.oauth2.sdk.token.Token;

import be.nabu.authn.api.ProofProvider.Key;

import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocket;
import org.apache.hc.core5.http.HttpException;
import org.apache.hc.core5.http.config.Http1Config;
import org.apache.hc.core5.http.impl.io.DefaultBHttpClientConnectionFactory;
import org.apache.hc.core5.http.impl.io.HttpRequestExecutor;
import org.apache.hc.core5.http.message.BasicClassicHttpRequest;
import org.apache.hc.core5.http.protocol.HttpCoreContext;

/** Fixed host configuration. No discovery, issuer or JWKS is needed for service credentials. */
public record OAuthClient(Key name, URI tokenEndpoint, String clientId, String clientSecret) {
	private static final System.Logger LOG = System.getLogger(OAuthClient.class.getName());
	private static final BooleanSupplier UNGUARDED = () -> true;
	private static final int MAX_RESPONSE = 64 * 1024;
	private static final DefaultBHttpClientConnectionFactory ACCOUNT_CONNECTIONS = DefaultBHttpClientConnectionFactory.builder()
		.http1Config(Http1Config.custom().setMaxLineLength(8192).setMaxHeaderCount(64).build()).build();

	public OAuthClient {
		Objects.requireNonNull(name);
		if (name.name() == null || name.name().length() > 100 || !name.name().matches("[a-z][a-z0-9-]*(\\.[a-z][a-z0-9-]*)+")
				|| clientId.isBlank() || clientId.length() > 255 || !clientId.equals(clientId.trim()) || clientSecret.isBlank()) {
			throw new IllegalArgumentException("Invalid OAuth client configuration");
		}
		endpoint(tokenEndpoint);
	}

	public static void endpoint(URI uri) {
		if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
				|| uri.getRawQuery() != null || uri.getRawFragment() != null || uri.toString().length() > 2048) {
			throw new IllegalArgumentException("OAuth endpoints must be fixed HTTPS URLs without user info, query or fragment");
		}
	}

	public HTTPResponse exchange(AuthorizationGrant grant, Scope scope, URI resource) throws IOException {
		return exchange(grant, scope, resource, UNGUARDED);
	}

	HTTPResponse exchange(AuthorizationGrant grant, Scope scope, URI resource, BooleanSupplier dispatch) throws IOException {
		var request = resource == null
			? new TokenRequest(tokenEndpoint, authentication(), grant, scope)
			: new TokenRequest(tokenEndpoint, authentication(), grant, scope,
				List.of(resource), Map.of());
		return send(request.toHTTPRequest(), dispatch);
	}

	private ClientSecretBasic authentication() { return new ClientSecretBasic(new ClientID(clientId), new Secret(clientSecret)); }

	boolean revoke(URI endpoint, Token token, BooleanSupplier dispatch) {
		try {
			return send(new TokenRevocationRequest(endpoint, authentication(), token).toHTTPRequest(), dispatch).getStatusCode() == 200;
		}
		catch (IOException | RuntimeException exception) {
			LOG.log(System.Logger.Level.DEBUG, "OAuth provider revocation failed ({0})", exception.getClass().getSimpleName());
			return false;
		}
	}

	@Override public String toString() { return "OAuthClient[redacted]"; }

	public static HTTPResponse send(HTTPRequest request) throws IOException {
		return send(request, UNGUARDED);
	}

	static HTTPResponse account(URI endpoint, String authorization, BooleanSupplier dispatch) throws IOException {
		endpoint(endpoint);
		var port = endpoint.getPort() < 0 ? 443 : endpoint.getPort();
		var path = URI.create(endpoint.toASCIIString()).getRawPath();
		var request = new BasicClassicHttpRequest("GET", path.isEmpty() ? "/" : path);
		request.setHeader("Host", endpoint.getRawAuthority());
		request.setHeader("Connection", "close");
		request.setHeader("Authorization", authorization);
		checkDispatch(dispatch);
		// Use one already-connected socket: HttpCore framing has no reconnect, retry or redirect handler.
		try (var tcp = new Socket(Proxy.NO_PROXY)) {
			tcp.connect(new InetSocketAddress(endpoint.getHost(), port), 2500);
			checkDispatch(dispatch);
			try (var tls = (SSLSocket) HTTPRequest.getDefaultSSLSocketFactory().createSocket(tcp, endpoint.getHost(), port, true)) {
				tls.setSoTimeout(2500);
				var parameters = tls.getSSLParameters();
				parameters.setEndpointIdentificationAlgorithm("HTTPS");
				tls.setSSLParameters(parameters);
				tls.startHandshake();
				var connection = ACCOUNT_CONNECTIONS.createConnection(tls);
				checkDispatch(dispatch);
				var upstream = new HttpRequestExecutor().execute(request, connection, HttpCoreContext.create());
				var response = new HTTPResponse(upstream.getCode());
				if (upstream.getCode() == 200 && upstream.getEntity() != null) {
					var entity = upstream.getEntity();
					if (entity.getContentType() != null) {
						response.setHeader("Content-Type", entity.getContentType());
					}
					response.setBody(readBounded(entity.getContent(), entity.getContentLength()));
				}
				return response;
			}
		}
		catch (HttpException exception) {
			LOG.log(System.Logger.Level.DEBUG, "OAuth account protocol failure ({0})", exception.getClass().getSimpleName());
			throw new IOException("OAuth account response rejected");
		}
	}

	private static HTTPResponse send(HTTPRequest request, BooleanSupplier dispatch) throws IOException {
		var connection = (HttpsURLConnection) request.getURL().openConnection(Proxy.NO_PROXY);
		try {
			connection.setSSLSocketFactory(HTTPRequest.getDefaultSSLSocketFactory());
			connection.setHostnameVerifier(HTTPRequest.getDefaultHostnameVerifier());
			connection.setRequestMethod(request.getMethod().name());
			connection.setConnectTimeout(2500);
			connection.setReadTimeout(2500);
			connection.setInstanceFollowRedirects(false);
			if (dispatch != UNGUARDED) {
				connection.setUseCaches(false);
			}
			request.getHeaderMap().forEach((name, values) -> values.forEach(value -> connection.addRequestProperty(name, value)));
			if (request.getMethod() == HTTPRequest.Method.POST) {
				var body = request.getBody().getBytes(StandardCharsets.UTF_8);
				try {
					// Stream once: buffered HttpURLConnection POSTs can be retried after an ambiguous disconnect.
					connection.setDoOutput(true);
					connection.setFixedLengthStreamingMode(body.length);
					checkDispatch(dispatch);
					try (var output = connection.getOutputStream()) {
						checkDispatch(dispatch);
						output.write(body);
					}
				}
				finally {
					java.util.Arrays.fill(body, (byte) 0);
				}
			}
			var status = connection.getResponseCode();
			if ((status != 200 && status != 400 && status != 401) || connection.getContentLengthLong() > MAX_RESPONSE) {
				throw new IOException("OAuth upstream response rejected");
			}
			try (var input = status == 200 ? connection.getInputStream() : connection.getErrorStream()) {
				if (input == null) {
					throw new IOException("OAuth upstream response missing");
				}
				var response = new HTTPResponse(status);
				if (connection.getContentType() != null) {
					response.setHeader("Content-Type", connection.getContentType());
				}
				if (dispatch == UNGUARDED) {
					var bytes = input.readNBytes(MAX_RESPONSE + 1);
					if (bytes.length > MAX_RESPONSE) {
						throw new IOException("OAuth upstream response exceeds limit");
					}
					response.setBody(new String(bytes, StandardCharsets.UTF_8));
				}
				else {
					response.setBody(readBounded(input, connection.getContentLengthLong()));
				}
				return response;
			}
		}
		finally {
			connection.disconnect();
		}
	}

	private static String readBounded(InputStream input, long length) throws IOException {
		if (length > MAX_RESPONSE) {
			throw new IOException("OAuth upstream response exceeds limit");
		}
		var content = new ByteArrayOutputStream();
		var chunk = new byte[4096];
		int count;
		while ((count = input.read(chunk, 0, Math.min(chunk.length, MAX_RESPONSE + 1 - content.size()))) != -1) {
			content.write(chunk, 0, count);
			if (content.size() > MAX_RESPONSE) {
				throw new IOException("OAuth upstream response exceeds limit");
			}
			if (Thread.currentThread().isInterrupted()) {
				throw new IOException("OAuth response read interrupted");
			}
		}
		if (length >= 0 && length != content.size()) {
			throw new IOException("Incomplete OAuth response body");
		}
		return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(content.toByteArray())).toString();
	}

	private static void checkDispatch(BooleanSupplier dispatch) throws IOException {
		if (!dispatch.getAsBoolean()) {
			throw new IOException("OAuth request deadline elapsed before dispatch");
		}
	}
}
