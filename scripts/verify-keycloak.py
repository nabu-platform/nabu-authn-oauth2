#!/usr/bin/env python3
"""Run the OIDC fixture using an unpacked Keycloak distribution; never contact an existing server."""

import argparse
import os
from pathlib import Path
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--postgres", action="store_true", help="Use an owned PostgreSQL core fixture instead of H2")
parser.add_argument("distribution", type=Path, help="Freshly unpacked, unmodified Keycloak distribution directory")
parser.add_argument("maven_args", nargs=argparse.REMAINDER, help="Additional Maven options (including private repository/settings)")
args = parser.parse_args()
module = Path(__file__).resolve().parents[1]

def keytool(*options):
	subprocess.run(["keytool", *options], cwd=fixture, check=True, stdout=subprocess.DEVNULL)

os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="nabu-keycloak-") as temporary:
	fixture = Path(temporary)
	keycloak = fixture / "keycloak"
	shutil.copytree(args.distribution.resolve(strict=True), keycloak, ignore=shutil.ignore_patterns("data"))
	imports = keycloak / "data" / "import"
	imports.mkdir(parents=True)
	shutil.copyfile(module / "src/test/resources/nabu-oidc-realm.json", imports / "nabu-oidc-fixture-realm.json")
	keytool("-genkeypair", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048", "-validity", "1", "-dname", "CN=localhost",
		"-ext", "SAN=dns:localhost", "-keystore", "tls.p12", "-storepass", "fixture-only")
	keytool("-exportcert", "-alias", "fixture", "-keystore", "tls.p12", "-storepass", "fixture-only", "-file", "tls.cer")
	keytool("-importcert", "-noprompt", "-alias", "fixture", "-file", "tls.cer", "-keystore", "trust.p12", "-storepass", "fixture-only")
	with socket.socket() as https_reservation, socket.socket() as http_reservation:
		https_reservation.bind(("127.0.0.1", 0))
		http_reservation.bind(("127.0.0.1", 0))
		port = https_reservation.getsockname()[1]
		http_port = http_reservation.getsockname()[1]
	# Explicit environment and hosts prevent inheriting a live Keycloak database or cluster configuration.
	env = {"PATH": os.environ["PATH"], "HOME": temporary, "LANG": "C.UTF-8", "JAVA_OPTS_APPEND": f"-Duser.home={temporary}"}
	with (fixture / "keycloak.log").open("wb") as log:
		with subprocess.Popen([keycloak / "bin/kc.sh", "start-dev", "--import-realm", "--db=dev-file", "--cache=local",
				"--http-enabled=false", "--http-host=127.0.0.1", f"--http-port={http_port}", f"--https-port={port}", f"--hostname=https://localhost:{port}",
				f"--https-key-store-file={fixture / 'tls.p12'}", "--https-key-store-password=fixture-only"],
				cwd=fixture, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True) as server:
			try:
				with selectors.DefaultSelector() as selector:
					selector.register(server.stdout, selectors.EVENT_READ)
					deadline = time.monotonic() + 90
					startup = b""
					while f"https://127.0.0.1:{port}".encode() not in startup:
						if not selector.select(max(0, deadline - time.monotonic())):
							raise RuntimeError("Owned Keycloak did not become ready")
						chunk = os.read(server.stdout.fileno(), 8192)
						if not chunk:
							raise RuntimeError("Owned Keycloak exited before readiness")
						log.write(chunk)
						startup = (startup + chunk)[-65536:]
				maven = args.maven_args[1:] if args.maven_args[:1] == ["--"] else args.maven_args
				command = [sys.executable, str(module.parent / "nabu-authn/scripts/verify-postgresql.py")] if args.postgres else ["mvn"]
				goals = [] if args.postgres else ["test"]
				subprocess.run([*command, "-B", "-f", str(module / "pom.xml"), *maven, "-Dtest=KeycloakOidcTest",
					f"-Dnabu.fixture.keycloak.port={port}", f"-Djavax.net.ssl.trustStore={fixture / 'trust.p12'}",
					"-Djavax.net.ssl.trustStorePassword=fixture-only", *goals], cwd=fixture, check=True)
			finally:
				if server.poll() is None:
					os.killpg(server.pid, signal.SIGTERM)
				try:
					remaining, _ = server.communicate(timeout=10)
				except subprocess.TimeoutExpired as failure:
					print(f"Keycloak shutdown timed out: {type(failure).__name__}")
					os.killpg(server.pid, signal.SIGKILL)
					remaining, _ = server.communicate()
				log.write(remaining)
				log.flush()
				if sys.exc_info()[0] is not None:
					print((fixture / "keycloak.log").read_text(errors="replace"))
