#!/usr/bin/env python3
"""Run the isolated Keycloak and Hodor SAML test environment."""

import argparse
import base64
import os
from pathlib import Path
import secrets
import subprocess
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
SETTINGS = HERE.parent / ".local" / "saml.env"
ISSUER = "http://localhost:28180/realms/hodor"
SSO = ISSUER + "/protocol/saml"
TENANT = "http://localhost:28080/tenants/saml"
ACS = TENANT + "/interaction/sign-in/providers/keycloak/saml"
LOGIN = TENANT + "/account/sign-in"
MD = "{urn:oasis:names:tc:SAML:2.0:metadata}"
DS = "{http://www.w3.org/2000/09/xmldsig#}"


def create_settings():
    SETTINGS.parent.mkdir(mode=0o700, exist_ok=True)
    with os.fdopen(os.open(SETTINGS, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as output:
        for name in ("ADMIN", "USER", "DB"):
            print(f"SAML_{name}_PASSWORD={secrets.token_urlsafe(18)}", file=output)
        key = base64.b64encode(secrets.token_bytes(32)).decode()
        print(f"SAML_ROOT_KEY={key}", file=output)


def compose(*arguments, capture=False):
    command = ["docker", "compose", "-p", "hodor-saml", "--env-file", str(SETTINGS),
               "-f", str(HERE / "compose.yaml"), *arguments]
    env = {k: v for k, v in os.environ.items() if not k.startswith("SAML_")}
    return subprocess.run(command, check=True, text=True, env=env,
                          stdout=subprocess.PIPE if capture else None).stdout


def cli(*arguments):
    return compose("exec", "-T", "server", "/usr/local/bin/hodor-cli", *arguments, capture=True)


def fetch(url, missing_ok=False):
    deadline = time.monotonic() + 120
    while True:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if missing_ok and error.code == 404:
                return None
            if error.code not in (404, 502, 503):
                raise
        except OSError:
            pass
        if time.monotonic() >= deadline:
            raise SystemExit(f"Timed out waiting for {url}. Check lab.py logs.")
        time.sleep(2)


def signing_certificate():
    metadata = ET.fromstring(fetch(SSO + "/descriptor"))
    if metadata.get("entityID") != ISSUER:
        raise SystemExit("Unexpected Keycloak issuer")
    provider = metadata.find(MD + "IDPSSODescriptor")
    if provider is None or not any(
        service.get("Binding", "").endswith(":HTTP-Redirect") and service.get("Location") == SSO
        for service in provider.findall(MD + "SingleSignOnService")
    ):
        raise SystemExit("Missing Keycloak HTTP-Redirect endpoint")
    certificate = provider.findtext(
        f"{MD}KeyDescriptor[@use='signing']/{DS}KeyInfo/{DS}X509Data/{DS}X509Certificate"
    )
    if not certificate:
        raise SystemExit("Keycloak did not advertise its signing certificate")
    return "".join(certificate.split())


def register():
    certificate = signing_certificate()
    if fetch(LOGIN, missing_ok=True) is None:
        cli("tenant", "create", "--slug", "saml", "--name", "SAML Test", "--open-registration")
    providers = cli("provider", "list", "--tenant", "saml")
    if not any(line.startswith("keycloak ") for line in providers.splitlines()):
        cli("provider", "add", "--tenant", "saml", "--alias", "keycloak", "--name", "Keycloak",
            "--kind", "saml", "--issuer", ISSUER, "--sign-on-address", SSO,
            "--certificate", certificate, "--trust-email")
    sp = ET.fromstring(fetch(ACS + "/metadata"))
    consumer = sp.find(f"{MD}SPSSODescriptor/{MD}AssertionConsumerService")
    if sp.get("entityID") != ACS + "/metadata" or consumer is None or consumer.get("Location") != ACS:
        raise SystemExit("Unexpected Hodor service provider metadata")
    print(f"Sign in at {LOGIN} with Keycloak as alice. Password in {SETTINGS}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["up", "down", "status", "logs"])
    parser.add_argument("--build", action="store_true", help="Rebuild Hodor on startup")
    args = parser.parse_args()
    if not SETTINGS.exists():
        if args.action != "up":
            raise SystemExit("Run lab.py up first")
        create_settings()
    if args.action == "up":
        compose("up", "-d", "keycloak", "postgres")
        if args.build or subprocess.run(["docker", "image", "inspect", "hodor:saml-local"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            compose("build", "server")
        compose("up", "-d", "server")
        register()
    elif args.action == "status":
        compose("ps", "-a")
    elif args.action == "logs":
        compose("logs", "--tail", "80")
    else:
        compose("down")


if __name__ == "__main__":
    main()
