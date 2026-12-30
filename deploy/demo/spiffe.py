"""A local test issuer for the demos. Production workloads get SVIDs from their mesh or SPIRE."""

import json
import secrets
import threading
import time

from demo import SERVER, request
from external_identities import post_form
from requests_and_claims import Key


class WorkloadIssuer:
    def __init__(self, admin, audience=None):
        self.base = f"{SERVER}/tenants/{admin.tenant}"
        self.audience = audience or request("GET", f"{self.base}/.well-known/openid-configuration").json()["issuer"]
        self.key = Key("demo-workloads")
        authority = {**self.key.jwk, "use": "jwt-svid"}
        admin.call("POST", "/trust-domains", {
            "name": "demo.test", "source": "uploaded", "bundle": {"keys": [authority]},
        })

    def svid(self, subject, lifetime=60):
        now = int(time.time())
        return self.key.signed({"aud": [self.audience], "sub": subject,
                                "iat": now, "exp": now + lifetime, "jti": secrets.token_hex(16)})

    def token(self, client, **fields):
        svid = self.svid(client["spiffe_id"])
        return post_form(f"{self.base}/oauth2/token", {
            "grant_type": "client_credentials", **fields,
            "client_id": client["id"],
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe",
            "client_assertion": svid,
        })

    def project(self, cluster, namespace, subject, stack):
        """Rotate only the demo workload's JWT-SVID. The signing key stays here."""
        stopped = threading.Event()
        errors = []

        def publish():
            cluster.apply(json.dumps({
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"namespace": namespace, "name": "hodor-demo-svid"},
                "stringData": {"svid": self.svid(subject, lifetime=300)},
            }))

        def refresh():
            while not stopped.wait(45):
                try:
                    publish()
                except Exception as error:
                    errors.append(error)
                    break

        def stop():
            stopped.set()
            thread.join()
            if errors:
                raise errors[0]

        publish()
        thread = threading.Thread(target=refresh, daemon=True)
        thread.start()
        stack.callback(stop)
