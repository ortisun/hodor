# Inspect the effective TLS policy, since a valid Caddyfile can still
# send a tenant to the default listener without requesting its certificate.
[.apps.http.servers[] | .listen[] as $port |
 .tls_connection_policies[]? | select(.client_authentication.mode == "request") |
 .match.sni[] + $port] | sort == [
  "conformance-ciba.example.test:8453",
  "conformance-fapi.example.test:8453",
  "mtls.hodor.localhost:8454"
]
