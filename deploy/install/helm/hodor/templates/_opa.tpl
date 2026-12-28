{{/* The server chooses the OPA origin before it reads the request. */}}
{{- define "hodor.opaEnvironment" -}}
{{- $opa := .Values.openPolicyAgent -}}
{{- if $opa.enabled -}}
{{- if not (or $opa.address $opa.tenantAddresses) }}{{ fail "openPolicyAgent requires address or tenantAddresses" }}{{ end -}}
{{- $origin := "^https?://[^/?#@,=[:space:]]+/?$" -}}
{{- $pairs := list -}}
{{- range $tenant, $url := $opa.tenantAddresses -}}
{{- if not (regexMatch "^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$" $tenant) }}{{ fail "openPolicyAgent.tenantAddresses keys must be tenant UUIDs" }}{{ end -}}
{{- if not (regexMatch $origin $url) }}{{ fail "each tenant address must be an HTTP(S) origin" }}{{ end -}}
{{- $pairs = append $pairs (printf "%s=%s" $tenant $url) -}}
{{- end -}}
{{- if not (regexMatch "^[0-9]+$" (toString $opa.revisionLagSeconds)) }}{{ fail "revisionLagSeconds must be a nonnegative integer" }}{{ end -}}
- name: HODOR_OPEN_POLICY_AGENT_REVISION_LAG_SECONDS
  value: {{ $opa.revisionLagSeconds | quote }}
{{- with $opa.address }}
{{- if not (regexMatch $origin .) }}{{ fail "openPolicyAgent.address must be an HTTP(S) origin" }}{{ end }}
- name: HODOR_OPEN_POLICY_AGENT_ADDRESS
  value: {{ . | quote }}
{{- end }}
{{- with $pairs }}
- name: HODOR_OPEN_POLICY_AGENT_TENANT_ADDRESSES
  value: {{ join "," . | quote }}
{{- end }}
{{- with $opa.tokenSecretName }}
- name: HODOR_OPEN_POLICY_AGENT_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ . | quote }}
      key: {{ required "openPolicyAgent.tokenSecretKey is required" $opa.tokenSecretKey | quote }}
{{- end }}
{{- end }}
{{- end }}
