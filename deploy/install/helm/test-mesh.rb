# Run from any directory with Helm and Ruby. No cluster credentials needed.
require "json"
require "open3"
require "yaml"

CHART = File.join(__dir__, "hodor")
def render(profile, *args, refused: false)
  values = File.join(__dir__, "examples", "#{profile}.yaml")
  base = ["--namespace", "hodor", "-f", values, *args]
  if !refused
    system("helm", "lint", CHART, "--strict", *base.reject { |arg| arg == "--is-upgrade" }, exception: true)
  end
  yaml, error, status = Open3.capture3("helm", "template", "hodor", CHART, *base)
  if refused
    abort "unexpected success for #{args}" if status.success?
    return
  end
  abort error unless status.success?
  YAML.load_stream(yaml).compact
end

def resource(objects, kind, name = nil)
  objects.find { |o| o["kind"] == kind && (!name || o.dig("metadata", "name") == name) } ||
    abort("missing #{kind} #{name}")
end

objects = render("istio", "--set", "server.geolocationClaim=locations")
server = resource(objects, "Deployment", "hodor-server").dig("spec", "template", "spec")
raise unless server["volumes"].any? { |v| v["persistentVolumeClaim"] == {"claimName" => "locations", "readOnly" => true} }
container = server["containers"].first
raise unless container["volumeMounts"].any? { |m| m["name"] == "geolocation" && m["readOnly"] }
raise unless container["env"].any? { |e| e["name"] == "HODOR_GEOLOCATION_DATABASE" && e["value"] == "/var/run/hodor-geolocation/geolocation.mmdb" }
render("istio", "--set", "server.geolocationClaim=../outside", refused: true)

%w[istio linkerd consul kuma].each do |profile|
  objects = render(profile)
  config = JSON.parse(resource(objects, "ConfigMap").dig("data", "config.json"))
  app = config["applications"].first
  raise unless app["require_token"] && config["token"] == "bearer"
  raise unless config["hodor"]["issuer"] == "https://login.example.com/tenants/acme"
  pod = resource(objects, "Deployment", "hodor-ext-authz").dig("spec", "template")
  if %w[consul kuma].include?(profile)
    raise unless objects.count { |o| o["kind"] == "Deployment" } == 1
    raise if objects.any? { |o| o["kind"] == "Job" }
  end
  unless profile == "istio"
    raise unless app["svid_file"] == "/var/run/hodor-spiffe/svid" && app.key?("client_id")
    secret = pod["spec"]["volumes"].find { |v| v["name"] == "jwt-svid" }.fetch("secret")
    raise unless secret["items"] == [{"key" => "svid", "path" => "svid"}]
  end
  case profile
  when "istio"
    policy = resource(objects, "AuthorizationPolicy")["spec"]
    raise unless policy["action"] == "CUSTOM" && policy["rules"] == [{}]
    jwt = resource(objects, "RequestAuthentication")["spec"]["jwtRules"].first
    raise unless jwt["forwardOriginalToken"] && jwt["audiences"] == [app["audience"]]
  when "linkerd"
    auth = resource(objects, "SecurityPolicy")["spec"]["extAuth"]
    raise unless auth["failOpen"] == false && auth["grpc"]["backendRefs"].first["port"] == 9191
    raise unless resource(objects, "ReferenceGrant")["spec"]["to"].first["name"] == "hodor-ext-authz"
  when "consul"
    raise unless pod["metadata"]["annotations"]["consul.hashicorp.com/connect-inject"] == "true"
    raise unless resource(objects, "ServiceDefaults", "hodor-ext-authz").dig("spec", "protocol") == "grpc"
    extension = resource(objects, "ServiceDefaults", "orders")["spec"]["envoyExtensions"].first
    raise unless extension["required"] && extension["name"] == "builtin/ext-authz"
  when "kuma"
    raise unless pod["metadata"]["labels"]["kuma.io/sidecar-injection"] == "enabled"
    patch = resource(objects, "MeshProxyPatch")["spec"]["default"]["appendModifications"].first["httpFilter"]
    raise unless patch["match"]["origin"] == "inbound" && YAML.safe_load(patch["value"])["typedConfig"]["failureModeAllow"] == false
  end
end

opa = File.join(__dir__, "examples", "opa.yaml")
objects = render("istio", "-f", opa, "--set", "openPolicyAgent.tenantAddresses.0193f1c2-6a1d-7c55-b0c8-6b1f2c9d4e01=https://dedicated.example.com")
server = resource(objects, "Deployment", "hodor-server").dig("spec", "template", "spec")
env = server["containers"].first["env"].to_h { |v| [v["name"], v] }
raise unless env["HODOR_OPEN_POLICY_AGENT_TOKEN"].dig("valueFrom", "secretKeyRef", "name") == "hodor-opa"
raise unless env["HODOR_OPEN_POLICY_AGENT_TENANT_ADDRESSES"]["value"].end_with?("=https://dedicated.example.com")
worker = resource(objects, "Deployment", "hodor-worker").dig("spec", "template", "spec")
raise unless worker["volumes"].first.dig("emptyDir", "sizeLimit") == "64Mi"
raise unless worker["containers"].first["volumeMounts"].first["mountPath"] == "/tmp"

%w[extAuthz.hodorUrl=http://login.example.com extAuthz.replicas=2 extAuthz.applications[0].clientId= extAuthz.applications[0].apiKeySecretKey=orders extAuthz.token=null extAuthz.timeoutMilliseconds=0].each do |invalid|
  render("consul", "--set", invalid, refused: true)
end
render("consul", "--set-string", "extAuthz.applications[0].requireToken=false", refused: true)
render("kuma", "--set", "extAuthz.applications[0].protection.clusterName=", refused: true)
render("istio", "--set", "openPolicyAgent.enabled=true", refused: true)
render("istio", "-f", opa, "--set", "openPolicyAgent.address=https://opa.example.com/v1/data", refused: true)
raise if env.key?("HODOR_MCP_ENABLED")
objects = render("istio", "--set", "mcp.enabled=true")
settings = resource(objects, "Deployment", "hodor-server").dig("spec", "template", "spec", "containers", 0, "env")
raise unless settings.include?({"name" => "HODOR_MCP_ENABLED", "value" => "true"})
binding_json = '[{"tenant_id":"8f222d13-6835-483f-9399-330820161114","client_id":"8c222d13-6835-483f-9399-330820161114","document_url":"https://agent.example/client.json"}]'
render("istio", "--set-json", "mcp.clientDocuments=#{binding_json}", refused: true)
render("istio", "--set", "mcp.enabled=true", "--set-json", "mcp.clientDocuments=#{binding_json.sub('https:', 'http:')}", refused: true)
objects = render("istio", "--set", "mcp.enabled=true", "--set-json", "mcp.clientDocuments=#{binding_json}")
settings = resource(objects, "Deployment", "hodor-server").dig("spec", "template", "spec", "containers", 0, "env")
raise unless JSON.parse(settings.find { |entry| entry["name"] == "HODOR_MCP_CLIENT_DOCUMENTS" }.fetch("value")) == JSON.parse(binding_json)
render("istio", "--set-string", "mcp.enabled=false", refused: true)
render("consul", "--set", "mcp.enabled=true", refused: true)
# Validate before installing, including misspellings that Helm would silently ignore.
%w[mesh.providre=istio mcp.enabeld=true server.replicas=-1 service.port=65536
   openPolicyAgent.revisionLagSeconds=-1 extAuthz.applications[0].requireTokens=true
   extAuthz.applications[0].routes[0].methods[0]=get].each do |invalid|
  render("istio", "--set", invalid, refused: true)
end
%w[1.27.0 1.32.0 1.35.0 1.37.0].each do |version|
  render("istio", "--kube-version", version, "--is-upgrade")
end
render("istio", "--kube-version", "1.26.9", refused: true)
puts "Mesh and policy chart checks passed"

issuer = "certManagerIssuer.enabled=true,certManagerIssuer.tenant=acme,certManagerIssuer.clientId=signer,certManagerIssuer.authentication.method=spiffe_jwt"
render("istio", "--set", issuer, refused: true)
objects = render("istio", "--set", issuer, "--set", "certManagerIssuer.authentication.jwtSvidSecretName=issuer-svid")
pod = resource(objects, "Deployment", "hodor-cert-manager-issuer").dig("spec", "template", "spec")
raise unless pod["volumes"].any? { |v| v.dig("secret", "secretName") == "issuer-svid" }
config = JSON.parse(resource(objects, "ConfigMap", "hodor-cert-manager-issuer").dig("data", "config.json"))
raise unless config["client"]["authentication"] == {"method" => "spiffe_jwt", "svid_file" => "/var/run/hodor-spiffe/svid"}
