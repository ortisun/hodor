// The copy of the routing rules and domains screens in Brazilian
// Portuguese, spread into `pt-BR.ts`.

import type { enRouting } from "./en-routing";

/** Items joined as a sentence lists them, the last with `last`. */
function joined(items: readonly string[], last: string): string {
  if (items.length <= 1) {
    return items.join("");
  }
  return `${items.slice(0, -1).join(", ")} ${last} ${items[items.length - 1] ?? ""}`;
}

export const ptBRRouting: typeof enRouting = {
  routingRules: "Regras de roteamento",
  routingRulesLead:
    "Quais provedores a página de entrada oferece, e se as pessoas podem usar as formas próprias do Hodor, pelo domínio do endereço, pela aplicação e pela rede. A primeira regra que corresponde decide: as regras de uma aplicação antes das do tenant, cada uma por prioridade.",
  addRoutingRule: "Adicionar uma regra",
  noRoutingRules: "Nenhuma regra de roteamento",
  noRoutingRulesHint: "Sem regras, a página de entrada oferece todos os provedores habilitados e as formas próprias do Hodor.",
  columnPriority: "Prioridade",
  columnDomains: "Domínios",
  columnNetworks: "Redes",
  columnProviders: "Provedores",
  columnOwnWays: "Formas próprias do Hodor",
  routingEverySignIn: "Toda entrada",
  routingAnyAddress: "Qualquer endereço",
  routingAnyNetwork: "Qualquer rede",
  routingNoProvider: "Nenhum",
  routesNothing: "não roteia nada",
  ownWaysAllowed: "Permitidas",
  ownWaysRefused: "Não permitidas",
  providerLeftOut: "desabilitado, deixado de fora",

  routingRuleTitle: "Regra de roteamento",
  routingMatchesTitle: "O que ela corresponde",
  routingChoosesTitle: "O que ela escolhe",
  priorityLabel: "Prioridade",
  routingApplicationLabel: "Aplicação",
  routingDomainsLabel: "Domínios",
  routingNetworksLabel: "Redes",
  routingProvidersLabel: "Provedores",
  ownWaysLabel: "Formas próprias do Hodor",
  domainNotClaimed: "Não reivindicado",
  changeRoutingRule: "Alterar a regra",
  changeRoutingRuleTitle: (rule) => `Alterar ${rule}`,
  removeRoutingRule: "Remover a regra",
  removeRoutingRuleTitle: (rule) => `Remover ${rule}`,
  removeRoutingRulePeople: "As pessoas que ela roteava",
  removeRoutingRulePeopleValue: "recebem a próxima regra que corresponde a elas, ou o padrão do tenant, na próxima entrada",
  routingRuleAdded: (rule) => `${rule} foi adicionada.`,
  routingRuleChanged: (rule) => `${rule} foi alterada.`,
  routingRuleRemoved: (rule) => `${rule} foi removida.`,
  routingRuleRefused: (detail) => `A regra foi recusada: ${detail}.`,
  routingSends: ({ domains, application, networks, providers }) => {
    const who = [
      domains.length > 0 ? `com endereço em ${joined(domains, "ou")}` : null,
      application !== null ? `que entram em ${application}` : null,
      networks.length > 0 ? `vindas de ${joined(networks, "ou")}` : null,
    ].filter((part): part is string => part !== null);
    const people =
      who.length === 0 ? "Todas as pessoas que entram" : `As pessoas ${who.join(", ")}${who.length > 1 ? "," : ""}`;
    return providers.length === 0
      ? `${people} não recebem nenhum provedor.`
      : `${people} são enviadas para ${joined(providers, "ou")}.`;
  },
  routingOwnWaysOff: "Elas não podem mais entrar com uma senha, uma passkey, ou um código ou um link por e-mail.",
  routingOwnWaysOn: "Elas também podem entrar com uma senha, uma passkey, ou um código ou um link por e-mail.",

  addRoutingRuleTitle: "Adicionar uma regra de roteamento",
  routingNameHint: "O que os administradores leem, como Pessoas da Example. De 1 a 64 caracteres.",
  priorityHint: "De 1 a 1000. A menor é tentada primeiro; entre prioridades iguais, a regra mais antiga.",
  routingApplicationHint:
    "Uma regra de uma aplicação vale só para as entradas dela, e é tentada antes das regras do tenant.",
  routingEverySignInOption: "Toda entrada do tenant",
  routingApplicationIdLabel: "Identificador da aplicação",
  routingApplicationIdHint: "Deixe vazio para toda entrada do tenant.",
  routingDomainsHint:
    "Um por linha, como example.com. Um endereço de um deles corresponde quando o tenant tem o domínio verificado. Deixe vazio para qualquer endereço.",
  routingNetworksHint: "Uma faixa por linha, em CIDR, como 203.0.113.0/24. Deixe vazio para qualquer rede.",
  routingProvidersHint: (providers) =>
    `Um alias por linha, na ordem em que a página de entrada os oferece. Os provedores do tenant: ${providers}.`,
  routingProvidersHintNone: "Um alias por linha, na ordem em que a página de entrada os oferece.",
  ownWaysSwitch: "Permitir as formas próprias do Hodor",
  ownWaysHint: "Uma senha, uma passkey, e um código ou um link por e-mail. O servidor recusa todas quando estão desligadas.",
  saveRoutingRule: "Salvar a regra",

  domains: "Domínios",
  domainsLead:
    "Os nomes de domínio que o tenant prova controlar com um registro TXT de DNS. Um domínio leva as pessoas ao provedor da organização delas só enquanto está verificado.",
  claimDomain: "Reivindicar um domínio",
  claimDomainTitle: "Reivindicar um domínio",
  claimDomainLead: "A página dele mostra então o registro a publicar no provedor de DNS do domínio.",
  domainNameHint: "Como example.com. Um domínio cobre só o próprio nome, não os subdomínios.",
  domainClaimed: (domain) => `${domain} foi reivindicado. Publique o registro dele e então verifique-o.`,
  noDomains: "Nenhum domínio",
  noDomainsHint: "Reivindique um domínio, publique o registro que a página dele mostra e então verifique-o.",
  columnLastCheck: "Última verificação",
  columnNextCheck: "Próxima verificação",
  domainStatuses: { unverified: "Não verificado", verified: "Verificado", failing: "Falhando" },
  checkOutcomes: {
    found: "O registro foi encontrado.",
    record_missing: "O nome não tem registro TXT.",
    record_mismatch: "O nome tem registros TXT, e nenhum contém o valor.",
    lookup_failed: "A consulta falhou: o DNS não respondeu em 10 segundos, ou respondeu com um erro.",
  },
  neverChecked: "Ainda não verificado",
  checkedAt: (when) => `Verificado em ${when}`,
  checkedOnlyWhenAsked: "Só quando alguém o verifica",

  domainTitle: "Domínio",
  domainStateLeads: {
    unverified: "Reivindicado e não comprovado: não roteia nada até o registro dele ser encontrado.",
    verified: "Verificado: as regras de roteamento que o nomeiam roteiam os endereços deste domínio.",
    failing:
      "O registro dele não é mais encontrado. Ele ainda roteia até 72 horas depois de começar a falhar, e então é perdido, a não ser que o registro seja encontrado de novo.",
  },
  domainRecordTitle: "O registro a publicar",
  recordLead: "Publique este registro TXT no provedor de DNS do domínio e então verifique o domínio.",
  recordTypeLabel: "Tipo",
  recordNameLabel: "Nome",
  recordValueLabel: "Valor",
  copyRecordName: "Copiar o nome",
  copyRecordValue: "Copiar o valor",
  domainStateTitle: "Estado",
  claimedAtLabel: "Reivindicado",
  verifiedAtLabel: "Verificado",
  lastCheckLabel: "Última verificação",
  recordFailingSinceLabel: "Registro não encontrado desde",
  lookupFailingSinceLabel: "Consultas falhando desde",
  lostAtLabel: "Perdeu a verificação",
  nextCheckLabel: "Próxima verificação",
  domainRulesTitle: "Regras de roteamento que o nomeiam",
  domainRulesNone: "Nenhuma regra de roteamento nomeia este domínio.",
  verifyDomain: "Verificar agora",
  domainVerified: (domain) => `${domain} está verificado.`,
  domainCheckFound: (domain, found) => `${domain}: ${found}`,
  releaseDomain: "Liberar o domínio",
  releaseDomainTitle: (domain) => `Liberar ${domain}`,
  releaseDomainRouting: "O roteamento nele",
  releaseDomainRoutingValue: "para na hora",
  releaseDomainOthers: "Outro tenant",
  releaseDomainOthersValue: "pode ter o nome dele",
  domainReleased: (domain) => `${domain} foi liberado.`,

  hostTitle: "O host do tenant",
  hostLead:
    "Um domínio verificado pode ser o host do tenant, onde cada endereço do tenant é respondido sem /tenants/ e o slug dele, e o emissor é o próprio host.",
  hostNone: "O tenant não tem host. Crie um na página de um domínio verificado.",
  hostsNotOffered: "Esta instalação não oferece hosts próprios aos tenants.",
  hostNameLabel: "Host",
  hostIssuerLabel: "Emissor",
  hostDiscoveryLabel: "Descoberta",
  hostTargetLabel: "Aponte para",
  hostTargetLead: (target) => `Dê ao host um registro CNAME cujo valor seja ${target}.`,
  copyIssuer: "Copiar o emissor",
  copyTarget: "Copiar o nome para onde apontar",
  hostMadeAtLabel: "Criado",
  hostBadge: "Host",
  domainIsHostLabel: "O host do tenant",
  domainIsHost: "Sim",
  domainIsNotHost: "Não",
  makeHost: "Torná-lo o host do tenant",
  makeHostTitle: (domain) => `Tornar ${domain} o host do tenant`,
  makeHostIssuer: "Um segundo emissor",
  makeHostIssuerValue: (issuer) => `${issuer}, ao lado do endereço da instalação`,
  makeHostKeys: "Chaves de segurança e passkeys",
  makeHostKeysValue: "as pessoas as registram de novo no host",
  makeHostReplaces: "O host atual",
  makeHostReplacesValue: (host) => `${host} para de responder na hora`,
  hostMade: (host) => `${host} é o host do tenant.`,
  removeHost: "Remover o host",
  removeHostTitle: (host) => `Remover o host ${host}`,
  removeHostIssuer: "O emissor dele",
  removeHostIssuerValue: "para de responder na hora",
  removeHostSessions: "Sessões e tokens feitos lá",
  removeHostSessionsValue: "não são mais aceitos",
  hostRemoved: (host) => `${host} não é mais o host do tenant.`,
};

/** Why the server refused a value of the routing rules and domains screens, by the code it answered. */
export const ptBRRoutingInvalid: Record<string, string> = {
  "federation.routing_rule_invalid":
    "A regra quebra uma regra das partes dela: um nome de 1 a 64 caracteres, uma prioridade de 1 a 1000, no máximo 20 domínios e 20 redes, no máximo 10 provedores do tenant, cada um uma vez, e um provedor ou as formas próprias do Hodor.",
  "federation.too_many_routing_rules": "O tenant tem 50 regras de roteamento, o máximo que pode ter. Remova uma antes.",
  "federation.routing_rule_not_found": "Esta regra de roteamento não existe mais.",
  "federation.routing_rule_modified_concurrently":
    "Outra pessoa alterou esta regra há pouco. Abra-a de novo para ver a alteração.",
  "tenant.domain_not_found": "O tenant não reivindica mais este domínio.",
  "tenant.domain_already_claimed": "O tenant já reivindicou este domínio.",
  "tenant.domain_taken": "Outro tenant tem este domínio verificado.",
  "tenant.too_many_domains": "O tenant tem 50 domínios, o máximo que pode ter. Libere um antes.",
  "tenant.domain_changed": "O domínio mudou enquanto era verificado ou liberado. Veja-o de novo.",
  "tenant.domain_name_invalid":
    "Este não é um nome de domínio que o Hodor aceita: pelo menos dois rótulos de letras, dígitos e hífens, no máximo 253 caracteres, um nome internacionalizado na forma xn--.",
  "tenant.hosts_not_offered": "Esta instalação não oferece hosts próprios aos tenants.",
  "tenant.host_domain_not_verified": "Um host só é criado num domínio verificado.",
  "tenant.host_reserved": "Este nome é da própria instalação e não pode ser o host de um tenant.",
  "tenant.host_not_found": "O tenant não tem host.",
  "tenant.host_changed": "O host mudou há pouco. Veja-o de novo.",
};
