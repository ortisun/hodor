// The copy of identity providers of every kind, of choosing members,
// owners and principals by name, and of rotating API keys and an
// endpoint's secret with an overlap, in Brazilian Portuguese, spread into `pt-BR.ts` (Issue-175).

import type { enProviders } from "./en-providers";

export const ptBRProviders: typeof enProviders = {
  providerKindNames: {
    openid_connect: "OpenID Connect",
    github: "GitHub",
    apple: "Apple",
    microsoft: "Microsoft",
    ldap: "Diretório",
    saml: "SAML",
    facebook: "Facebook",
    linkedin: "LinkedIn",
  },
  providerKindHints: {
    openid_connect: "Um provedor que faz a entrada com OpenID Connect, como Google, Microsoft Entra ID ou Okta.",
    github: "O GitHub, ou um GitHub Enterprise Server, por meio de um aplicativo GitHub seu.",
    apple: "Entrar com a Apple, por meio de um Services ID e de uma chave da sua conta de desenvolvedor da Apple.",
    microsoft:
      "Contas Microsoft de trabalho e escola das organizações que você escolher, ou de qualquer organização, e contas pessoais se você quiser.",
    ldap: "O diretório da sua organização, acessado por LDAP: as pessoas digitam o nome de usuário e a senha na página do Hodor.",
    saml: "Um provedor de identidade que faz a entrada com SAML 2.0, como o Active Directory Federation Services.",
    facebook:
      "O Login do Facebook, por meio de um aplicativo seu no Meta for Developers. Ele não cria ninguém: as pessoas vinculam o Facebook na página da conta e depois entram com ele.",
    linkedin: "Entrar com o LinkedIn usando OpenID Connect, por meio de um aplicativo seu no Developer Portal do LinkedIn.",
  },
  providerKindLabel: "Tipo de provedor",
  githubIssuerLabel: "Endereço do GitHub Enterprise Server",
  githubIssuerHint: "Deixe vazio para o github.com. Para um GitHub Enterprise Server, o endereço dele, como https://github.example.com.",
  githubClientIdHint: "O identificador de cliente do seu aplicativo GitHub.",
  githubScopesHint: "Separados por espaços: read:user user:email, a menos que você mude.",
  appleServicesIdLabel: "Services ID",
  appleServicesIdHint: "O identificador do Services ID que você criou na Apple, como com.example.signin. Ele é o identificador de cliente.",
  appleTeamIdLabel: "Identificador da equipe",
  appleTeamIdHint: "10 letras maiúsculas e dígitos, mostrados na sua conta de desenvolvedor da Apple.",
  appleKeyIdLabel: "Identificador da chave",
  appleKeyIdHint: "10 letras maiúsculas e dígitos, dados com a chave que a Apple criou para Entrar com a Apple.",
  appleKeyLabel: "Chave privada",
  appleKeyHint:
    "O arquivo .p8 que a Apple deixou você baixar uma vez. Ele é enviado uma vez, entregue ao provedor de chaves, e nunca mais mostrado, aqui ou em qualquer outro lugar.",
  appleKeySet: "Guardada pelo provedor de chaves, e nunca mostrada",
  appleScopesHint:
    "Separados por espaços: name email, a menos que você mude. A Apple só dá o nome na primeira vez que uma pessoa entra.",
  replaceAppleKey: "Substituir a chave",
  replaceAppleKeyTitle: (name) => `Substituir a chave com que ${name} assina na Apple`,
  replaceAppleKeyLead:
    "A chave e o identificador dela mudam juntos. As entradas por este provedor usam a chave nova na hora. A antiga deixa de ser usada.",
  newAppleKeyLabel: "Chave privada nova",
  appleKeyReplaced: "Chave substituída",
  microsoftClientIdHint: "O identificador de cliente do aplicativo, do registro dele no Microsoft Entra ID.",
  microsoftIssuerHint:
    "Deixe vazio para contas de trabalho e escola, https://login.microsoftonline.com/organizations/v2.0. https://login.microsoftonline.com/common/v2.0 deixa entrar também contas pessoais.",
  microsoftTenantsLabel: "Organizações que podem entrar",
  microsoftTenantsHint:
    "O identificador de tenant de cada organização na Microsoft, um por linha, de 1 a 100, como 72f988bf-86f1-41af-91ab-2d7cd011db47.",
  microsoftAnyTenantSwitch: "Deixar entrar qualquer organização",
  microsoftAnyTenant: "Qualquer organização",
  microsoftAnyTenantWarning:
    "Qualquer pessoa pode criar uma organização na Microsoft e entrar por este provedor. Os endereços que ele dá não são confiáveis, então tomá-los como verificados fica desligado.",
  facebookIssuerHint: "Deixe vazio: https://www.facebook.com.",
  facebookClientIdHint: "O App ID do seu aplicativo no Meta for Developers. O App Secret dele é o segredo do cliente.",
  facebookScopesHint: "Separados por espaços: public_profile email, a menos que você mude.",
  facebookCreatesNobody:
    "O Facebook não diz se verificou um endereço, então este provedor não cria ninguém e não confia em nenhum endereço. As pessoas vinculam o Facebook na página da conta.",
  linkedinIssuerHint: "Deixe vazio: https://www.linkedin.com/oauth.",
  linkedinClientIdHint: "O Client ID do seu aplicativo no Developer Portal do LinkedIn. O Primary Client Secret dele é o segredo do cliente.",
  linkedinTrustsNoAddress: "Qualquer pessoa cadastra qualquer endereço no LinkedIn: só a palavra do próprio LinkedIn garante um.",
  directoryAddressLabel: "Endereço do diretório",
  directoryAddressHint:
    "ldaps://host ou ldaps://host:porta, nada depois do host. O host e a porta precisam estar na lista de diretórios da instalação.",
  directoryBindLabel: "Nome com que o Hodor se conecta",
  directoryBindHint: "O nome distinto com que o Hodor busca, como cn=hodor,ou=services,dc=example,dc=com.",
  directoryPasswordLabel: "Senha desse nome",
  directoryPasswordHint: "Guardada cifrada, enviada uma vez, e nunca mais mostrada, aqui ou em qualquer outro lugar.",
  directoryBaseHint: "Onde as pessoas são procuradas, como ou=people,dc=example,dc=com.",
  directoryFilterHint:
    "Como uma pessoa é encontrada, com {identifier} uma vez onde entra o que ela digita: (uid={identifier}), ou (sAMAccountName={identifier}) no Active Directory.",
  subjectAttributeLabel: "Atributo que nunca muda para uma pessoa",
  subjectAttributeHint: "entryUUID, a menos que você mude; objectGUID no Active Directory.",
  emailAttributeLabel: "Atributo do endereço de email",
  nameAttributeLabel: "Atributo do nome",
  directoryEmailAttributeHint: "mail, a menos que você mude.",
  directoryNameAttributeHint: "cn, a menos que você mude.",
  samlIssuerLabel: "Identificador de entidade do provedor de identidade",
  samlIssuerHint: "Como os metadados dele o dão, como http://www.okta.com/exk1abc. Comparado exatamente com cada resposta.",
  singleSignOnLabel: "Endereço de entrada única",
  singleSignOnHint:
    "Para onde as pessoas são enviadas para entrar: o serviço de entrada única do provedor de identidade para o vínculo de redirecionamento, por HTTPS.",
  samlCertificateLabel: "Certificado de assinatura",
  samlCertificateHint:
    "O certificado de assinatura do provedor de identidade em PEM, dos metadados dele. As respostas são verificadas só com a chave dele.",
  samlNewCertificateHint: "Cole um certificado novo quando o provedor de identidade trocar as chaves; deixe como está nos outros casos.",
  samlEmailAttributeHint: "email, a menos que você mude.",
  samlNameAttributeHint: "name, a menos que você mude.",
  metadataAddress: "Metadados do Hodor",
  metadataAddressHint:
    "Dê este endereço ao provedor de identidade: ele traz o identificador de entidade do Hodor e para onde as respostas são enviadas.",
  trustsEmailSwitch: "Tomar todo endereço que ele dá como verificado",
  trustsEmailHint:
    "Só para um provedor cujos endereços a sua organização dá e retira, como o próprio Entra ID ou diretório. Nunca para um provedor em que as pessoas digitam o endereço que quiserem.",
  trustsEmailWarning: (name) =>
    `Qualquer pessoa a quem ${name} der um endereço pode ganhar uma conta nova com esse endereço, verificado, sem provar que o tem.`,
  claimAttributesTitle: "Declarações padrão de uma pessoa nova",
  claimAttributesHint: "Para cada declaração que o provedor deve dar a uma pessoa que ele cria, o atributo que a traz.",
  customAttributesTitle: "Atributos personalizados de uma pessoa nova",
  customAttributesHint:
    "Para cada atributo personalizado do tenant que o provedor deve dar a uma pessoa que ele cria, a declaração ou o atributo que o traz.",
  pairClaim: (row) => `Declaração ${row}`,
  pairCustomAttribute: (row) => `Atributo personalizado ${row}`,
  pairFrom: (row) => `Do atributo do provedor ${row}`,
  addPair: "Adicionar um",
  removePair: (row) => `Remover a linha ${row}`,
  noPairs: "Nenhum.",
  directoryPasswordSet: "Definida, e nunca mostrada",
  replaceDirectoryPassword: "Substituir a senha",
  replaceDirectoryPasswordTitle: (name) => `Substituir a senha com que o Hodor se conecta a ${name}`,
  replaceDirectoryPasswordLead: "As buscas no diretório passam a usar a senha nova na hora. A antiga deixa de ser usada.",
  newDirectoryPasswordLabel: "Senha nova",
  directoryPasswordReplaced: "Senha substituída",

  automaticLinkingTitle: "Domínios de vinculação automática",
  automaticLinkingLabel: "Domínios que ele vincula sozinho",
  automaticLinkingHint:
    "Um por linha, no máximo 20. Nomear um domínio é a declaração deste tenant de que o provedor é a autoridade sobre os endereços dele: uma pessoa que entra com um endereço do domínio é vinculada à conta existente desse endereço sem provar a conta.",
  automaticLinkingAbsent: {
    facebook:
      "Qualquer pessoa registra qualquer endereço no Facebook, então ele não vincula nenhuma conta sozinho: as pessoas o vinculam na página da conta.",
    linkedin:
      "Qualquer pessoa registra qualquer endereço no LinkedIn, então ele não vincula nenhuma conta sozinho: as pessoas o vinculam na página da conta.",
    microsoft_any:
      "Qualquer organização na Microsoft dá às pessoas dela qualquer endereço, então um provedor que deixa entrar qualquer organização não vincula nenhuma conta sozinho.",
  },
  noAutomaticLinking: "Nenhum: uma conta existente só é vinculada depois que o dono a prova.",
  linksNothingYet: "Ainda não vincula nada",
  linksNothingYetHint: "Um domínio só vincula enquanto este tenant o tem verificado, em Domínios.",
  precedenceTitle: "Manter as pessoas atualizadas",
  precedenceLead: "Para cada campo que o provedor dá, se uma entrada posterior por ele muda o valor da pessoa.",
  precedenceNames: {
    once: "Uma vez",
    person: "A pessoa vence",
    provider: "O provedor vence",
  },
  precedenceHint:
    "Uma vez: definido na primeira entrada, e nunca mais. A pessoa vence: definido numa entrada posterior só quando a pessoa não tem valor. O provedor vence: substituído a cada entrada pelo que o provedor dá, e removido quando ele não dá nenhum.",
  precedenceReplacesTheirs: "As pessoas mudam este campo elas mesmas: o provedor substitui a mudança delas na próxima entrada.",
  precedenceAppleAbsent:
    "A Apple dá o nome só na primeira vez que uma pessoa entra, então uma entrada posterior por ela não mantém nada atualizado.",
  precedenceName: "Nome",
  precedenceCustomAttribute: (name) => `Atributo personalizado ${name}`,
  groupMappingsTitle: "Grupos vindos do provedor",
  groupMappingsHint:
    "Quem o provedor diz que tem o valor ganha o grupo, e tudo o que é dado ao grupo: os papéis, os acessos e o que ele põe nos tokens. O valor é comparado exatamente. No máximo 50.",
  groupMappingsAbsent: {
    github: "Todo campo que o GitHub dá é digitado pela pessoa, então ele não dá nenhum grupo.",
    facebook: "Todo campo que o Facebook dá é digitado pela pessoa, então ele não dá nenhum grupo.",
    linkedin: "Todo campo que o LinkedIn dá é digitado pela pessoa, então ele não dá nenhum grupo.",
    apple: "Todo campo que a Apple dá é digitado pela pessoa, então ela não dá nenhum grupo.",
    microsoft_any:
      "Qualquer organização na Microsoft dá às pessoas dela qualquer valor, então um provedor que deixa entrar qualquer organização não dá nenhum grupo.",
  },
  groupMappingsReadOnly: "Mudar estes precisa da permissão de mudar grupos.",
  mappingClaimLabel: (row) => `Declaração ou atributo do mapeamento ${row}`,
  mappingValueLabel: (row) => `Valor exato do mapeamento ${row}`,
  mappingGroupLabel: (row) => `Grupo do mapeamento ${row}`,
  removeMapping: (row) => `Remover o mapeamento ${row}`,
  addMapping: "Adicionar um mapeamento",
  mappingGives: "dá",
  onDisableTitle: "Quando o provedor é desativado",
  disablePolicyLabel: "O que acontece com as pessoas vinculadas a ele",
  disablePolicyNames: {
    keep: "Manter as sessões delas",
    end_sessions: "Encerrar as sessões delas",
    unlink: "Desvinculá-las",
  },
  disablePolicyHints: {
    keep: "As pessoas vinculadas a ele continuam conectadas, e mantêm os vínculos com ele e os grupos que ele deu.",
    end_sessions:
      "Toda sessão de cada pessoa vinculada a ele termina, seja qual for a forma de entrada, e os tokens dos aplicativos delas são revogados. Os vínculos ficam: reativado, ele volta a fazê-las entrar.",
    unlink:
      "As sessões delas terminam como acima, e os vínculos com ele são removidos com os grupos que ele deu. Quem não tinha outra forma de entrar define uma senha pela recuperação.",
  },
  disableConsequenceSessions: "Sessões das pessoas vinculadas a ele",
  disableSessionsValues: { keep: "Mantidas", end_sessions: "Encerradas", unlink: "Encerradas" },
  disableConsequenceLinks: "Os vínculos com ele e os grupos que ele deu",
  disableLinksValues: { keep: "Mantidos", end_sessions: "Mantidos", unlink: "Removidos" },
  disableEndsYours: "Se a sua própria conta estiver vinculada a este provedor, a sua sessão do console também termina.",
  policyRunBanner: (policy, since, people) =>
    `${policy}, desde ${since}: ${people === 1 ? "1 pessoa alcançada" : `${people} pessoas alcançadas`} até agora.`,
  policyRunHint: "Atualizado a cada dez segundos.",
  precedenceRefused: (field) =>
    `A precedência de ${field} foi recusada: o provedor não dá este campo, ou a escolha não é uma das três.`,
  groupMappingRefused: (place) =>
    `O mapeamento ${place} foi recusado: a declaração ou o valor quebra a regra, o grupo não é deste tenant, o provedor não pode dar grupos, ou o mapeamento foi dado duas vezes.`,

  memberChoiceLabel: "Pessoa",
  groupMemberChoiceLabel: "Grupo",
  ownerChoiceLabel: "Adicionar um responsável",
  ownersChosen: "Responsáveis",
  noOwnersChosen: "Nenhum responsável ainda: escolha pelo menos um.",
  removeOwner: (name) => `Remover ${name}`,
  principalUserLabel: "Pessoa",
  principalGroupLabel: "Grupo",

  rotateKeepPreviousLabel: "Dias em que a chave atual continua funcionando",
  rotateKeepPreviousHint: "De 0 a 30.",
  rotateApiKeyKeptFor: (days) =>
    days === 0 ? "Para de funcionar na hora" : days === 1 ? "Continua funcionando por um dia" : `Continua funcionando por ${days} dias`,
  rotateOverlapLabel: "Horas em que o segredo atual continua assinando",
  rotateOverlapHint: "De 0 a 168.",
  rotateEndpointSignsFor: (hours) =>
    hours === 0
      ? "Para de assinar na hora; um receptor que ainda verifica com ele recusa toda entrega"
      : `Assina por mais ${hours === 1 ? "uma hora" : `${hours} horas`}; depois, um receptor que verifica com ele recusa toda entrega`,
};

export const ptBRProvidersInvalid: Record<string, string> = {
  "federation.directory_not_allowed":
    "O host e a porta deste diretório não estão na lista de diretórios da instalação. Quem opera a instalação os adiciona a HODOR_DIRECTORY_HOSTS.",
  "federation.directory_invalid": "Uma configuração do diretório quebra a regra dela.",
  "federation.saml_invalid": "As configurações do provedor de identidade não podem ser usadas.",
  "federation.custom_attributes_invalid":
    "Os atributos personalizados quebram as regras deles: no máximo 50, cada atributo do tenant nomeado uma vez, cada um de um nome do provedor.",
  "federation.kind_invalid": "Escolha um dos tipos de provedor.",
  "federation.apple_invalid": "O identificador da equipe e o identificador da chave da Apple têm cada um 10 letras maiúsculas e dígitos.",
  "federation.microsoft_invalid":
    "As organizações quebram a regra delas: de 1 a 100 identificadores de tenant ou qualquer organização, nunca os dois; qualquer organização nunca com endereços tomados como verificados; e o emissor de organizações nunca com o tenant de contas pessoais.",
  "federation.facebook_invalid":
    "Um provedor do Facebook não cria ninguém nem confia em nenhum endereço, e cada atributo personalizado dele nomeia um campo da interface Graph do Facebook.",
  "federation.linkedin_invalid": "Um provedor do LinkedIn não confia em nenhum endereço que o LinkedIn não garanta.",
  "federation.automatic_linking_invalid":
    "Os domínios quebram a regra deles: no máximo 20 nomes de domínio, cada um uma vez, e nenhum para um provedor Microsoft que deixa entrar qualquer organização.",
  "federation.precedence_invalid":
    "A precedência quebra a regra dela: cada campo um que o provedor dá, cada um Uma vez, A pessoa vence ou O provedor vence.",
  "federation.group_mappings_invalid":
    "Os mapeamentos de grupos quebram as regras deles: no máximo 50, cada um com um nome de declaração, um valor de 1 a 1024 caracteres e um grupo deste tenant, cada um uma vez.",
  "federation.disable_policy_invalid": "Escolha uma das três: manter as sessões delas, encerrá-las ou desvinculá-las.",
  "credential.api_key_overlap_invalid": "Os dias em que a chave atual continua funcionando vão de 0 a 30.",
  "webhooks.overlap_invalid": "As horas em que o segredo atual continua assinando vão de 0 a 168.",
};
