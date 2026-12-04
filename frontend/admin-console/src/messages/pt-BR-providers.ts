// The copy of identity providers of every kind, of choosing members,
// owners and principals by name, and of rotating API keys and an
// endpoint's secret with an overlap, in Brazilian Portuguese, spread into `pt-BR.ts` (Issue-175).

import type { enProviders } from "./en-providers";

export const ptBRProviders: typeof enProviders = {
  providerKindNames: {
    openid_connect: "OpenID Connect",
    github: "GitHub",
    ldap: "Diretório",
    saml: "SAML",
  },
  providerKindHints: {
    openid_connect: "Um provedor que faz a entrada com OpenID Connect, como Google, Microsoft Entra ID ou Okta.",
    github: "O GitHub, ou um GitHub Enterprise Server, por meio de um aplicativo GitHub seu.",
    ldap: "O diretório da sua organização, acessado por LDAP: as pessoas digitam o nome de usuário e a senha na página do Hodor.",
    saml: "Um provedor de identidade que faz a entrada com SAML 2.0, como o Active Directory Federation Services.",
  },
  providerKindLabel: "Tipo de provedor",
  githubIssuerLabel: "Endereço do GitHub Enterprise Server",
  githubIssuerHint: "Deixe vazio para o github.com. Para um GitHub Enterprise Server, o endereço dele, como https://github.example.com.",
  githubClientIdHint: "O identificador de cliente do seu aplicativo GitHub.",
  githubScopesHint: "Separados por espaços: read:user user:email, a menos que você mude.",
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
  "credential.api_key_overlap_invalid": "Os dias em que a chave atual continua funcionando vão de 0 a 30.",
  "webhooks.overlap_invalid": "As horas em que o segredo atual continua assinando vão de 0 a 168.",
};
