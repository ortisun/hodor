// The copy of the screens of clients and applications in Brazilian Portuguese, spread into `pt-BR.ts`.

import type { enClients } from "./en-clients";

export const ptBRClients: typeof enClients = {
  changeSection: "Mudar",
  generalTitle: "Geral",
  signInTitle: "Entrada",
  signaturesTitle: "Assinaturas e objetos de requisição",
  backchannelLogoutTitle: "Logout por back-channel",
  backchannelAuthenticationTitle: "Autenticação por backchannel",
  tokenExchangeTitle: "Troca de tokens",
  claimMappersTitle: "Mapeadores de claims",
  registrationTitle: "O que o registro informou",
  notSet: "Não definido",
  secondsCount: (count: number) => (count === 1 ? "1 segundo" : `${count} segundos`),

  responseTypesLabel: "Tipos de resposta",
  browserAccessTokensLabel: "Marcar para tokens de acesso pelo navegador",
  browserAccessTokensHint:
    "Um cliente marcado pode receber um token de acesso pelo navegador, onde qualquer coisa que leia o histórico do navegador pode lê-lo. Ele é um achado da postura de segurança enquanto estiver marcado.",
  browserAccessTokensScopesLabel: "Escopos do token de acesso pelo navegador",
  browserAccessTokensScopesHint: "Separados por espaços: os escopos que ele pode levar além de openid, profile, email, address e phone.",
  browserAccessTokensTitle: "Tokens de acesso pelo navegador",
  browserAccessTokensMarked: (scopes: string) => (scopes === "" ? "Marcado" : `Marcado, com ${scopes}`),
  browserAccessTokensNotMarked: "Não marcado",
  requirePkceLabel: "Exige um desafio de código (PKCE)",
  subjectTypeLabel: "Tipo de identificador",
  subjectTypes: {
    public: "Público: o mesmo identificador para todo cliente",
    pairwise: "Por par: um identificador só do seu setor",
  } as Record<string, string>,
  sectorIdentifierUriLabel: "Endereço do identificador de setor",
  sectorIdentifierUriHint: "Um endereço HTTPS que responde a lista dos endereços de redirecionamento do cliente.",
  defaultMaxAgeLabel: "max_age padrão, em segundos",
  defaultAcrValuesLabel: "acr_values padrão",
  defaultAcrValuesHint: "Separados por espaços, na ordem pedida.",
  requireAuthTimeLabel: "Precisa de auth_time nos seus ID tokens",
  authTimeNeeded: "Sempre nos seus ID tokens",
  authTimeNotNeeded: "Só quando pedido",
  saveSignIn: "Salvar as configurações de entrada",
  notAWholeNumber: "Digite um número inteiro.",

  idTokenAlgorithmLabel: "ID tokens assinados com",
  userinfoAlgorithmLabel: "Respostas do UserInfo",
  plainJson: "JSON simples",
  authorizationAlgorithmLabel: "Respostas de autorização assinadas com",
  requestObjectAlgorithmLabel: "Objetos de requisição",
  anyOfItsKeys: "Assinados com qualquer uma das suas chaves",
  unsignedOnly: "Só sem assinatura",
  requestUrisLabel: "Endereços de objetos de requisição",
  requestUrisHint: "Um por linha, cada um um endereço HTTPS com caminho.",
  jwksUriLabel: "Endereço do conjunto de chaves",
  jwksUriHint:
    "Onde o próprio cliente publica suas chaves. Um cliente guarda suas chaves em um só lugar: remova antes as chaves adicionadas aqui.",
  saveSignatures: "Salvar as configurações de assinatura",

  backchannelLogoutUriLabel: "Endereço de logout por back-channel",
  backchannelLogoutUriHint: "Um endereço HTTPS. Deixe vazio para removê-lo.",
  backchannelLogoutSessionRequiredLabel: "Exige sid nos seus tokens de logout",
  sidRequired: "sid exigido",
  sidNotRequired: "sid não exigido",
  saveBackchannelLogout: "Salvar o logout por back-channel",

  accessTokenSecondsLabel: "Token de acesso, em segundos",
  idTokenSecondsLabel: "ID token, em segundos",
  refreshTokenSecondsLabel: "Refresh token no máximo, em segundos",
  refreshIdleSecondsLabel: "Refresh token sem uso, em segundos",
  consentSecondsLabel: "Consentimento, em segundos",
  consentLifetime: "Consentimento",
  saveTokenLifetimes: "Salvar as durações dos tokens",

  deliveryModeLabel: "Como recebe seus tokens",
  deliveryModes: { poll: "Consulta", ping: "Aviso", push: "Envio" } as Record<string, string>,
  deliveryModeHints: {
    poll: "O cliente pergunta ao endpoint de token.",
    ping: "O Hodor avisa o cliente quando a pessoa respondeu, e o cliente pergunta.",
    push: "O Hodor envia os próprios tokens.",
  } as Record<string, string>,
  notificationEndpointLabel: "Endpoint de notificação",
  notificationEndpointHint: "Um endereço HTTPS, para Aviso ou Envio.",
  backchannelSigningLabel: "Requisições assinadas com",
  anyOfItsKeysShort: "Qualquer uma das suas chaves",
  saveBackchannelAuthentication: "Salvar a autenticação por backchannel",

  exchangeRulesLabel: "Regras de troca",
  exchangeRulesHint:
    "Uma por linha, escrita <audiência do token> => <audiência>: um token cuja audiência é a primeira pode ser trocado por um da segunda.",
  exchangeRulesInvalid: "Escreva cada regra como <audiência do token> => <audiência>.",
  noExchangeRules: "Nenhuma regra de troca: ele não troca nada.",
  saveExchangeRules: "Salvar as regras de troca",

  applicationTypeLabel: "Tipo de aplicação",
  clientUriLabel: "Página inicial",
  logoUriLabel: "Logotipo",
  policyUriLabel: "Política de privacidade",
  tosUriLabel: "Termos de serviço",
  initiateLoginUriLabel: "Endereço de início de login",

  firstSecretLifetimeLabel: "Primeiro segredo vale, em dias",
  secretLifetimeHint: "De 1 a 730.",
  subjectValueChoice: "Um valor do certificado",
  subjectMemberLabel: "Campo do certificado",
  subjectMembers: {
    subject_dn: "Nome distinto",
    san_dns: "Nome DNS",
    san_uri: "URI",
    san_ip: "Endereço IP",
    san_email: "Endereço de email",
  } as Record<string, string>,
  subjectValueLabel: "Valor",
  subjectValueHint:
    "O único valor que o certificado do cliente traz, conferido com as autoridades de certificados de clientes do tenant.",
  principalOptionalHint:
    "Opcional. O identificador da conta de serviço ou do agente pelo qual o cliente age, copiado da página dele. Seus tokens passam a nomeá-lo.",

  newSecretLifetimeLabel: "Novo segredo vale, em dias",
  keepPreviousLabel: "Segredo anterior continua valendo, em dias",
  keepPreviousHint: "De 0 a 30. 0 o encerra na hora.",

  addClaimMapper: "Adicionar mapeador de claim",
  changeClaimMapperTitle: (claim: string) => `Mudar a claim ${claim}`,
  noClaimMappers: "Nenhum mapeador de claim: seus tokens levam só as claims que o Hodor define.",
  claimNameLabel: "Nome da claim",
  claimTargetsLabel: "Tokens em que vai",
  claimTargets: { id_token: "ID token", access_token: "Token de acesso", userinfo: "UserInfo" } as Record<string, string>,
  claimScopeLabel: "Só quando o token tiver o escopo",
  anyScope: "Quaisquer escopos que tiver",
  claimScopeShown: (scope: string) => `Só com o escopo ${scope}`,
  claimSourceLabel: "De onde vem o valor",
  claimSources: {
    attribute: "Um atributo da pessoa",
    custom_attribute: "Um atributo personalizado da pessoa",
    groups: "Os grupos da pessoa",
    group_member: "Se a pessoa está em um grupo",
    organization: "A organização da entrada",
    constant: "Uma constante",
  } as Record<string, string>,
  claimAttributeLabel: "Atributo",
  customAttributeLabel: "Nome do atributo personalizado",
  organizationAttributes: { id: "Seu identificador", name: "Seu nome" } as Record<string, string>,
  organizationAttributeLabel: "O que da organização",
  constantLabel: "Valor, em JSON",
  constantHint: 'Qualquer valor JSON menos null, como "ouro", 42 ou ["a", "b"].',
  constantNotJson: "Isto não é JSON, ou é null. Digite o valor em JSON.",
  saveClaimMapper: "Salvar o mapeador de claim",
  claimMapperSaved: (claim: string) => `Claim ${claim} salva.`,
  removeClaimMapper: "Remover mapeador de claim",
  removeClaimMapperTitle: (claim: string) => `Remover a claim ${claim}`,
  removeClaimMapperLead: "Os tokens emitidos a partir de agora não levam a claim.",
  claimMapperRemoved: (claim: string) => `Claim ${claim} removida.`,

  // Os tipos de detalhes de autorização que um cliente pode pedir, no seu formulário
  detailsTypesChoiceLabel: "Tipos de detalhes de autorização que pode pedir",
  detailsTypesChoiceHint: "Escolhidos entre os tipos do tenant, que são registrados na página de um servidor de recursos.",
  noDetailsTypesToChoose:
    "O tenant ainda não tem nenhum tipo de detalhes de autorização. Um tipo é registrado na página de um servidor de recursos.",
  detailsTypesNotRead:
    "Não foi possível ler os tipos de detalhes de autorização do tenant: os do cliente ficam como estão.",
  detailsTypeChoice: (name: string, resourceServer: string) => `${name} · ${resourceServer}`,
};

export const ptBRClientsInvalid: Record<string, string> = {
  "oauth.claim_mapper_name_invalid":
    "O nome da claim deve ter caracteres imprimíveis sem espaços, aspas duplas ou barras invertidas, até 128.",
  "oauth.claim_mapper_name_reserved": "O próprio Hodor define esta claim: escolha outro nome.",
  "oauth.claim_mapper_name_taken": "O cliente já tem um mapeador de claim com este nome.",
  "oauth.claim_mapper_targets_invalid": "Escolha pelo menos um token em que ela vai.",
  "oauth.claim_mapper_scope_not_allowed": "Escolha um escopo que o cliente pode pedir.",
  "oauth.claim_mapper_source_invalid": "A origem não está completa: escolha o que ela pede.",
  "oauth.claim_mapper_group_unknown": "Nenhum grupo deste tenant tem este identificador.",
  "oauth.claim_mapper_token_too_large": "Com esta claim, os tokens do cliente ficariam grandes demais.",
  "oauth.claim_mapper_not_found": "Este mapeador de claim não existe mais.",
  "oauth.claim_mappers_too_many": "Este cliente já tem o máximo de mapeadores de claim que pode ter.",
  "oauth.client_browser_access_tokens_invalid":
    "Só um cliente com o grant de código de autorização, cujos tokens não estão presos a um certificado nem a uma chave, pode ser marcado, e nunca para offline_access.",
  "oauth.client_response_types_invalid":
    "Escolha pelo menos um tipo de resposta; um que devolve token de acesso precisa da marca.",
  "oauth.client_exchange_rules_invalid":
    "Regras de troca são para o cliente de um agente com o grant de troca de tokens, cada audiência com até 255 caracteres.",
  "oauth.client_subject_type_invalid": "O tipo de identificador é público ou por par.",
  "oauth.client_sector_identifier_uri_invalid": "O endereço do identificador de setor deve ser HTTPS, com até 2000 caracteres.",
  "oauth.client_sector_identifier_uri_required":
    "Um cliente por par cujos endereços de redirecionamento nomeiam vários hosts precisa de um endereço de identificador de setor.",
  "oauth.client_sector_identifier_uri_mismatch":
    "A lista que o endereço do identificador de setor responde não traz todo endereço de redirecionamento do cliente.",
  "oauth.client_sector_identifier_uri_document_invalid":
    "O endereço do identificador de setor não respondeu uma lista JSON de endereços.",
  "oauth.client_sector_identifier_uri_unreachable": "O endereço do identificador de setor não respondeu.",
  "oauth.client_sector_identifier_uri_forbidden": "O endereço do identificador de setor leva a um lugar que o Hodor não pode chamar.",
  "oauth.client_sector_identifier_uri_unresolvable": "O nome do endereço do identificador de setor não leva a nenhum endereço.",
  "oauth.client_default_max_age_invalid": "O max_age padrão é um número inteiro de segundos, de no máximo um ano.",
  "oauth.client_default_acr_values_invalid": "Cada valor acr tem até 128 caracteres, sem espaços.",
  "oauth.client_id_token_algorithm_invalid": "Escolha ES256, RS256, PS256 ou EdDSA.",
  "oauth.client_userinfo_algorithm_invalid": "Escolha JSON simples, ES256, RS256, PS256 ou EdDSA.",
  "oauth.client_authorization_algorithm_invalid": "Escolha ES256, RS256, PS256 ou EdDSA.",
  "oauth.client_request_object_algorithm_invalid":
    "Escolha qualquer uma das suas chaves, ES256, RS256, PS256 ou só sem assinatura.",
  "oauth.client_request_uri_invalid": "Cada endereço de objeto de requisição é HTTPS, com caminho, de até 2000 caracteres.",
  "oauth.client_request_uri_forbidden": "Um endereço de objeto de requisição leva a um lugar que o Hodor não pode chamar.",
  "oauth.client_request_uri_unresolvable": "O nome de um endereço de objeto de requisição não leva a nenhum endereço.",
  "oauth.client_jwks_uri_invalid":
    "O endereço do conjunto de chaves deve ser HTTPS, de um cliente confidencial, com até 2000 caracteres.",
  "oauth.client_jwks_uri_with_keys": "O cliente guarda chaves aqui: remova-as antes de dar um endereço de conjunto de chaves.",
  "oauth.client_jwks_uri_forbidden": "O endereço do conjunto de chaves leva a um lugar que o Hodor não pode chamar.",
  "oauth.client_jwks_uri_unresolvable": "O nome do endereço do conjunto de chaves não leva a nenhum endereço.",
  "oauth.client_backchannel_logout_uri_invalid": "O endereço de logout por back-channel deve ser HTTPS, sem fragmento.",
  "oauth.client_backchannel_logout_uri_forbidden":
    "O endereço de logout por back-channel leva a um lugar que o Hodor não pode chamar.",
  "oauth.client_backchannel_logout_uri_unresolvable":
    "O nome do endereço de logout por back-channel não leva a nenhum endereço.",
  "oauth.client_backchannel_authentication_invalid":
    "Escolha como ele recebe seus tokens; um cliente de um perfil, ou de tokens presos, não pode usar Envio.",
  "oauth.client_backchannel_notification_endpoint_invalid": "Aviso e Envio precisam de um endpoint de notificação HTTPS.",
  "oauth.client_backchannel_notification_endpoint_forbidden":
    "O endpoint de notificação leva a um lugar que o Hodor não pode chamar.",
  "oauth.client_backchannel_notification_endpoint_unresolvable":
    "O nome do endpoint de notificação não leva a nenhum endereço.",
  "oauth.client_certificate_subject_invalid": "Escolha um campo do certificado e digite seu valor.",
  "oauth.client_secret_lifetime_invalid":
    "Um segredo vale de 1 a 730 dias, e o anterior continua valendo de 0 a 30.",
  "oauth.client_authorization_details_types_invalid":
    "Cada tipo deve ser um do tenant, no máximo 20, e um cliente que se registrou sozinho não pode receber nenhum.",
};
