// Tudo o que as páginas dizem, em português do Brasil. As mesmas mensagens de `en.ts`.

import type { Messages } from "./en";

export const ptBR: Messages = {
  locale: "pt-BR",
  organization: "Organização",
  loading: "Um momento…",
  working: "Processando…",

  signInTitle: "Entrar",
  identifierLabel: "Endereço de email ou nome de usuário",
  passwordLabel: "Senha",
  showPassword: "Mostrar a senha",
  continue: "Continuar",
  signIn: "Entrar",
  signingInAs: (identifier) => `Entrando como ${identifier}`,
  useAnotherIdentifier: "Usar outro endereço",
  totpLabel: "Código do seu aplicativo autenticador",
  totpHint: "Seis dígitos. Eles mudam a cada trinta segundos.",
  useRecoveryCode: "Usar um código de recuperação",
  recoveryCodeLabel: "Código de recuperação",
  recoveryCodeHint: "Um dos códigos que você anotou ou imprimiu. Cada um funciona uma vez.",
  useAuthenticatorApplication: "Usar o código do aplicativo",
  useSecurityKeyInstead: "Usar a chave de segurança",
  forgotPassword: "Esqueceu a senha?",
  noAccountYet: "Ainda não tem conta?",
  register: "Criar conta",
  rejected: "Não deu certo. Confira o que você digitou e tente de novo.",
  attemptsLeft: (count) =>
    count === 1 ? "Resta mais uma tentativa." : `Restam mais ${count} tentativas.`,
  signInEnded: "Esta entrada foi encerrada.",
  startAgain: "Começar de novo",
  signInExpired: "A entrada demorou demais e foi reiniciada.",
  unknownStep: "Esta página não consegue continuar esta entrada.",
  securityKeyLead: "Use sua chave de segurança, ou a que vem neste dispositivo, para terminar de entrar.",
  useSecurityKey: "Usar a chave de segurança",
  securityKeyNoAnswer: "A chave de segurança não respondeu. Tente de novo.",
  securityKeyUnavailable: "Este navegador não consegue usar chaves de segurança. Entre por outro navegador.",
  choiceLead: "Escolha como terminar de entrar.",
  choiceSecurityKey: "Usar a chave de segurança",
  choiceApplicationCode: "Usar o código do aplicativo",
  choiceTokenCode: "Usar um código do seu token",
  choiceTextMessage: "Receber um código por SMS",
  choiceOther: (kind) => `Usar ${kind}`,
  signInWithPasskey: "Entrar com uma chave de acesso",
  passkeyNoAnswer: "A chave de acesso não respondeu. Tente de novo, ou digite seu e-mail ou nome de usuário.",
  emailMeACode: "Enviar um código por e-mail",
  emailMeALink: "Enviar um link por e-mail",
  typeAddressFirst: "Digite seu e-mail primeiro.",
  emailCodeSent: (email: string) => `Se ${email} tiver uma conta aqui, enviamos um código para ele.`,
  emailCodeLabel: "Código da mensagem",
  emailCodeHint: "Seis dígitos. O código funciona uma única vez, por dez minutos.",
  emailLinkSent: (email: string) =>
    `Se ${email} tiver uma conta aqui, enviamos um link para ele. Abra-o neste navegador em até dez minutos.`,
  sendAnotherCode: "Enviar outro código",
  sendAnotherLink: "Enviar outro link",
  signInLinkTitle: "Entrando",
  signInLinkElsewhere:
    "Este link só funciona no navegador em que foi pedido, por dez minutos. Abra-o lá, ou entre por aqui.",
  signInLinkRefused: "Esse link não funcionou. Ele pode já ter sido usado, ou ter expirado.",
  sessionLimitReached: "Você atingiu o limite de sessões. Saia em outro dispositivo ou fale com o administrador.",
  methodNotOffered: "Esta forma de entrar não é oferecida aqui.",
  enrollLead:
    "Sua organização exige um segundo fator, e você ainda não tem nenhum. Configure um para terminar de entrar. Ele será pedido em todas as próximas entradas.",
  enrollKeysLead: "Ou use uma chave de segurança, ou uma chave de acesso guardada neste dispositivo ou no seu celular.",
  confirmAndSignIn: "Confirmar e entrar",
  chooseAnotherWay: "Escolher outra forma",
  nothingToSetUp: "Este navegador não consegue configurar um segundo fator aqui. Entre por outro navegador.",
  enrollmentNotNeeded: "Agora você tem um segundo fator. Entre de novo para usá-lo.",

  registrationClosedTitle: "Cadastro fechado",
  registrationClosedLead: "Esta organização cria as suas próprias contas. Um administrador pode convidar você.",
  registerTitle: "Criar uma conta",
  registerLead: "Informe seu endereço de email. Uma mensagem vai levar um link para você terminar.",
  emailLabel: "Endereço de email",
  sendLink: "Enviar o link",
  alreadyRegistered: "Já tem uma conta?",
  registerForApplication:
    "Um aplicativo trouxe você aqui. Depois de escolher sua senha e entrar, você volta para ele.",
  checkMailboxTitle: "Confira sua caixa de entrada",
  checkMailbox: (email) =>
    `Se ${email} puder ser usado, uma mensagem está a caminho. Siga o link da mensagem para continuar.`,
  checkMailboxHint: "Nenhuma mensagem depois de alguns minutos? Olhe na pasta de mensagens indesejadas ou peça de novo.",
  askAgain: "Pedir de novo",

  completeRegistrationTitle: "Escolha sua senha",
  displayNameLabel: "Seu nome",
  optional: "opcional",
  newPasswordLabel: "Nova senha",
  newPasswordHint: "Use 12 caracteres ou mais. Uma frase de várias palavras funciona bem.",
  createAccount: "Criar a conta",
  linkInvalidTitle: "Este link não pode ser usado",
  linkInvalid: "O link já foi usado ou expirou.",
  acceptInvitationTitle: (organization: string) => `Entrar em ${organization}`,
  invitationFor: (email: string) => `Este convite foi enviado para ${email}.`,
  invitationNewAccount: "Escolha uma senha para criar sua conta e entrar.",
  createAccountAndJoin: "Criar a conta e entrar",
  join: "Entrar",
  invitationSignIn: (email: string) => `Entre como ${email} e depois abra de novo o link da mensagem.`,
  invitationOtherAccount: (email: string) =>
    `Você entrou com outra conta. Saia, entre como ${email} e depois abra de novo o link da mensagem.`,
  invitationHasAccount: "Entre para aceitar: este endereço já tem uma conta.",
  askForNewRegistrationLink: "Pedir um novo link para criar a conta",
  askForNewRecoveryLink: "Pedir um novo link",

  recoverTitle: "Recuperar sua senha",
  recoverLead: "Informe o endereço de email da sua conta. Uma mensagem vai levar um link para você escolher uma nova senha.",
  backToSignIn: "Voltar para a entrada",

  resetPasswordTitle: "Escolha uma nova senha",
  changePassword: "Trocar a senha",

  accountTitle: "Você entrou",
  signedInSince: (moment) => `Conectado desde ${moment}.`,
  signOut: "Sair",
  givenConsentsTitle: "Aplicativos que você deixou entrar",
  givenConsentsNone: "Você não deixou nenhum aplicativo entrar na sua conta.",
  givenConsent: (application: string, until: string) => `${application}, até ${until}`,
  withdrawConsent: (application: string) => `Retirar ${application}`,
  signInAt: (application: string) => `Entrar em ${application}`,
  consentWithdrawn: (application: string) =>
    `${application} não tem mais acesso. Ele vai pedir de novo se precisar.`,
  backchannelRequestsTitle: "Entradas esperando por você",
  backchannelRequest: (application: string, until: string) =>
    `${application} pede que você entre nele. Você pode responder até ${until}.`,
  backchannelBindingMessage: "Ele mostra esta mensagem:",
  backchannelApprove: (application: string) => `Aprovar ${application}`,
  backchannelDeny: (application: string) => `Recusar ${application}`,
  backchannelApproved: (application: string) => `Você aprovou ${application}. Pode voltar para ele.`,
  backchannelDenied: (application: string) => `Você recusou ${application}.`,
  backchannelUnreachable:
    "Este pedido precisa de uma entrada mais forte do que a sua conta consegue fazer. Adicione um segundo fator na página de segurança, ou recuse.",
  backchannelGone: "Este pedido já foi respondido ou expirou.",

  consentTitle: (application: string) => `${application} quer acessar a sua conta`,
  consentForOrganization: (organization: string) => `Para ${organization}`,
  consentLead: "Se você permitir, ele vai poder:",
  consentOffline: "Manter este acesso quando você não estiver usando",
  consentScopeOpenid: "Saber quem você é",
  consentScopeProfile: "Ver o seu nome, o seu nome de usuário e os outros dados do seu perfil",
  consentScopeEmail: "Ver o seu endereço de email",
  consentScopeAddress: "Ver o seu endereço postal",
  consentScopePhone: "Ver o seu número de telefone",
  consentScopeGroups: "Ver os grupos de que você faz parte",
  consentScopeOfResource: (description: string, resourceServer: string) =>
    resourceServer === "" ? description : `${description} (${resourceServer})`,
  consentAllow: "Permitir",
  consentDeny: "Negar",
  detailServer: (resourceServer: string) => `Acesso a ${resourceServer}`,
  detailNotGiven: "não informado",
  detailSent: "O que o aplicativo enviou",
  consentSelfNamed:
    "Este aplicativo escolheu sozinho este nome e esta imagem. Ninguém aqui verificou quem o mantém.",
  consentHomePage: "A página do aplicativo",
  consentPrivacyPolicy: "A política de privacidade do aplicativo",
  consentTerms: "Os termos de uso do aplicativo",
  opensInNewTab: "(abre em uma nova aba)",
  consentNothingTitle: "Nada para responder",
  consentNothing: "Nenhum aplicativo está esperando a sua resposta neste navegador.",
  goToAccount: "Ir para a sua conta",

  signOutTitle: "Sair?",
  signOutQuestion: (tenant) => `Uma aplicação pediu para você sair de ${tenant}. Sair aqui também?`,
  staySignedIn: "Continuar conectado",
  signedOutTitle: "Saindo",
  signedOutTelling: "Avisando os aplicativos que você usou de que a sua sessão aqui terminou. Isso leva no máximo alguns segundos.",
  signedOutFrameTitle: "Avisando um aplicativo de que você saiu",
  securityLink: "Senha, segundos fatores e códigos de recuperação",
  profileLink: "Seu nome, endereços e telefone",
  profileTitle: "Seus dados",
  profileLead:
    "Os aplicativos que você deixou entrar podem ler estes dados quando você permitir. Nada aqui é obrigatório; deixe de fora o que preferir não informar.",
  profileNamesHeading: "Nomes",
  profileAboutHeading: "Sobre você",
  profilePagesHeading: "Páginas e foto",
  profilePhoneHeading: "Telefone",
  profileAddressHeading: "Endereço postal",
  claimLabel: (field: string): string => {
    switch (field) {
      case "given_name":
        return "Nome";
      case "middle_name":
        return "Nome do meio";
      case "family_name":
        return "Sobrenome";
      case "nickname":
        return "Apelido";
      case "gender":
        return "Gênero";
      case "birthdate":
        return "Data de nascimento";
      case "zoneinfo":
        return "Fuso horário";
      case "profile":
        return "Sua página em outro lugar";
      case "picture":
        return "Endereço da sua foto";
      case "website":
        return "Site";
      case "phone_number":
        return "Número de telefone";
      case "address.formatted":
        return "O endereço inteiro, como numa carta";
      case "address.street_address":
        return "Rua e número";
      case "address.locality":
        return "Cidade";
      case "address.region":
        return "Estado";
      case "address.postal_code":
        return "CEP";
      case "address.country":
        return "País";
      default:
        return field;
    }
  },
  claimHint: (field: string): string | null => {
    switch (field) {
      case "birthdate":
        return "Escrita AAAA-MM-DD, como 1990-04-12, ou só o ano.";
      case "zoneinfo":
        return "Como o banco de dados de fusos horários o nomeia, como America/Sao_Paulo.";
      case "profile":
      case "picture":
      case "website":
        return "Um endereço inteiro, começando com https://.";
      case "phone_number":
        return "Com + e o código do país, como +55 11 91234 5678.";
      default:
        return null;
    }
  },
  claimInvalid: (label: string) => `${label}: não está escrito de um jeito que possa ser guardado.`,
  attributesLink: "O que sua organização guarda sobre você",
  attributesTitle: "Seus registros na organização",
  attributesLead:
    "O que sua organização guarda sobre você além do seu perfil. Você pode mudar alguns; os outros ficam com a sua organização.",
  attributesNone: "Sua organização não guarda mais nada sobre você.",
  attributeKeptByOrganization: "Quem cuida disto é a sua organização.",
  attributeNotSet: "Não informado",
  attributeRequired: "Obrigatório.",
  attributeOneOf: (values: string) => `Um destes: ${values}.`,
  attributeAtMost: (characters: number) => `No máximo ${characters} caracteres.`,
  attributeBetween: (minimum: string, maximum: string) => `Um número inteiro de ${minimum} a ${maximum}.`,
  attributeWholeNumber: "Um número inteiro.",
  attributeYes: "Sim",
  attributeNo: "Não",
  attributeInvalid: (label: string) => `${label}: isto não pode ser guardado.`,
  attributeMissing: (label: string) => `${label}: isto é obrigatório.`,
  attributesSave: "Salvar",
  attributesSaved: "Seus registros foram salvos.",
  phoneVerified: "Sua organização confirmou este número.",
  phoneNotVerified: "Ninguém confirmou este número ainda.",
  profileSave: "Salvar",
  profileSaved: "Seus dados foram salvos.",
  securityTitle: "Senha e segundos fatores",
  backToAccount: "Voltar para a sua conta",
  signInAgainLead: "Para mudar isto, entre de novo antes. As mudanças ficam liberadas por cinco minutos depois que você entra.",
  signInAgain: "Entrar de novo",
  applicationHeading: "Aplicativo autenticador",
  applicationInUse: "Um aplicativo autenticador está configurado.",
  applicationNotInUse: "Nenhum aplicativo autenticador está configurado.",
  setUpApplication: "Configurar um aplicativo autenticador",
  replaceApplication: "Configurar um novo no lugar dele",
  removeApplication: "Remover o aplicativo autenticador",
  setUpLead: "Leia este código com o seu aplicativo autenticador, ou digite nele a chave abaixo. Depois digite o código que ele mostra.",
  qrLabel: "Código QR para ler com o seu aplicativo autenticador",
  secretLabel: "Chave para digitar à mão",
  confirmApplication: "Confirmar",
  cancel: "Cancelar",
  keysHeading: "Chaves de segurança e chaves de acesso",
  noKeys: "Nenhuma chave de segurança ou chave de acesso foi adicionada.",
  keyKindPasskey: "Chave de acesso",
  keyKindSecurityKey: "Chave de segurança",
  keyAdded: (moment) => `Adicionada em ${moment}.`,
  keyLastUsed: (moment) => `Usada pela última vez em ${moment}.`,
  keyNeverUsed: "Ainda não usada.",
  keyNameLabel: "Nome da chave",
  keyNameHint: "Para você distinguir as suas chaves.",
  defaultKeyName: "Chave de segurança",
  defaultPasskeyName: "Chave de acesso",
  addSecurityKey: "Adicionar uma chave de segurança",
  addPasskey: "Adicionar uma chave de acesso",
  keyNoAnswer: "A chave não respondeu, ou já foi adicionada. Tente de novo.",
  renameKey: (name) => `Renomear ${name}`,
  removeKey: (name) => `Remover ${name}`,
  save: "Salvar",
  recoveryHeading: "Códigos de recuperação",
  recoveryRemaining: (count) =>
    count === 1 ? "Resta um código não usado." : `Restam ${count} códigos não usados.`,
  recoveryNone: "Você não tem códigos de recuperação. Eles vêm com o seu primeiro segundo fator.",
  generateCodes: "Gerar novos códigos",
  generateCodesLead: "Os códigos que você tem agora deixam de funcionar.",
  codesTitle: "Seus códigos de recuperação",
  codesLead:
    "Anote ou imprima, e guarde em um lugar seguro. Cada um funciona uma vez, no lugar do seu segundo fator. Eles não são mostrados de novo.",
  codesKept: "Já guardei",
  removeTitle: (what) => `Remover ${what}?`,
  removeLead: "Você não vai mais poder usar para entrar.",
  removeLastLead: "É o seu último segundo fator: os seus códigos de recuperação vão junto.",
  keepIt: "Manter",
  theApplication: "o aplicativo autenticador",
  changed: "Feito.",
  recentSignInRequired: "Entre de novo para fazer esta mudança.",
  lastSecondFactor: "Este é o seu último segundo fator e a sua organização exige um. Adicione outro antes.",
  totpCodeWrong: "Esse não é o código que o aplicativo mostra.",
  enrollmentExpired: "A configuração demorou demais. Comece de novo.",
  keyNameInvalid: "Este nome não pode ser usado.",

  noticeRegistered: "Sua conta está pronta. Entre para continuar.",
  noticePasswordChanged: "Sua senha foi trocada. Entre com a nova.",
  noticeSignedOut: "Você saiu.",
  noticeProviderRefused: "Não deu certo. Tente de novo ou entre de outra forma.",
  noticeProviderCancelled: "A entrada não foi concluída no provedor.",

  or: "ou",
  continueWith: (provider) => `Continuar com ${provider}`,
  comingBackTitle: "Entrando",
  directoryIdentifierLabel: (directory) => `Usuário em ${directory}`,
  otherWays: "Outras formas de entrar",
  linkWaiting: (provider) =>
    `Você já tem uma conta com o endereço que usa em ${provider}. Entre nela para vincular ${provider}.`,
  takingYouTo: (provider) => `Levando você para ${provider}`,
  organizationSignsYouInWith: "A sua organização faz você entrar com:",
  continueWithPassword: "Continuar com uma senha",
  organizationSignInUnavailable: "A entrada da sua organização não está disponível agora. Fale com o seu administrador.",
  organizationOwnProvider: "A sua organização faz você entrar pelo provedor dela",

  pageNotFoundTitle: "Página não encontrada",
  pageNotFound: "Não há nada neste endereço.",
  goToSignIn: "Ir para a entrada",

  passwordTooShort: "Esta senha é curta demais.",
  passwordTooLong: "Esta senha é longa demais.",
  passwordIsOwnName: "Não use seu próprio nome ou endereço como senha.",
  passwordReused: "Você já usou esta senha. Escolha outra.",
  passwordBreached: "Esta senha aparece numa lista de senhas vazadas de outros sites. Escolha outra.",
  displayNameInvalid: "Este nome não pode ser usado.",
  tooManyAttempts: "Tentativas demais.",
  tryAgainInSeconds: (seconds) =>
    seconds === 1 ? "Tente de novo em um segundo." : `Tente de novo em ${seconds} segundos.`,
  tryAgainInMinutes: (minutes) =>
    minutes === 1 ? "Tente de novo em um minuto." : `Tente de novo em ${minutes} minutos.`,
  tryAgainLater: "Tente de novo mais tarde.",
  registrationClosed: "Esta organização não aceita novos cadastros.",
  serverBusy: "O servidor está ocupado. Tente de novo em instantes.",
  passwordNotChecked: "Não foi possível verificar a senha agora. Tente de novo em instantes.",
  unreachable: "Não foi possível falar com o servidor. Confira sua conexão e tente de novo.",
  somethingWentWrong: "Algo deu errado. Tente de novo.",
  requestIdentifier: (identifier) => `Se for relatar o problema, informe ${identifier}.`,

  newPasswordStepLead: "Sua senha foi dada por um administrador. Escolha a sua para continuar.",
  chooseNewPassword: "Salvar a senha e continuar",
  passwordHeading: "Senha",
  passwordLead: "Trocar a senha encerra suas sessões em todos os outros lugares.",
  currentPasswordLabel: "Senha atual",
  currentPasswordWrong: "Esta não é a sua senha atual.",
  passwordChangedHere: "Sua senha foi trocada, e suas sessões nos outros lugares foram encerradas.",
  emailHeading: "Endereço de email",
  emailNow: (email) => `Seu endereço é ${email}.`,
  emailNone: "Sua conta não tem endereço de email.",
  changeEmail: "Trocar o endereço",
  newEmailLabel: "Novo endereço de email",
  sendEmailLink: "Enviar um link para o novo endereço",
  emailChangeSent:
    "Se este endereço puder ser usado, um link está a caminho dele. Seu endereço continua o mesmo até você seguir o link.",
  emailInvalid: "Isto não é um endereço de email.",
  emailSame: "Este já é o endereço da sua conta.",
  emailSignInAgainLead:
    "Para trocar o endereço, entre de novo antes. As mudanças ficam liberadas por cinco minutos depois que você entra.",
  confirmEmailTitle: "Seu novo endereço",
  emailConfirmed: (email) => `${email} agora é o endereço da sua conta.`,

  languageName: "Português (Brasil)",
  languageLabel: "Idioma",
  appearanceLabel: "Aparência",
  appearanceDevice: "Igual a este dispositivo",
  appearanceLight: "Clara",
  appearanceDark: "Escura",

  sessionsLink: "Suas sessões e os aplicativos delas",
  identitiesLink: "Identidades com que você entra em outros lugares",
  consentHistoryTitle: "Histórico das suas autorizações",
  historyGiven: (application) => `Você autorizou ${application}`,
  historyRefused: (application) => `Você recusou ${application}`,
  historyWithdrawn: (application) => `Você retirou a autorização de ${application}`,
  historyWithdrawnByAdministrator: (application) => `Um administrador retirou a autorização de ${application}`,
  historyRemovedApplication: "um aplicativo removido desde então",
  historyWhen: (when) => `Em ${when}`,
  historyScopes: (scopes) => `Sobre: ${scopes}`,

  knownBrowsers: "Navegadores reconhecidos",
  noBrowsers: "Nenhum navegador reconhecido.",
  browserHelp: "Confie apenas em um navegador de uso pessoal. Esquecer um navegador remove a confiança e mantém as sessões abertas.",
  browserTrustExpiry: "A confiança expira em",
  trustBrowser: "Confiar neste navegador por 30 dias",
  forgetBrowser: "Esquecer navegador",
  browserProof: "Entre novamente com múltiplos fatores e confirme a confiança em até cinco minutos.",
  recentSignIns: "Acessos recentes",
  historySignedIn: "Entrada concluída",
  historySteppedUp: "Verificação adicional",
  historyLimitReached: "Limite de sessões atingido",
  noRecentSignIns: "Nenhum acesso recente",
  sessionsTitle: "Suas sessões",
  sessionsLead: "Onde você entrou, e os aplicativos em que entrou com cada sessão. Uma sessão que você não reconhece deve ser encerrada; depois, troque a sua senha.",
  thisBrowser: "Este navegador",
  deviceWords: (browser, system) => {
    if (browser !== null && system !== null) {
      return `${browser} no ${system}`;
    }
    if (browser !== null) {
      return browser;
    }
    return system !== null ? `Um navegador no ${system}` : "Um dispositivo desconhecido";
  },
  sessionFrom: (address) => `De ${address}`,
  sessionAt: (host) => `Conectado em ${host}`,
  sessionStarted: (when) => `Começou em ${when}`,
  sessionLastUsed: (when) => `Usada pela última vez em ${when}`,
  sessionApplications: "Aplicativos em que você entrou com ela",
  sessionNoApplications: "Nenhum aplicativo está usando esta sessão.",
  signOutOf: (application) => `Sair de ${application}`,
  endSession: "Encerrar esta sessão",
  endOtherSessions: "Encerrar todas as outras sessões",
  otherSessionsEnded: (count) =>
    count === 1 ? "Uma outra sessão foi encerrada." : `${count} outras sessões foram encerradas.`,
  sessionEnded: "A sessão foi encerrada.",
  applicationSignedOut: (application) =>
    `Você saiu de ${application}. Enquanto a sua sessão durar, ele pode fazer você entrar de novo sem perguntar; para impedir isso também, encerre a sessão.`,
  noticeApplicationSignedOut:
    "Você saiu do aplicativo. Enquanto a sua sessão durar, ele pode fazer você entrar de novo sem perguntar; para impedir isso também, encerre a sessão.",
  applicationSignedOutTelling: "Avisando o aplicativo de que você saiu dele. Isso leva no máximo alguns segundos.",
  sessionGone: "Essa sessão, ou esse aplicativo nela, não estava mais lá. A lista está atualizada agora.",

  identitiesTitle: "Identidades com que você entra em outros lugares",
  identitiesLead:
    "Vincule a identidade que você tem em outro provedor para entrar por ele. Você a comprova no provedor; um endereço de email igual ao seu nunca vincula nada.",
  identitiesNone: "Nenhuma identidade de outro provedor está vinculada à sua conta.",
  linkedIdentity: (provider, linkedOn, lastUsed) =>
    `${provider}, vinculada em ${linkedOn}, usada pela última vez em ${lastUsed}`,
  linkProvider: (provider) => `Vincular ${provider}`,
  unlinkProvider: (provider) => `Desvincular ${provider}`,
  identitiesNoProviders: "A sua organização não oferece nenhum provedor para vincular.",
  identitiesSignInAgainLead:
    "Para vincular ou desvincular uma identidade, entre de novo antes. As mudanças são permitidas por cinco minutos depois que você entra.",
  noticeIdentityLinked: "A identidade foi vinculada. A partir de agora você pode entrar por ela.",
  noticeIdentityAlreadyLinked: "Essa identidade já está vinculada a uma conta.",
  noticeLinkRefused: "Não deu certo vincular. Tente de novo.",
  identityUnlinked: (provider) => `A identidade de ${provider} foi desvinculada.`,
  lastWayIn: "Esta é a última forma de entrar na sua conta. Defina uma senha ou vincule outra identidade antes.",
  linkGone: "Esse vínculo não está mais lá. A lista está atualizada agora.",

  dataLink: "Seus dados, e excluir sua conta",
  dataTitle: "Seus dados",
  downloadHeading: "Baixar seus dados",
  downloadLead:
    "Um arquivo, em JSON, com tudo o que é guardado sobre você aqui: seu perfil, endereços e atributos, grupos, segundos fatores sem os segredos, sessões, autorizações, identidades vinculadas e os registros do que foi feito com a sua conta.",
  downloadData: "Baixar seus dados",
  dataDownloaded: (file) => `Seus dados foram salvos como ${file}.`,
  deleteHeading: "Excluir sua conta",
  deleteLead:
    "Excluir sua conta remove seu perfil, endereços, atributos, senha, segundos fatores, identidades vinculadas, sessões e autorizações. O registro do que foi feito com a sua conta é mantido, e só o identifica por um identificador.",
  deletionGrace: (days) => {
    if (days === 0) {
      return "Sua conta é excluída em poucos minutos.";
    }
    return days === 1
      ? "Sua conta é excluída em 1 dia; entrar antes disso a mantém."
      : `Sua conta é excluída em ${days} dias; entrar antes disso a mantém.`;
  },
  deleteSignsOut: "Pedir encerra todas as suas sessões, também neste dispositivo.",
  deleteConfirmLabel: "Digite delete para confirmar",
  deleteAccount: "Excluir sua conta",
  deletionNotConfirmed: "Digite delete para confirmar.",
  deletionNotHere: "A conta não pode ser excluída por aqui; um administrador pode.",
  deletionRequested: (when) => `Sua conta será excluída em ${when}.`,
  deletionMessageSent: "Uma mensagem dizendo isso está a caminho do seu endereço de email. Todas as suas sessões foram encerradas.",
  deletionKeep: "Entrar antes disso mantém a sua conta.",
  signInToKeep: "Entrar para manter a sua conta",
  dataSignInAgainLead:
    "Para baixar seus dados ou excluir sua conta, entre de novo antes. Os dois são permitidos por cinco minutos depois que você entra.",
  hotpLabel: "Código do seu token HOTP",
  hotpHint: "Seis ou oito dígitos. Aperte o botão do seu token para ver um novo.",
  hotpNotAccepted: "Os códigos do meu token não são aceitos",
  hotpResynchronizeLead:
    "Aperte o botão do seu token duas vezes e digite os dois códigos que ele mostra, um depois do outro. Isso põe o seu token em sincronia de novo.",
  hotpFirstCodeLabel: "Um código",
  hotpNextCodeLabel: "O código seguinte",
  hotpOneCode: "Digitar um código só",
  useTokenCode: "Usar um código do seu token",
  textMessageLead: "Enviamos um código por SMS para o número de telefone da sua conta.",
  textMessageAsk: "Enviar um código por SMS para o meu número",
  textMessageSentTo: (ending: string) =>
    ending === "" ? "Enviamos um código para o seu número." : `Enviamos um código para o seu número terminado em ${ending}.`,
  textMessageCodeLabel: "Código do SMS",
  textMessageCodeHint: "Seis dígitos. O código funciona uma única vez, por cinco minutos.",
  useTextMessageInstead: "Usar um código por SMS",
  textMeACode: "Enviar um código por SMS",
  phoneNumberLabel: "Número de telefone",
  phoneNumberHint: "Com o código do país, começando com +, como +55 11 91234 5678.",
  textMessageCodeSent: "Se este número pertencer a uma conta aqui, enviamos um código para ele.",
  useAnotherNumber: "Usar outro número",
  phoneNumberInvalid: "Isto não é um número de telefone. Escreva-o com o código do país, começando com +.",
  phoneNumberCountryNotAllowed: "Números deste país não podem ser usados aqui.",
  phoneNumberSame: "Este número já é seu.",
  phoneNumberNotFound: "Você não tem número de telefone.",
  phoneVerificationNotFound: "Esse código não vale mais. Peça outro.",
  phoneVerificationCodeWrong: "Esse não é o código que enviamos.",
  hotpHeading: "Token HOTP",
  hotpInUse: "Um token HOTP está configurado.",
  hotpNotInUse: "Nenhum token HOTP está configurado.",
  setUpHotp: "Configurar um token HOTP",
  replaceHotp: "Configurar um novo token no lugar dele",
  resynchronizeHotp: "Sincronizar o token de novo",
  removeHotp: "Remover o token HOTP",
  hotpSetUpLead:
    "Leia este código com um aplicativo que conta os toques, ou carregue no seu token a chave abaixo. Depois digite o primeiro código que ele mostra.",
  hotpQrLabel: "Código QR para ler com um aplicativo que conta os toques",
  hotpCodeWrong: "Esse não é um código que o token mostra.",
  hotpNotFound: "Nenhum token HOTP está em uso.",
  hotpUnavailable: "Esta instalação não oferece token HOTP.",
  hotpResynchronized: "O seu token está em sincronia de novo.",
  theHotpToken: "o token HOTP",
  phoneHeading: "Número de telefone",
  phoneNone: "Nenhum número de telefone foi adicionado.",
  phoneEnding: (ending: string) => `O seu número terminado em ${ending} está adicionado.`,
  phoneCountsAsSecondFactor: "Ele conta como segundo fator.",
  phoneSignsInOnly: "Ele pode receber códigos para entrar. Aqui ele não conta como segundo fator.",
  addPhoneNumber: "Adicionar um número de telefone",
  replacePhoneNumber: "Usar outro número no lugar dele",
  removePhoneNumber: "Remover o número de telefone",
  thePhoneNumber: "o número de telefone",
  phoneWarning:
    "O SMS é o segundo fator mais fraco. Quem tomar o seu número, pela operadora ou com um programa malicioso no seu celular, recebe os códigos. Uma chave de segurança ou um aplicativo autenticador é mais seguro.",
  textCodeToNumber: "Enviar um código por SMS para este número",
  phoneCodeSent: "Enviamos um código por SMS para este número. Digite-o abaixo em até cinco minutos.",
  confirmPhoneNumber: "Adicionar o número",
  phoneNumbersNotOffered: "A sua organização não usa números de telefone.",
};
