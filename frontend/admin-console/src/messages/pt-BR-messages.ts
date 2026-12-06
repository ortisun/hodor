// The copy of the screen of a tenant's messages in Brazilian Portuguese,
// spread into `pt-BR.ts` (Issue-188).

import type { enMessages } from "./en-messages";

export const ptBRMessages: typeof enMessages = {
  messagesTitle: "Mensagens",
  messagesLead:
    "As palavras de cada mensagem que o Hodor envia às pessoas do tenant, em cada idioma que elas leem, e o endereço de onde vêm. O Hodor escreve cada mensagem em HTML com uma alternativa em texto, nas cores do tenant; um modelo não tem HTML, imagem nem endereço próprio.",
  messageTemplateNames: {
    email_verification: "Confirmar um endereço de email",
    already_registered: "Já registrado",
    password_recovery: "Escolher uma nova senha",
    password_changed: "Senha alterada",
    second_factor_added: "Segundo fator adicionado",
    email_change_verification: "Confirmar um novo endereço de email",
    email_in_use: "Endereço já em uso",
    email_changed: "Endereço de email alterado",
    organization_invitation: "Convite para uma organização",
    sign_in_code: "Código para entrar",
    sign_in_link: "Link para entrar",
    backchannel_authentication_request: "Aprovar uma entrada",
    account_deletion_requested: "Exclusão da conta pedida",
    security_alert: "Alerta de segurança",
    phone_number_added: "Número de telefone adicionado",
    phone_number_removed: "Número de telefone removido",
  },
  columnTemplate: "Modelo",
  columnTenantLanguages: "Idiomas do tenant",
  columnHodorLanguages: "Idiomas do Hodor",
  columnOpen: "Abrir",
  noTenantLanguages: "Nenhum: as palavras do Hodor",
  openLanguage: (language) => `Abrir ${language}`,
  openOtherLanguage: "Outro idioma",
  otherLanguageTitle: (template) => `Escrever ${template} em outro idioma`,
  otherLanguageLead:
    "Uma etiqueta de idioma: duas ou três letras minúsculas e, opcionalmente, um hífen e uma região de duas letras maiúsculas, como es ou fr-CA. Um idioma novo começa do que o tenant envia em inglês. O tenant escreve em no máximo 10 idiomas.",
  languageTagLabel: "Idioma",
  openVersion: "Abrir",
  versionTitle: (template, language) => `${template}, ${language}`,
  versionTenant: "Versão do tenant",
  versionBuiltIn: "Do próprio Hodor",
  versionNew: "Ainda não escrita",
  versionBuiltInLead:
    "O tenant não tem versão neste idioma: isto é o que o Hodor envia. Altere e salve para enviar a versão do tenant.",
  versionNewLead: "Ninguém escreve este idioma ainda: o texto começa do que o tenant envia em inglês.",
  versionChangedAt: (when) => `Salva em ${when}`,
  subjectLabel: "Assunto",
  subjectHint: "Uma linha, de 1 a 200 caracteres, com marcadores como {{tenant_name}}; nunca {{link}} nem {{code}}.",
  bodyLabel: "Corpo",
  bodyHint:
    "De 1 a 10.000 caracteres: parágrafos, títulos # e ##, *ênfase* e **ênfase forte**, um nível de listas com - ou 1., e [palavras]({{link}}) para o link da mensagem, um botão quando sozinho no parágrafo. No máximo 5 links. Nada mais, e nenhum texto com ://, www. ou mailto:.",
  variablesLabel: "Variáveis que pode usar",
  requiredLabel: "Precisa usar",
  requiredNone: "Nada além do texto",
  previewMessage: "Pré-visualizar",
  saveMessage: "Salvar",
  removeMessage: "Remover",
  closeVersion: "Fechar",
  saveNeedsPreview: "Salvar fica disponível depois que o que está na tela for pré-visualizado como está.",
  previewTitle: "Pré-visualização",
  previewLead:
    "Escrita com valores de exemplo: o nome do tenant, um link com o token preview e momentos daqui a uma hora. Nada é salvo.",
  previewNone: "Escolha Pré-visualizar para ver o assunto, o HTML e o texto que seriam enviados.",
  previewStale: "O texto mudou desde esta pré-visualização. Pré-visualize de novo antes de salvar.",
  previewSubject: "Assunto",
  previewHtml: "HTML",
  previewText: "Texto",
  previewFrameTitle: "A mensagem em HTML, mostrada num quadro que não executa script",
  previewFrameNone: "O HTML só é mostrado aqui pelo console.",
  messageSaved: "A versão foi salva. A próxima mensagem é escrita com ela.",
  removeMessageTitle: "Remover a versão do tenant",
  removeMessageLead: (language) =>
    `O modelo é enviado em ${language} como o Hodor o escreve, ou no próximo idioma que tiver uma versão.`,
  messageRemoved: "A versão foi removida.",
  senderTitle: "Remetente",
  senderLead:
    "O endereço de onde vêm as mensagens do tenant, num domínio que o tenant mantém verificado. Sem ele, elas vêm do endereço da instalação.",
  senderNone: "Nenhum remetente: as mensagens vêm do endereço da instalação.",
  senderDisplayNameLabel: "Nome de exibição",
  senderDisplayNameHint: "De 1 a 100 caracteres, sem espaço no início nem no fim.",
  senderAddressLabel: "Endereço",
  senderAddressHint:
    "Num dos domínios verificados do tenant, exatamente: um example.com verificado cobre no-reply@example.com, não no-reply@mail.example.com.",
  senderInUseLabel: "Em uso",
  senderInUse: "Sim: as mensagens saem deste endereço.",
  senderNotInUse: {
    domain_not_verified:
      "Não: o tenant não mantém mais o domínio verificado. As mensagens vêm do endereço da instalação até ele ser verificado de novo.",
    not_allowed:
      "Não: a instalação não deixa os tenants enviarem do próprio endereço. As mensagens vêm do endereço da instalação.",
  },
  senderChangedAt: "Alterado",
  setSender: "Definir o remetente",
  changeSender: "Alterar o remetente",
  saveSender: "Salvar o remetente",
  senderFormLead: "As mensagens saem deste endereço enquanto o tenant mantiver o domínio verificado.",
  senderSaved: "O remetente foi salvo.",
  removeSender: "Remover o remetente",
  removeSenderLead: "As mensagens do tenant vêm do endereço da instalação.",
  senderRemoved: "O remetente foi removido.",
};

export const ptBRMessagesInvalid: Record<string, string> = {
  "notification.unknown_template": "Não há modelo de mensagem com esse nome.",
  "notification.template_not_found": "Não há versão deste modelo neste idioma.",
  "notification.sender_not_found": "O tenant não tem remetente.",
  "notification.language_invalid": "Esta não é uma etiqueta de idioma da forma es ou pt-BR.",
  "notification.too_many_languages":
    "O tenant escreve em 10 idiomas, o máximo. Remova as versões de um idioma antes de adicionar outro.",
  "notification.template_invalid": "A versão quebra a linguagem dos modelos.",
  "notification.template_variable_unknown": "A versão usa uma variável que este modelo não tem.",
  "notification.template_variable_required":
    "A versão deixa de fora a variável para a qual a mensagem existe, põe {{link}} fora de um link, ou põe {{link}} ou {{code}} no assunto.",
  "notification.sender_invalid": "O nome de exibição ou o endereço quebra sua regra.",
  "notification.sender_domain_not_verified": "O endereço não está num domínio que o tenant mantém verificado.",
  "notification.tenant_senders_not_allowed":
    "A instalação não deixa os tenants enviarem do próprio endereço. Peça ao operador que defina HODOR_MAIL_TENANT_SENDERS=on.",
};
