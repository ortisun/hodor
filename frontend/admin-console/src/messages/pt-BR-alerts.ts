// The copy of security alerts and audit streams, in Brazilian Portuguese, spread into `pt-BR.ts` (Issue-175).

import type { enAlerts } from "./en-alerts";

export const ptBRAlerts: typeof enAlerts = {
  securityAlerts: "Alertas de segurança",
  auditStreams: "Fluxos de auditoria",

  securityAlertsLead:
    "Quem fica sabendo na hora quando alguém faz algo no tenant que a equipe de segurança deve saber, e quais alertas são enviados.",
  securityContactsTitle: "Contatos de segurança",
  securityContactsLead:
    "Cada endereço recebe por email todo alerta ligado. O usual é a caixa de email compartilhada de uma equipe.",
  noSecurityContacts: "Nenhum contato de segurança",
  noSecurityContactsHint:
    "Os alertas chegam só aos endpoints inscritos em webhooks.alert_raised, e ao log de auditoria, até você indicar um contato.",
  alertsTitle: "Alertas",
  alertsLead:
    "Cada alerta é gerado uma vez por evento que o gera: por email aos contatos, e por webhook aos endpoints inscritos em webhooks.alert_raised. Todo alerta gerado fica no log de auditoria.",
  columnAlert: "Alerta",
  columnSeverity: "Gravidade",
  columnRaisedBy: "Gerado por",
  columnAlertState: "Estado",
  alertOn: "Ligado",
  alertOff: "Desligado",
  alertNames: {
    administrator_role_given: "Um papel de administrador concedido",
    key_revoked: "Uma chave revogada",
    policy_published: "Uma política publicada",
    break_glass_account_used: "Uma conta de emergência usada",
    posture_worsened: "A postura de segurança piorou",
  } as Record<string, string>,
  changeAlerts: "Alterar alertas",
  changeAlertsTitle: "Contatos de segurança e alertas",
  securityContactsLabel: "Contatos de segurança",
  securityContactsHint: "Um endereço de email por linha, no máximo 10.",
  securityContactsTooMany: "Informe no máximo 10 endereços.",
  alertsOnLabel: "Alertas que são enviados",
  changeAlertsConsequence:
    "Um contato removido não recebe mais alertas, e um alerta desligado não é mais enviado, nem por email nem por webhook. Os alertas gerados continuam no log de auditoria.",
  saveAlerts: "Salvar alertas",
  alertsSaved: "Os alertas de segurança foram salvos.",

  auditStreamsLead:
    "Cada fluxo envia o log de auditoria, em ordem e à medida que é escrito, a um sistema de gestão de eventos de segurança. Um fluxo que falha guarda sua posição e não descarta nada.",
  makeAuditStream: "Criar fluxo",
  noAuditStreams: "Nenhum fluxo de auditoria",
  noAuditStreamsHint: "Crie um para enviar o log de auditoria ao seu sistema de gestão de eventos de segurança.",
  columnFormat: "Formato",
  columnPlace: "Posição",
  columnLastDelivered: "Última entrega",
  auditStreamFormats: {
    syslog: "Syslog sobre TLS",
    json_lines: "Linhas JSON sobre HTTPS",
  } as Record<string, string>,
  auditStreamFormatHints: {
    syslog: "Uma mensagem RFC 5424 por registro, sobre TLS, a um coletor em host:porta.",
    json_lines:
      "Um POST assinado com até 100 registros, um por linha, a um endereço HTTPS. Seu segredo é mostrado uma vez.",
  } as Record<string, string>,
  auditStreamStatus: {
    delivering: "Entregando",
    failing: "Falhando",
  } as Record<string, string>,
  failingSinceShort: (when: string) => `Desde ${when}`,
  neverDelivered: "Nunca",
  auditStreamTitle: "Fluxo de auditoria",
  auditStreamFormatLabel: "Formato",
  auditStreamAddressLabel: "Endereço",
  auditStreamAddressHints: {
    syslog: "host:porta, como siem.example.com:6514.",
    json_lines: "Um endereço HTTPS, como https://siem.example.com/hodor.",
  } as Record<string, string>,
  auditStreamAuthorityLabel: "Autoridade certificadora",
  auditStreamAuthorityHint:
    "De 1 a 4 certificados em PEM. O certificado do receptor passa a ser verificado só contra eles; vazio, contra as raízes do sistema operacional.",
  auditStreamAuthorityNone: "As raízes do sistema operacional",
  makeAuditStreamTitle: "Criar um fluxo de auditoria",
  makeAuditStreamConsequence:
    "Todo registro escrito a partir de agora sai do Hodor para este endereço. Os registros escritos antes são uma exportação do log de auditoria.",
  makeAuditStreamSubmit: "Criar fluxo",
  auditStreamMade: "O fluxo foi criado.",
  auditStreamDeliveryTitle: "Entrega",
  auditStreamDeliveryLead:
    "O fluxo envia o que é registrado depois da sua posição, e avança a posição quando o receptor aceita um lote.",
  auditStreamPlaceLabel: "Posição: o último registro entregue",
  auditStreamAttemptsLabel: "Tentativas seguidas com falha",
  auditStreamNextAttemptLabel: "Próxima tentativa",
  auditStreamNotDue: "Quando houver registros",
  auditStreamLastErrorLabel: "Último erro",
  auditStreamFailingSinceLabel: "Falhando desde",
  auditStreamLastDeliveredLabel: "Última entrega",
  auditStreamFailingTitle: (since: string) => `Este fluxo está falhando desde ${since}`,
  auditStreamFailingLead:
    "Falhou oito vezes seguidas, guarda sua posição e não descarta nada; é tentado de novo a cada hora. Corrija o receptor e tente agora.",
  auditStreamNeverChanges:
    "O endereço e o formato de um fluxo nunca mudam: para trocá-lo, crie um novo e depois remova este.",
  retryAuditStream: "Tentar agora",
  retryAuditStreamTitle: "Tentar o fluxo agora",
  retryAuditStreamLead: "O fluxo envia na hora a partir da sua posição, qualquer que seja seu estado.",
  auditStreamRetried: "O fluxo está sendo tentado agora.",
  rotateAuditStreamSecret: "Trocar segredo",
  rotateAuditStreamSecretTitle: "Trocar o segredo de assinatura do fluxo",
  removeAuditStream: "Remover fluxo",
  removeAuditStreamTitle: "Remover este fluxo de auditoria",
  removeAuditStreamWhat: "Registros escritos depois da sua posição",
  removeAuditStreamValue: "Não são mais enviados para lá; continuam no log de auditoria",
  removeAuditStreamSecretsWhat: "Seus segredos de assinatura",
  removeAuditStreamSecretsValue: "Removidos junto com ele",
  auditStreamRemoved: "O fluxo foi removido.",
};

export const ptBRAlertsInvalid: Record<string, string> = {
  "webhooks.security_contacts_invalid":
    "Informe no máximo 10 contatos, cada um um endereço de email uma só vez, com um @ e sem espaço.",
  "webhooks.alert_unknown": "Um alerta não é um dos cinco.",
  "webhooks.audit_stream_not_found": "Este tenant não tem esse fluxo.",
  "webhooks.too_many_audit_streams": "Um tenant tem no máximo 5 fluxos. Remova um antes.",
  "webhooks.audit_stream_without_secret": "Um fluxo syslog não tem segredo para trocar.",
  "webhooks.audit_stream_format_unknown": "Escolha syslog sobre TLS ou linhas JSON sobre HTTPS.",
  "webhooks.audit_stream_address_invalid":
    "O endereço não segue a regra do seu formato: host:porta para syslog, um endereço HTTPS de até 1000 caracteres para linhas JSON.",
  "webhooks.audit_stream_address_forbidden": "O endereço leva a um lugar que o Hodor não pode chamar: ele deve ser público.",
  "webhooks.audit_stream_address_unresolvable": "O nome do endereço não leva a nenhum endereço.",
  "webhooks.audit_stream_certificate_authority_invalid":
    "A autoridade certificadora deve ter de 1 a 4 certificados em PEM, e é só para syslog.",
};
