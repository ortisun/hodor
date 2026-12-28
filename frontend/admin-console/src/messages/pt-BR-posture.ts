// The copy of the security posture screen in Brazilian Portuguese, spread into `pt-BR.ts`.

import type { enPosture } from "./en-posture";

export const ptBRPosture: typeof enPosture = {
  postureLead: "Se o tenant está configurado com segurança e se há algo errado agora, como o servidor calcula.",
  postureScoreTitle: "Pontuação",
  postureScoreOf: (score) => `Pontuação ${score} de 100`,
  postureOutOf: "de 100",
  postureComputed: (when) => `Calculada em ${when}`,
  postureTrend: "Em 30 dias",
  postureTrendSummary: (first, day, last) => `${first} em ${day}, ${last} hoje`,
  postureTrendOnlyToday: (score) => `${score} hoje, o único dia com pontuação até agora`,
  postureCounts: "Achados que contam na pontuação, por gravidade, e achados aceitos",
  severities: { high: "Alta", medium: "Média", low: "Baixa" } as Record<string, string>,
  findingsAccepted: "Aceitos",
  findingsTitle: "Achados",
  noFindings: "Nenhum achado",
  noFindingsHint: "Todas as verificações passam. Um achado aparece aqui assim que uma verificação encontra algo.",
  postureChecks: {
    administrator_without_phishing_resistant_factor: "Administrador sem chave de segurança nem passkey",
    break_glass_account_used: "Conta de emergência (break-glass) usada",
    fewer_than_two_break_glass_accounts: "Menos de duas contas de emergência (break-glass)",
    binding_fails_open: "Resource server permitido quando seu engine falha",
    client_marked_for_browser_access_tokens: "Cliente marcado para tokens de acesso pelo navegador",
    administrator_role_unused: "Papel de administrador sem uso há 30 dias",
    signing_key_past_rotation: "Chave de assinatura depois da data de rotação",
    retired_signing_key_still_published: "Chave de assinatura substituída ainda publicada",
    client_weakened_setting: "Cliente com uma configuração enfraquecida",
    registration_without_pkce: "O registro de clientes deixa clientes confidenciais sem PKCE",
    identity_provider_trusts_email: "Provedor de identidade em quem se confia para todo endereço",
    domain_verification_failing: "Domínio verificado cujo registro não é mais encontrado ou não pode ser consultado",
    flow_method_turned_off: "O fluxo de entrada em vigor usa um método que o tenant desligou",
    password_policy_below_baseline: "Política de senhas abaixo da referência",
    client_secret_expiring: "Segredo de cliente que expira em até 14 dias",
    session_lifetime_above_baseline: "Durações de sessão acima da referência",
  } as Record<string, string>,
  postureFixes: {
    administrator_without_phishing_resistant_factor:
      "Peça à pessoa que adicione uma chave de segurança ou uma passkey na página de segurança da conta, ou retire o papel dela.",
    break_glass_account_used:
      "Descubra quem a usou, troque as credenciais, lacre-as de novo e marque a conta de novo.",
    fewer_than_two_break_glass_accounts: "Marque duas pessoas como contas de emergência (break-glass).",
    binding_fails_open:
      "Esvazie as ações permitidas quando o engine falha no vínculo do resource server, ou marque-o como sensível.",
    client_marked_for_browser_access_tokens:
      "Retire a marca de tokens de acesso pelo navegador do cliente assim que a aplicação usar o fluxo de código.",
    administrator_role_unused: "Retire o papel da pessoa; devolva-o quando ela precisar.",
    signing_key_past_rotation:
      "Verifique se o worker roda e faz a rotação das chaves; enquanto isso, faça a rotação da chave de assinatura à mão.",
    retired_signing_key_still_published:
      "Verifique se o worker roda e faz a rotação das chaves; enquanto isso, faça a rotação da chave de assinatura à mão.",
    client_weakened_setting:
      "Exija PKCE do cliente, ou reduza a duração do refresh token para 90 dias ou menos.",
    registration_without_pkce:
      "Desligue os clientes confidenciais sem PKCE na política de registro de clientes, a menos que o tenant rode a suíte de conformidade.",
    identity_provider_trusts_email:
      "Pare de tomar todo endereço que o provedor dá como garantido, a menos que ele garanta cada um.",
    domain_verification_failing:
      "Publique de novo o registro TXT do domínio e verifique-o, ou libere-o se o tenant não o usa mais. Se a consulta falhou, peça ao operador que verifique o resolvedor: o domínio continua verificado enquanto isso.",
    flow_method_turned_off:
      "Ligue o método de novo, ou publique uma versão do fluxo de entrada sem ele.",
    password_policy_below_baseline:
      "Aumente o tamanho mínimo para 12 e recuse senhas encontradas em listas de vazamentos.",
    client_secret_expiring: "Dê um novo segredo ao cliente e coloque-o na aplicação antes que o antigo expire.",
    session_lifetime_above_baseline:
      "Reduza o limite de inatividade da política de sessão para 30 minutos e a duração para 12 horas.",
  } as Record<string, string>,
  postureFixLabel: "O que fazer",
  postureObjects: {
    user: "Pessoa",
    client: "Cliente",
    key: "Chave de assinatura",
    identity_provider: "Provedor de identidade",
    resource_server: "Resource server",
    flow_version: "Versão do fluxo de entrada",
    tenant: "Tenant",
  } as Record<string, string>,
  findingSince: (when) => `Desde ${when}`,
  findingSetBy: "Definido por",
  findingAcceptedUntil: (when) => `Aceito até ${when}`,
  findingAcceptedBy: "Aceito por",
  acceptRisk: "Aceitar o risco",
  acceptRiskTitle: (check) => `Aceitar o risco: ${check}`,
  acceptReasonLabel: "Motivo",
  acceptReasonHint: "Por que o tenant aceita este risco, de 1 a 500 caracteres. Fica guardado no registro de auditoria.",
  acceptReasonTooLong: "O motivo tem no máximo 500 caracteres.",
  acceptDaysLabel: "Dias",
  acceptDaysHint: "Quanto tempo a aceitação dura, de 1 a 90 dias.",
  acceptDaysInvalid: "Informe um número inteiro de dias de 1 a 90.",
  acceptConsequence: (period) =>
    `O achado deixa de contar na pontuação por ${period}, e volta a contar depois. Ele continua listado, esmaecido, com o seu motivo.`,
  findingAccepted: "O achado foi aceito como risco conhecido.",
  withdrawAcceptance: "Retirar",
  withdrawAcceptanceTitle: (check) => `Retirar a aceitação: ${check}`,
  withdrawAcceptanceLead: "O achado volta a contar na pontuação na hora.",
  acceptanceWithdrawn: "A aceitação foi retirada.",
  postureFindingNotFound: "Este achado não está mais na postura: o que ele apontava não vale mais.",
  postureAcceptanceNotFound: "Esta aceitação não existe mais.",
  postureAcceptancesTooMany: "Este tenant já guarda 500 aceitações, o máximo que pode.",
  signalsTitle: "Últimas 24 horas",
  signalsLead: "Hora a hora, a hora atual por último.",
  postureSignals: {
    sign_ins_succeeded: "Entradas bem-sucedidas",
    sign_ins_failed: "Entradas que falharam",
    lockouts: "Bloqueios",
    step_ups: "Verificações adicionais",
    refresh_token_reuse: "Refresh tokens usados duas vezes",
    authorization_denials: "Autorizações negadas",
  } as Record<string, string>,
  signalHours: (highest, current) =>
    `Hora a hora: no máximo ${highest} em uma hora, ${current} na hora atual`,
  failureRate: (rate) => `${rate} das entradas falharam`,
  changesTitle: "Mudanças administrativas recentes",
  noChanges: "Ainda não há mudança administrativa",
  noChangesHint: "As mudanças que pessoas e cargas de trabalho fazem aparecem aqui.",
  openRecord: "Abrir o registro",
  recordNotFound: (sequence) => `O registro de auditoria não tem mais o registro ${sequence}.`,
};

/** Why the server refused a value of the posture screen, by the code it answered. */
export const ptBRPostureInvalid: Record<string, string> = {
  "tenant.posture_acceptance_invalid": "O motivo tem de 1 a 500 caracteres, e os dias de 1 a 90.",
};
