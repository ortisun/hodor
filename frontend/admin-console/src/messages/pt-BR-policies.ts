// The copy of the screens of policies, the record of decisions and the audit log's filters in Brazilian Portuguese, spread into `pt-BR.ts`.

import type { enPolicies } from "./en-policies";

export const ptBRPolicies: typeof enPolicies = {
  // Policies
  policiesScreenTitle: "Políticas do Open Policy Agent",
  policiesScreenLead:
    "As políticas do tenant para o Open Policy Agent: o que está publicado, se toda instância o executa, e as versões rascunhadas.",
  publishedTitle: "O que está publicado",
  publishedWithCli:
    "Versões são publicadas e revertidas com hodor-cli policy publish e rollback: só a linha de comando guarda a chave que assina os bundles.",
  nothingPublishedYet: "Nada está publicado.",
  publishedRevision: (revision: number, version: number | null, when: string) =>
    version === null
      ? `Revisão ${revision}, publicada em ${when}.`
      : `Revisão ${revision}, feita da versão ${version}, publicada em ${when}.`,
  activationWaiting: "Uma instância ainda não executa a revisão mais recente.",
  runsLatest: "Executa a revisão mais recente",
  runsRevision: (revision: string) => `Executa a revisão ${revision}`,
  runsNothing: "Ainda não executa nenhuma revisão",
  instanceError: (error: string) => `Seu último erro: ${error}`,
  noInstances: "Nenhuma instância se reportou ainda.",
  versionsTitle: "Versões",
  noVersions: "Nenhuma versão ainda",
  noVersionsHint: "Rascunhe uma versão no editor, ou com hodor-cli policy draft.",
  columnVersion: "Versão",
  columnState: "Estado",
  columnWrittenBy: "Escrita por",
  columnLastChanged: "Última mudança",
  versionName: (number: number | string) => `Versão ${number}`,
  policyStates: {
    draft: "Rascunho",
    validating: "Em verificação",
    validated: "Verificada",
    testing: "Em teste",
    tested: "Testada",
    rejected: "Recusada",
  } as Record<string, string>,
  writers: { tenant: "O tenant", operator: "O operador" } as Record<string, string>,
  draftVersion: "Rascunhar uma versão",

  // The editor
  editorLead:
    "Cada arquivo com seu caminho na árvore do tenant. A versão é salva como rascunho: nada chega a uma decisão até ser publicado com hodor-cli.",
  filePath: "Caminho",
  fileContents: "Conteúdo",
  fileContentsHint: "Tab insere dois espaços.",
  addFile: "Adicionar um arquivo",
  removeFile: "Remover o arquivo",
  saveDraft: "Salvar o rascunho",
  drafted: (number: number | string) => `A versão ${number} foi rascunhada.`,

  // A version
  allPolicies: "Políticas",
  versionLead: "Uma versão nunca muda: para mudá-la, rascunhe uma nova a partir dos arquivos dela.",
  draftedAt: "Rascunhada",
  digest: "Resumo",
  checkVersion: "Verificar",
  testVersion: "Testar",
  simulateVersion: "Simular",
  readAgain: "Ler de novo",
  draftFromVersion: "Rascunhar a partir desta versão",
  checkAsked: (number: number | string) =>
    `A versão ${number} é verificada na próxima passada do worker. Escolha Ler de novo daqui a pouco.`,
  testAsked: (number: number | string) =>
    `Os testes da versão ${number} rodam na próxima passada do worker. Escolha Ler de novo daqui a pouco.`,
  reportTitle: "Relatório",
  noReport: "Nenhum relatório ainda.",
  problemsTitle: "Problemas",
  columnFileAndLine: "Arquivo e linha",
  columnCode: "Código",
  columnMessage: "Mensagem",
  fileAndLine: (file: string | null, row: number | null) =>
    file === null ? "—" : row === null ? file : `${file}, linha ${row}`,
  testsTitle: "Testes",
  columnTest: "Teste",
  columnResult: "Resultado",
  testPassed: "Passou",
  testFailed: "Falhou",
  noTestsRan: "A versão não tem nenhum teste.",
  filesTitle: "Arquivos",
  publishTitle: "Publicar com hodor-cli",
  publishLead:
    "O console não publica: a chave que assina os bundles nunca chega ao servidor. Execute este comando na máquina que guarda a chave.",
  copyCommand: "Copiar o comando",

  // A simulation
  simulateTitle: (number: number) => `Simular a versão ${number}`,
  simulateLead: "O worker avalia a versão com cada entrada, ao lado do que está publicado, na próxima passada.",
  simulationServer: "Servidor de recursos",
  simulationInputs: "Entradas",
  simulationInputsHint: "Um array JSON de no máximo 100 objetos.",
  simulationInputsInvalid: "Escreva um array JSON de 1 a 100 objetos.",
  simulationTitle: "Simulação",
  simulationStates: { waiting: "Esperando o worker", done: "Concluída", failed: "Falhou" } as Record<string, string>,
  comparedWith: (version: number | null) =>
    version === null ? "Comparada com nada publicado." : `Comparada com a versão ${version}.`,
  columnInput: "Entrada",
  columnThisVersion: "Esta versão",
  columnPublished: "Publicada",
  columnDiffer: "Diferem",
  differs: "Sim",
  same: "Não",
  undefinedAnswer: "Indefinida",
  noResultsYet: "Nenhum resultado ainda. Escolha Ler de novo daqui a pouco.",

  // The record of decisions
  decisionsScreenTitle: "Decisões",
  decisionsLead: "As decisões que os motores do tenant tomaram, como as configurações do registro as guardam, das mais novas às mais antigas.",
  filterFrom: "De",
  filterUntil: "Até",
  momentHint: "Um momento, como 2026-11-28T00:00:00Z",
  filterEffect: "Efeito",
  decisionEffects: { all: "Todas", allow: "Permitidas", deny: "Negadas", indeterminate: "Indeterminadas" } as Record<
    string,
    string
  >,
  filterServer: "Servidor de recursos",
  anyServer: "Todos",
  subjectKindLabel: "Tipo de sujeito",
  subjectKinds: { user: "Usuário", client: "Cliente" } as Record<string, string>,
  subjectIdLabel: "Identificador do sujeito",
  filter: "Filtrar",
  noDecisionsRecorded: "Nenhuma decisão registrada",
  noDecisionsRecordedHint:
    "As decisões aparecem aqui conforme os motores do tenant as tomam, quando as configurações as guardam.",
  columnDecidedWhen: "Quando",
  columnDecisionEffect: "Efeito",
  columnDecisionReason: "Motivo",
  columnDecisionAsked: "Pedido",
  viewDecision: "Ver decisão",
  decisionTitle: "Decisão",
  decisionIdentifier: "Decisão",
  decisionServer: "Servidor de recursos",
  decisionSubject: "Sujeito",
  decisionAction: "Ação",
  decisionResource: "Recurso",
  decisionEffect: "Efeito",
  decisionReason: "Motivo",
  decisionEngine: "Motor",
  decisionPolicyVersion: "Versão da política",
  decisionDecided: "Decidida",
  decisionDuration: "Duração",
  decisionInput: "Entrada",
  decisionMasked: "Mascarado",
  microseconds: (count: number) => `${count} microssegundos`,
  nothingMasked: "Nada",

  // The settings of the record of decisions
  decisionLogTitle: "O que o registro guarda",
  changeDecisionLog: "Mudar as configurações",
  decisionLogFormTitle: "Configurações do registro de decisões",
  decisionLogLead:
    "As decisões tomadas a partir de então são guardadas como as configurações dizem; uma não guardada não pode ser lida depois.",
  modeLabel: "Modo",
  decisionModes: {
    full: "Toda decisão",
    sampled: "Toda recusa e uma parte das permissões",
    deny_only: "Só recusas",
    off: "Desligado",
  } as Record<string, string>,
  sampleLabel: "Parte das permissões guardada, em porcentagem",
  sampleHint: "De 1 a 99.",
  masksLabel: "Máscaras",
  masksHint: "Um caminho por linha, como subject.attributes.email.",
  retentionLabel: "Dias guardados",
  retentionHint: "De 1 a 400.",
  saveDecisionLog: "Salvar as configurações",
  decisionLogSaved: "As configurações do registro de decisões foram salvas.",
  noMasks: "Nenhuma",
  percent: (share: number) => `${share} por cento`,
  daysCount: (count: number) => (count === 1 ? "1 dia" : `${count} dias`),

  // The audit log's filters
  auditActor: "Ator",
  auditActorHint: "user:<identificador>, client:<identificador>, system ou anonymous",
  auditAction: "Ação",
  auditActionHint: "Um tipo de evento, ou todo evento de um contexto, como identity.*",
  auditTarget: "Alvo",
  auditClient: "Cliente",
  auditAddress: "Endereço",
  auditAddressHint: "Um endereço, ou uma rede como 203.0.113.0/24",
  auditSince: "Desde",
  auditUntil: "Até",
  auditOrder: "Ordem",
  newestFirst: "Mais novos primeiro",
  oldestFirst: "Mais antigos primeiro",
  recordClient: "Cliente",
  recordAddress: "Endereço",
};

export const ptBRPoliciesInvalid: Record<string, string> = {
  "authorization.policies_unavailable": "Esta instalação não executa o Open Policy Agent.",
  "authorization.policy_version_not_found": "O tenant não tem uma versão de política com este número.",
  "authorization.policy_version_state":
    "A versão não está no estado que este passo pede: uma versão é verificada a partir de um rascunho, e testada depois de verificada.",
  "authorization.policy_simulation_not_found": "O tenant não tem uma simulação com este identificador.",
  "authorization.policy_simulation_inputs_invalid": "Uma simulação recebe de 1 a 100 objetos de entrada, 1 mebibyte ao todo.",
  "authorization.simulation_unsupported":
    "Este servidor de recursos não está vinculado ao Open Policy Agent: o motor nativo não é simulado.",
  "authorization.bundle_empty": "Uma versão tem pelo menos um arquivo.",
  "authorization.bundle_too_large": "Uma versão tem no máximo 1000 arquivos e 8 mebibytes.",
  "authorization.bundle_file_invalid":
    "Um arquivo foi recusado: cada um é um módulo de política terminado em .rego ou um documento de dados chamado data.json, num caminho dentro da árvore do tenant, e o pacote de um módulo nomeia a árvore do tenant.",
  "authorization.decision_log_invalid":
    "As configurações não são aceitas: uma parte das permissões de 1 a 99 só com Toda recusa e uma parte das permissões, máscaras de até 200 caracteres, e de 1 a 400 dias guardados.",
  "request.cursor_invalid": "A lista mudou desde que foi lida. Filtre de novo.",
};
