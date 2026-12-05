// The device page's own words, in English and Brazilian Portuguese, kept
// apart from the other pages' messages. See
// docs/architecture/hosted-pages.md, "The device page".

export interface DeviceMessages {
  title: string;
  lead: string;
  codeLabel: string;
  codeHint: string;
  continueLabel: string;
  /** The heading once the code is found: what the device wants. */
  wantsToSignIn: (application: string) => string;
  askedLead: string;
  /** The warning in its own box, naming the code the device must show. */
  warning: (userCode: string) => string;
  allow: string;
  deny: string;
  anotherCode: string;
  approved: string;
  denied: string;
  codeEmpty: string;
  codeUnknown: string;
  /** Too many codes from this address: how long to wait, when the server said. */
  tooMany: (seconds: number | null) => string;
}

function waitInEnglish(seconds: number | null): string {
  if (seconds === null) {
    return "Too many codes were typed from here. Wait a little, then try again.";
  }
  return seconds < 60
    ? `Too many codes were typed from here. Try again in ${Math.ceil(seconds)} seconds.`
    : `Too many codes were typed from here. Try again in ${Math.ceil(seconds / 60)} minutes.`;
}

function waitInPortuguese(seconds: number | null): string {
  if (seconds === null) {
    return "Foram digitados códigos demais daqui. Espere um pouco e tente de novo.";
  }
  return seconds < 60
    ? `Foram digitados códigos demais daqui. Tente de novo em ${Math.ceil(seconds)} segundos.`
    : `Foram digitados códigos demais daqui. Tente de novo em ${Math.ceil(seconds / 60)} minutos.`;
}

export const deviceEn: DeviceMessages = {
  title: "Sign in on a device",
  lead: "Type the code your television, console or command-line tool shows.",
  codeLabel: "Code shown on your device",
  codeHint: "Eight letters, such as WDJB-MJHT. Capitals and the hyphen do not matter.",
  continueLabel: "Continue",
  wantsToSignIn: (application) => `${application} wants to sign in as you`,
  askedLead: "If you allow it, the device can:",
  warning: (userCode) =>
    `Only go on if you started this on your own device and it shows ${userCode}. If someone sent you this code, deny it.`,
  allow: "Allow",
  deny: "Deny",
  anotherCode: "Type another code",
  approved: "The device is signed in. You can go back to it.",
  denied: "The device was refused. It is not signed in.",
  codeEmpty: "Type the code your device shows.",
  codeUnknown:
    "This code does not match any device waiting. Check it against the code on your device; a code works once, for a few minutes.",
  tooMany: waitInEnglish,
};

export const devicePtBR: DeviceMessages = {
  title: "Entrar em um dispositivo",
  lead: "Digite o código que a sua televisão, o seu console ou a sua ferramenta de linha de comando mostra.",
  codeLabel: "Código mostrado no seu dispositivo",
  codeHint: "Oito letras, como WDJB-MJHT. Maiúsculas e o hífen não importam.",
  continueLabel: "Continuar",
  wantsToSignIn: (application) => `${application} quer entrar como você`,
  askedLead: "Se você permitir, o dispositivo poderá:",
  warning: (userCode) =>
    `Só continue se você começou isto no seu próprio dispositivo e ele mostra ${userCode}. Se alguém lhe enviou este código, negue.`,
  allow: "Permitir",
  deny: "Negar",
  anotherCode: "Digitar outro código",
  approved: "O dispositivo entrou. Você pode voltar a ele.",
  denied: "O dispositivo foi recusado. Ele não entrou.",
  codeEmpty: "Digite o código que o seu dispositivo mostra.",
  codeUnknown:
    "Este código não corresponde a nenhum dispositivo à espera. Confira-o com o código do seu dispositivo; um código vale uma vez, por poucos minutos.",
  tooMany: waitInPortuguese,
};

/** The device page's words in the language the other pages are shown in. */
export function deviceMessagesFor(locale: string): DeviceMessages {
  return locale === "pt-BR" ? devicePtBR : deviceEn;
}
