import { Failure } from "../client";
import { en, type Messages } from "./en";
import { ptBR } from "./pt-BR";

export type { Messages };

export const LANGUAGES: readonly Messages[] = [en, ptBR];

/**
 * The first of the browser's preferred languages that the pages have.
 * Anything else falls back to `fallback`, the tenant's default language,
 * and to English when the pages do not have it.
 */
export function chooseMessages(preferred: readonly string[], fallback = "en"): Messages {
  for (const tag of preferred) {
    const wanted = tag.toLowerCase();
    const exact = LANGUAGES.find((language) => language.locale.toLowerCase() === wanted);
    if (exact) {
      return exact;
    }
    const primary = wanted.split("-")[0];
    const close = LANGUAGES.find((language) => language.locale.toLowerCase().split("-")[0] === primary);
    if (close) {
      return close;
    }
  }
  return LANGUAGES.find((language) => language.locale === fallback) ?? en;
}

/** What is wrong with a field, when a failure is about one. */
export interface FieldProblem {
  field: "password" | "displayName" | "currentPassword" | "email";
  message: string;
}

export function fieldProblem(failure: Failure, text: Messages): FieldProblem | null {
  switch (failure.code) {
    case "credential.password_too_short":
      return { field: "password", message: text.passwordTooShort };
    case "credential.password_too_long":
      return { field: "password", message: text.passwordTooLong };
    case "credential.password_is_own_name":
      return { field: "password", message: text.passwordIsOwnName };
    case "credential.password_reused":
      return { field: "password", message: text.passwordReused };
    case "credential.password_breached":
      return { field: "password", message: text.passwordBreached };
    case "identity.display_name_invalid":
      return { field: "displayName", message: text.displayNameInvalid };
    case "credential.current_password_wrong":
      return { field: "currentPassword", message: text.currentPasswordWrong };
    case "identity.email_invalid":
      return { field: "email", message: text.emailInvalid };
    case "identity.identifier_duplicate":
      return { field: "email", message: text.emailSame };
    default:
      return null;
  }
}

/**
 * What is wrong with a phone number the person typed, said next to its
 * field, when a failure is about one; `null` otherwise.
 */
export function phoneProblem(failure: Failure, text: Messages): string | null {
  switch (failure.code) {
    case "identity.phone_number_invalid":
      return text.phoneNumberInvalid;
    case "identity.phone_number_country_not_allowed":
      return text.phoneNumberCountryNotAllowed;
    case "identity.identifier_duplicate":
      return text.phoneNumberSame;
    default:
      return null;
  }
}

function wait(seconds: number | null, text: Messages): string {
  if (seconds === null) {
    return text.tryAgainLater;
  }
  return seconds < 60
    ? text.tryAgainInSeconds(Math.ceil(seconds))
    : text.tryAgainInMinutes(Math.ceil(seconds / 60));
}

/**
 * The pages' own words for a failure, chosen by its code. The server's
 * `detail` is never shown.
 */
export function describe(failure: Failure, text: Messages): string {
  if (failure.unreachable) {
    return text.unreachable;
  }
  switch (failure.code) {
    case "authentication.too_many_attempts":
      return `${text.tooManyAttempts} ${wait(failure.retryAfterSeconds, text)}`;
    case "authentication.registration_closed":
      return text.registrationClosed;
    case "authentication.verification_token_invalid":
      return text.linkInvalid;
    case "session.device_proof_required":
      return text.browserProof;
    case "session.limit_reached":
      return text.sessionLimitReached;
    case "authentication.method_not_offered":
      return text.methodNotOffered;
    case "credential.hashing_overloaded":
      return text.serverBusy;
    case "credential.breach_check_unavailable":
      return text.passwordNotChecked;
    case "oauth.backchannel_assurance_unreachable":
      return text.backchannelUnreachable;
    case "oauth.backchannel_request_not_waiting":
      return text.backchannelGone;
    case "authentication.recent_sign_in_required":
      return text.recentSignInRequired;
    case "authentication.last_second_factor":
      return text.lastSecondFactor;
    case "credential.totp_code_wrong":
      return text.totpCodeWrong;
    case "credential.totp_enrollment_not_found":
    case "credential.hotp_enrollment_not_found":
      return text.enrollmentExpired;
    case "credential.hotp_code_wrong":
      return text.hotpCodeWrong;
    case "credential.hotp_not_found":
      return text.hotpNotFound;
    case "credential.hotp_unavailable":
      return text.hotpUnavailable;
    case "identity.phone_number_invalid":
      return text.phoneNumberInvalid;
    case "identity.phone_number_country_not_allowed":
      return text.phoneNumberCountryNotAllowed;
    case "identity.phone_number_not_found":
      return text.phoneNumberNotFound;
    case "authentication.phone_verification_not_found":
      return text.phoneVerificationNotFound;
    case "authentication.phone_verification_code_wrong":
      return text.phoneVerificationCodeWrong;
    case "authentication.enrollment_not_needed":
      return text.enrollmentNotNeeded;
    case "credential.webauthn_name_invalid":
      return text.keyNameInvalid;
    case "credential.webauthn_registration_refused":
    case "credential.webauthn_credential_exists":
    case "credential.webauthn_registration_not_found":
      return text.keyNoAnswer;
    case "session.not_found":
    case "oauth.application_not_signed_in":
      return text.sessionGone;
    case "federation.identity_already_linked":
      return text.noticeIdentityAlreadyLinked;
    case "federation.link_refused":
      return text.noticeLinkRefused;
    case "federation.last_way_in":
      return text.lastWayIn;
    case "federation.link_not_found":
      return text.linkGone;
    case "identity.deletion_not_confirmed":
      return text.deletionNotConfirmed;
    case "identity.invalid_transition":
      return text.deletionNotHere;
    default: {
      const quote = failure.requestId ? ` ${text.requestIdentifier(failure.requestId)}` : "";
      return text.somethingWentWrong + quote;
    }
  }
}
