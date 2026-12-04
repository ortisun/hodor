// The copy of security alerts and audit streams, in English, spread into `en.ts` (Issue-175).

export const enAlerts = {
  securityAlerts: "Security alerts",
  auditStreams: "Audit streams",

  // Security alerts: the tenant's contacts and each alert on or off.
  securityAlertsLead:
    "Who hears at once when someone does something to the tenant that its security team should know, and which alerts are sent.",
  securityContactsTitle: "Security contacts",
  securityContactsLead: "Each address receives every alert that is on, by email. A team's shared mailbox is the usual one.",
  noSecurityContacts: "No security contacts",
  noSecurityContactsHint:
    "Alerts reach only the endpoints subscribed to webhooks.alert_raised, and the audit log, until you name a contact.",
  alertsTitle: "Alerts",
  alertsLead:
    "Each alert is raised once for each event that raises it: by email to the contacts, and by webhook to the endpoints subscribed to webhooks.alert_raised. Every alert raised is in the audit log.",
  columnAlert: "Alert",
  columnSeverity: "Severity",
  columnRaisedBy: "Raised by",
  columnAlertState: "State",
  alertOn: "On",
  alertOff: "Off",
  alertNames: {
    administrator_role_given: "An administrator role given",
    key_revoked: "A key revoked",
    policy_published: "A policy published",
    break_glass_account_used: "A break-glass account used",
    posture_worsened: "The security posture worse",
  } as Record<string, string>,
  changeAlerts: "Change alerts",
  changeAlertsTitle: "Security contacts and alerts",
  securityContactsLabel: "Security contacts",
  securityContactsHint: "One email address a line, at most 10.",
  securityContactsTooMany: "Give at most 10 addresses.",
  alertsOnLabel: "Alerts that are sent",
  changeAlertsConsequence:
    "A contact removed receives no more alerts, and an alert turned off is no longer sent, by email or by webhook. Alerts raised stay in the audit log.",
  saveAlerts: "Save alerts",
  alertsSaved: "The security alerts are saved.",

  // Audit streams.
  auditStreamsLead:
    "Each stream sends the audit log, in order and as it is written, to a security event management system. A stream that fails holds its place and drops nothing.",
  makeAuditStream: "Make a stream",
  noAuditStreams: "No audit streams",
  noAuditStreamsHint: "Make one to send the audit log to your security event management system.",
  columnFormat: "Format",
  columnPlace: "Place",
  columnLastDelivered: "Last delivered",
  auditStreamFormats: {
    syslog: "Syslog over TLS",
    json_lines: "JSON lines over HTTPS",
  } as Record<string, string>,
  auditStreamFormatHints: {
    syslog: "One RFC 5424 message for each record, over TLS, to a collector at host:port.",
    json_lines: "One signed POST of up to 100 records, one a line, to an HTTPS address. Its secret is shown once.",
  } as Record<string, string>,
  auditStreamStatus: {
    delivering: "Delivering",
    failing: "Failing",
  } as Record<string, string>,
  failingSinceShort: (when: string) => `Since ${when}`,
  neverDelivered: "Never",
  auditStreamTitle: "Audit stream",
  auditStreamFormatLabel: "Format",
  auditStreamAddressLabel: "Address",
  auditStreamAddressHints: {
    syslog: "host:port, such as siem.example.com:6514.",
    json_lines: "An HTTPS address, such as https://siem.example.com/hodor.",
  } as Record<string, string>,
  auditStreamAuthorityLabel: "Certificate authority",
  auditStreamAuthorityHint:
    "1 to 4 certificates in PEM. The receiver's certificate is then checked only against them; left empty, against the operating system's roots.",
  auditStreamAuthorityNone: "The operating system's roots",
  makeAuditStreamTitle: "Make an audit stream",
  makeAuditStreamConsequence:
    "Every record written from now on leaves Hodor for this address. The records written before are an export of the audit log.",
  makeAuditStreamSubmit: "Make stream",
  auditStreamMade: "The stream is made.",
  auditStreamDeliveryTitle: "Delivery",
  auditStreamDeliveryLead: "The stream sends what is recorded after its place, and moves its place when the receiver takes a batch.",
  auditStreamPlaceLabel: "Place: the last record delivered",
  auditStreamAttemptsLabel: "Failed attempts in a row",
  auditStreamNextAttemptLabel: "Next attempt",
  auditStreamNotDue: "When records are written",
  auditStreamLastErrorLabel: "Last error",
  auditStreamFailingSinceLabel: "Failing since",
  auditStreamLastDeliveredLabel: "Last delivered",
  auditStreamFailingTitle: (since: string) => `This stream has been failing since ${since}`,
  auditStreamFailingLead:
    "It failed eight times in a row, holds its place and drops nothing; it is tried again every hour. Fix the receiver, then try it now.",
  auditStreamNeverChanges:
    "A stream's address and format never change: to move it, make a new one, then remove this one.",
  retryAuditStream: "Try now",
  retryAuditStreamTitle: "Try the stream now",
  retryAuditStreamLead: "The stream sends at once from its place, whatever its status.",
  auditStreamRetried: "The stream is tried now.",
  rotateAuditStreamSecret: "Rotate secret",
  rotateAuditStreamSecretTitle: "Rotate the stream's signing secret",
  removeAuditStream: "Remove stream",
  removeAuditStreamTitle: "Remove this audit stream",
  removeAuditStreamWhat: "Records written after its place",
  removeAuditStreamValue: "No longer sent there; they stay in the audit log",
  removeAuditStreamSecretsWhat: "Its signing secrets",
  removeAuditStreamSecretsValue: "Removed with it",
  auditStreamRemoved: "The stream is removed.",
};

/** What the server's refusals of these screens mean, by code. */
export const enAlertsInvalid: Record<string, string> = {
  "webhooks.security_contacts_invalid":
    "Give at most 10 contacts, each an email address once, with one @ and no space.",
  "webhooks.alert_unknown": "An alert is not one of the five.",
  "webhooks.audit_stream_not_found": "This tenant has no such stream.",
  "webhooks.too_many_audit_streams": "A tenant has at most 5 streams. Remove one first.",
  "webhooks.audit_stream_without_secret": "A syslog stream has no secret to rotate.",
  "webhooks.audit_stream_format_unknown": "Choose syslog over TLS or JSON lines over HTTPS.",
  "webhooks.audit_stream_address_invalid":
    "The address breaks its format's rule: host:port for syslog, an HTTPS address of at most 1000 characters for JSON lines.",
  "webhooks.audit_stream_address_forbidden": "The address leads somewhere Hodor may not call: it must be public.",
  "webhooks.audit_stream_address_unresolvable": "The address's name does not resolve to any address.",
  "webhooks.audit_stream_certificate_authority_invalid":
    "The certificate authority must be 1 to 4 certificates in PEM, and is only for syslog.",
};
