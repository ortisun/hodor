import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import type { AskedDetail, DetailDisplay, DetailValue } from "../client";
import type { Messages } from "../messages";

/** A value as text: a list joined with commas, anything else as JSON writes it. */
export function valueText(value: DetailValue): string {
  return Array.isArray(value) ? value.map((each) => String(each)).join(", ") : String(value);
}

/**
 * A value the application sent, set apart from the page's words: quoted,
 * monospaced, isolated from the direction of the text around it, and only
 * ever text.
 */
function Value({ value }: { value: DetailValue }) {
  return <q className="auth-detail-value">{valueText(value)}</q>;
}

/** The type's words in the page's language, otherwise in English. */
export function displayFor(detail: AskedDetail, text: Messages): DetailDisplay {
  return (
    detail.display[text.locale] ??
    detail.display["en"] ?? { name: detail.type, summary: [] }
  );
}

/**
 * One detail of a rich authorization request: the type's name as its
 * heading and the resource server's name, the summary with each value of
 * the application quoted in its place, and, folded under it, every value
 * the application sent by its path. Nothing of it is markup. See
 * docs/architecture/hosted-pages.md, "Asking for consent", and
 * Threat-OAuth-25 of docs/security/threat-model.md.
 */
function Detail({ detail, text }: { detail: AskedDetail; text: Messages }) {
  const { name, summary } = displayFor(detail, text);
  return (
    <section className="auth-detail" aria-label={name}>
      <Heading level={2}>{name}</Heading>
      <Text as="p" color="secondary">
        {text.detailServer(detail.resourceServer)}
      </Text>
      {summary.length === 0 ? null : (
        <p className="auth-detail-summary">
          {summary.map((part, index) =>
            part.kind === "text" ? (
              <span key={index}>{part.text}</span>
            ) : part.kind === "value" ? (
              <Value key={index} value={part.value} />
            ) : (
              <em key={index} className="auth-detail-missing">
                {text.detailNotGiven}
              </em>
            ),
          )}
        </p>
      )}
      {detail.members.length === 0 ? null : (
        <details className="auth-detail-sent">
          <summary>{text.detailSent}</summary>
          <dl className="auth-detail-members">
            {detail.members.map((member) => (
              <div key={member.pointer}>
                <dt className="auth-code">{member.pointer}</dt>
                <dd>
                  <Value value={member.value} />
                </dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </section>
  );
}

/**
 * The details of a request, each as a card of its own, in the order the
 * application sent them. The consent page, the device page and the
 * account page's sign-ins waiting show them alike.
 */
export function Details({ details, text }: { details: AskedDetail[]; text: Messages }) {
  if (details.length === 0) {
    return null;
  }
  return (
    <div className="auth-details">
      {details.map((detail, index) => (
        <Detail key={`${index}-${detail.type}`} detail={detail} text={text} />
      ))}
    </div>
  );
}
