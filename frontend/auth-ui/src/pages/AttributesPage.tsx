import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useEffect, useState } from "react";
import type { CustomAttribute, Failure } from "../client";
import { describe, type Messages } from "../messages";
import { Field } from "../parts/Field";
import { Form } from "../parts/Form";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { Submit } from "../parts/Submit";
import { PageLink, Ways, Words } from "../parts/Words";
import { asFailure, type PageProps } from "./shared";

/** The codes of a refusal that names one attribute: its detail starts with the name. */
const NAMING = ["identity.attribute_invalid", "identity.attribute_required", "identity.attribute_not_editable"];

/** The attribute a refusal names, and whether it was left without a value. */
function refusedAttribute(failure: Failure, attributes: CustomAttribute[]): { name: string; missing: boolean } | null {
  if (failure.code === null || !NAMING.includes(failure.code)) {
    return null;
  }
  const named = failure.detail?.split(" ")[0] ?? "";
  return attributes.some((attribute) => attribute.name === named)
    ? { name: named, missing: failure.code === "identity.attribute_required" }
    : null;
}

/** What helps the person write a value its attribute takes. */
function hintOf(attribute: CustomAttribute, text: Messages): string | undefined {
  const hints: string[] = [];
  if (attribute.required) {
    hints.push(text.attributeRequired);
  }
  switch (attribute.type) {
    case "text":
      if (attribute.allowedValues.length > 0) {
        hints.push(text.attributeOneOf(attribute.allowedValues.join(", ")));
      } else if (attribute.maxLength !== null) {
        hints.push(text.attributeAtMost(attribute.maxLength));
      }
      break;
    case "integer":
      hints.push(
        attribute.minimum !== null || attribute.maximum !== null
          ? text.attributeBetween(String(attribute.minimum ?? "…"), String(attribute.maximum ?? "…"))
          : text.attributeWholeNumber,
      );
      break;
    case "date":
      hints.push(text.attributeDate);
      break;
    case "boolean":
      break;
  }
  return hints.length > 0 ? hints.join(" ") : undefined;
}

/** A value as the page shows it, for an attribute the person cannot change. */
function shown(attribute: CustomAttribute, text: Messages): string {
  if (attribute.value === "") {
    return text.attributeNotSet;
  }
  if (attribute.type === "boolean") {
    return attribute.value === "true" ? text.attributeYes : text.attributeNo;
  }
  return attribute.value;
}

/**
 * What the person's organization keeps about them beyond their profile: the
 * tenant's custom attributes. The person changes those the tenant lets them;
 * the others are shown, and the server refuses any change of them.
 */
export function AttributesPage({ tenant, client, text, go, path }: PageProps) {
  const [attributes, setAttributes] = useState<CustomAttribute[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [wrong, setWrong] = useState<{ name: string; missing: boolean } | null>(null);

  useEffect(() => {
    let current = true;
    const load = async (): Promise<CustomAttribute[] | null> =>
      (await client.session()) === null ? null : client.attributes();
    load().then(
      (found) => {
        if (!current) {
          return;
        }
        if (found === null) {
          go("sign-in");
        } else {
          setAttributes(found);
        }
      },
      (thrown: unknown) => {
        if (current) {
          setFailure(asFailure(thrown));
        }
      },
    );
    return () => {
      current = false;
    };
  }, [client, go]);

  function change(name: string, value: string) {
    setAttributes((now) => now?.map((attribute) => (attribute.name === name ? { ...attribute, value } : attribute)) ?? null);
  }

  async function save(event: FormEvent) {
    event.preventDefault();
    if (busy || attributes === null) {
      return;
    }
    setBusy(true);
    setSaved(false);
    setFailure(null);
    setWrong(null);
    try {
      setAttributes(await client.saveAttributes(attributes));
      setSaved(true);
    } catch (thrown) {
      const failed = asFailure(thrown);
      if (failed.status === 401) {
        go("sign-in");
        return;
      }
      const named = refusedAttribute(failed, attributes);
      if (named !== null) {
        setWrong(named);
      } else {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  const editable = attributes?.filter((attribute) => attribute.editable) ?? [];
  const kept = attributes?.filter((attribute) => !attribute.editable) ?? [];
  return (
    <Frame tenant={tenant} title={attributes !== null ? text.attributesTitle : text.loading} text={text}>
      {failure !== null ? <Notice kind="danger">{describe(failure, text)}</Notice> : null}
      {saved ? <Notice kind="success">{text.attributesSaved}</Notice> : null}
      {attributes !== null ? (
        <>
          <Words quiet>{attributes.length > 0 ? text.attributesLead : text.attributesNone}</Words>
          {kept.length > 0 ? (
            <VStack as="dl" gap={2} className="auth-fieldset">
              {kept.map((attribute) => (
                <div key={attribute.name}>
                  <dt>{attribute.displayName}</dt>
                  <dd>
                    {shown(attribute, text)}{" "}
                    <Words quiet>
                      {wrong?.name === attribute.name
                        ? text.attributeInvalid(attribute.displayName)
                        : text.attributeKeptByOrganization}
                    </Words>
                  </dd>
                </div>
              ))}
            </VStack>
          ) : null}
          {editable.length > 0 ? (
            <Form onSubmit={(event) => void save(event)}>
              {editable.map((attribute) => {
                const error =
                  wrong?.name === attribute.name
                    ? wrong.missing
                      ? text.attributeMissing(attribute.displayName)
                      : text.attributeInvalid(attribute.displayName)
                    : null;
                return attribute.type === "boolean" ? (
                  <VStack gap={1} key={attribute.name}>
                    <CheckboxInput
                      label={attribute.displayName}
                      value={attribute.value === "true"}
                      onChange={(checked: boolean) => change(attribute.name, checked ? "true" : "false")}
                    />
                    {error !== null ? <Words>{error}</Words> : null}
                  </VStack>
                ) : (
                  <Field
                    key={attribute.name}
                    label={attribute.displayName}
                    hint={hintOf(attribute, text)}
                    name={attribute.name}
                    autoComplete="off"
                    verbatim
                    value={attribute.value}
                    error={error}
                    onChange={(value) => change(attribute.name, value)}
                  />
                );
              })}
              <Submit label={text.attributesSave} busy={busy} text={text} />
            </Form>
          ) : null}
          <Ways>
            <li>
              <PageLink href={path("account")}>{text.backToAccount}</PageLink>
            </li>
          </Ways>
        </>
      ) : null}
    </Frame>
  );
}
