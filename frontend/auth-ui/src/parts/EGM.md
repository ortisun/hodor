# parts

## Overview

The building blocks every hosted page is made of: the frame, form, fields,
buttons, notices and text. Each one wraps an Astryx component from
`@astryxdesign/core` with the choices the pages share (large sizes, full
width, accessible roles). None of them talk to the server.

## Interface

- `Frame.tsx:Frame({ tenant, title, text, children })` - a `main.auth-page`
  holding a `section.auth-card` labelled by its heading, an Astryx `Card` with
  the brand's logo (`img.auth-brand-logo`, `alt=""`) when `useBrand()` has
  one, the line `{text.organization}: {name}`, `name` being the brand's name
  or else `tenant`, and an `h1` (`Heading level={1}`,
  `tabIndex={-1}`, class `auth-title`), then the children, then
  `PreferenceFields` at the end.
- `Brand.tsx:BrandContext` - a React context of `TenantDescription | null`
  (`../client.ts`), `null` by default, given by `Pages` (`../main.tsx`);
  `useBrand()` reads it and `useRegistrationOpen()` is its
  `registrationOpen`, `true` without a description (Decision 0129).
- `Preferences.tsx:PreferencesValue` - `{ language, appearance,
  chooseLanguage(locale), chooseAppearance(appearance) }`: the locale of the
  language shown, the `Appearance` of `../preferences.ts`, and the ways to
  choose them.
- `Preferences.tsx:PreferencesContext` - a React context of
  `PreferencesValue | null`, `null` by default. The root component `Pages`
  (`../main.tsx`) gives it.
- `Preferences.tsx:PreferenceFields({ text })` - a `div.auth-preferences`
  with two of the browser's own `select` fields, each in a
  `.auth-native-field` and named by its `label`: `language`
  (`text.languageLabel`), one option per catalog of `LANGUAGES`, each named
  in itself (`languageName`, with its own `lang`); and `appearance`
  (`text.appearanceLabel`) with `device`, `light` and `dark`
  (`appearanceDevice`, `appearanceLight`, `appearanceDark`). A choice calls
  `chooseLanguage` or `chooseAppearance` and is shown at once. Without the
  context it renders nothing, so a test of one page needs none.
- `Form.tsx:Form({ onSubmit, children })` - `<form method="post" noValidate>`
  with its children in a `VStack`.
- `Field.tsx:Field({ label, hint, error, name, type, autoComplete, autoFocus,
  verbatim, inputRef, value, onChange })` - an Astryx `TextInput`
  (`size="lg"`, `width="100%"`); `hint` becomes its description and `error`
  its detached error status. `type` is `"text" | "email" | "password"`,
  default `"text"`. `inputRef` is forwarded to the input.
- `Field.tsx:PasswordField({ text, ...field })` - a verbatim `Field` plus a
  `CheckboxInput` labelled `text.showPassword` that switches the field
  between `password` and `text`.
- `NativeField.tsx:ChoiceField({ label, hint, error, name, required, value,
  onChange, choices })` and `InputField({ ..., type, min, max })` - the
  fields the design system has no control for, in the browser's own: a
  `select` of `choices`, the first the empty one, and an `input` of type
  `number` (whole numbers, `min` and `max`) or `date`. The `label` names
  the control by `htmlFor`; the hint and the error are tied to it by
  `aria-describedby`, with `aria-invalid` and `aria-required`. Styled by
  `.auth-native-field` in `auth-ui.css`.
- `Submit.tsx:Submit({ label, busy, text, disabled })` - the primary submit `Button`;
  while `busy` its label is `text.working` and it shows loading; `disabled`
  (default `false`) keeps it from being pressed until the form holds what
  it asks for.
- `Submit.tsx:Action({ label, variant, busy, onClick })` - a non-submit
  `Button`, `variant` `"primary" | "secondary" | "ghost"` (default
  `"secondary"`).
- `Notice.tsx:Notice({ kind, children })` - an Astryx `Banner`; `kind`
  `"danger" | "success" | "info"` maps to status `error` / `success` /
  `info`.
- `Words.tsx:Words({ quiet, announced, children })` - a paragraph (`Text
  as="p"`), secondary color when `quiet`, `role="status"` when `announced`.
- `Words.tsx:PageLink({ href, children })` - an Astryx `Link` with
  `hasUnderline`.
- `QrCode.tsx:QrCode({ value, label })` - an `svg.auth-qr` with `role="img"`
  and `aria-label={label}`: one white `rect`, then a black `rect` per dark
  module of `modulesOf(value)` (`qrcode-generator`, type number 0, level `M`,
  byte mode), with a margin of four modules. No markup is made from text.
- `Words.tsx:Ways({ children })` - a `VStack as="ul"` with class `auth-ways`,
  for the other places a person may go.
- `Details.tsx:Details({ details, text })` - the authorization details of a
  request (Issue-197), nothing when there are none: a `div.auth-details` of
  one `section.auth-detail` per detail, labelled by the type's name, in the
  order the application sent them. Each has the name as an `h2`,
  `text.detailServer(resourceServer)`, the summary in a
  `p.auth-detail-summary` (a word part as text in a `span`, a value part in
  a `q.auth-detail-value`, a missing one as `text.detailNotGiven` in an
  `em.auth-detail-missing`), and a `details.auth-detail-sent` folded under
  `text.detailSent` with a `dl` of every member, its JSON pointer and its
  value. `displayFor(detail, text)` picks the words of `text.locale`, else
  English; `valueText(value)` writes a list joined with commas and a scalar
  as `String` does. The consent page, the device page and the account
  page's sign-ins waiting use it.

## Invariants

- `Frame` shows the brand's name and logo as text and an image, never as
  markup; the logo's address is one `Client` kept (`/tenants/{tenant}/branding/`).
- `Frame` focuses its heading whenever `title` or the name changes, so that a
  screen reader announces the new page state (comment on `Frame`).
- `Form` sets `noValidate`: what was typed is checked by the server, which
  answers in the person's language (comment on `Form`).
- `Notice` with `kind="danger"` has `role="alert"`, so failures are announced
  at once; other kinds have `role="status"`.
- `Field` with `verbatim` turns off auto-capitalization, auto-correction and
  spell checking; `PasswordField` is always verbatim.
- Inside text, a `PageLink` is underlined: it is told apart by more than its
  color (comment on `PageLink`).
- `PreferenceFields` sends nothing to the server; the design system has no
  select control, so the fields are the browser's own (comment on
  `PreferenceFields`).
- `Details` shows every value of the application as text in a `q` of its
  own, quoted, monospaced, isolated from the direction of the text around
  it and wrapped, so that a value never reads as the page's own words
  (Threat-OAuth-25); the names and the words of a summary are the tenant
  administrator's, also as text.
- No part sets an inline `style` attribute; `frontend/auth-ui/eslint.config.js`
  makes `style` and `dangerouslySetInnerHTML` lint errors.

## Side Effects

- `Frame` sets `document.title` to `` `${title} · ${name}` `` and moves
  keyboard focus to its heading.
- `PasswordField` keeps whether the password is shown in local React state.

## Verification

- Run from `frontend/auth-ui`: `npm test` (the parts are exercised by
  `../pages/pages.test.tsx`, and `Details` by `Details.test.tsx`), `npm run typecheck`, `npm run lint`.
