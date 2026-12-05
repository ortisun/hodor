# parts

## Overview

The pieces the screens of the administration console share: the confirmation
dialog that follows the dangerous action ladder, the form of a set of
settings, why a change was refused, the display of a long identifier, the
field that chooses a user or a group by name, and the loading state of
anything fetched from the console interface. They are built on `@astryxdesign/core` components.

## Interface

- `Confirm.tsx:Confirm` - a form dialog (width 520) for an action of
  `../actions.ts:ACTIONS`. Props: `action`, `title`, `confirmLabel`, `typed`
  (optional text the person must type), `ready` (default `true`),
  `isDestructive` (default `true`, chooses the `destructive` or `primary`
  button), `onConfirm` (returns a promise), `onClose`, `text`, `children`. The
  header shows a `Ladder`; a failure shows as an error banner.
- `SettingsForm.tsx:SettingsForm` - a form dialog (width 600 unless given)
  for a set of settings or one entry of a list, for an action of
  `../actions.ts:ACTIONS`. Props: `action`, `title`, optional `lead`,
  `submitLabel`, `typed` (the name typed before saving at level 2 and above,
  such as the tenant's slug), `ready` (default `true`), `onSubmit` (returns a
  promise), `onLatest`, `onClose`, `text`, `children` (the fields), `width`.
  The header shows a `Ladder`; a failure shows through `FormFailure`. Every
  form of the console that changes settings uses it (docs/architecture/
  admin-console.md, "How a screen is built").
- `SettingsForm.tsx:linesIn(typed)` - the lines of a text area, trimmed,
  without the empty ones. `SettingsForm.tsx:wholeIn(typed)` - a whole number
  typed, or `null`.
- `download.ts:download(contents, fileName, type)` - saves text as a file
  of that type through the browser's download: a `Blob` URL, a link with
  `download` clicked, the URL revoked; the contents never go into the page,
  and a browser without `URL.createObjectURL` saves nothing.
  `download.ts:saveFile(name, contents)` - the same for a JSON file.
- `FormFailure.tsx:FormFailure` - an error banner titled
  `describe(failure, text)`, nothing when `failure` is `null`; for a stale
  failure (`412`) with `onLatest` given, a "Show the latest" button that
  calls it.
- `Confirm.tsx:Ladder` - four step marks filled up to the action's level, with
  `text.level(level)` and the words of what the dialog asks:
  `text.levelFriction[level]`, but `text.levelFriction[1]`, "confirm the
  consequence", for an action of level 2 and above when `typed` is not set,
  so that "type to confirm" shows only when the dialog asks for a typed
  name. `Confirm` and `SettingsForm` set `typed` when they ask for one.
- `Confirm.tsx:Consequence` - one list item, `what` beside a strong `value`.
- `Identifier.tsx:shortened(value)` - values of 14 characters or fewer
  unchanged; longer ones as the first 8 characters, an ellipsis and the last 4.
- `Identifier.tsx:Identifier` - shows a value whole or shortened, with the full
  value as its title and a button that copies it.
- `ShownOnce.tsx:ShownOnce` - a form dialog (width 560) with a new secret, a
  warning that it is shown this once, a copy button and `text.secretKept`,
  which calls `onClose`. Props: `secret`, `onClose`, `text`, and optional
  `title`, `lead` and `label` for a secret that is not a client's: an API key,
  an endpoint's signing secret.
  The secret is in an element with `data-testid="shown-once"`.
- `StepUp.tsx:StepUp` - a form dialog (width 480) in which the person proves
  who they are again (docs/architecture/admin-console.md, "A step-up inside
  the console"). Props: `client`, `text`, `reason` (`idle`, `recent` or
  `key`, which chooses the lead), `onDone(proven)` and `onSignOut`. It starts
  the step-up with `client.startStepUp()` and shows the step the answer
  names: a password, the code of an authenticator application, a security
  key or a passkey (through `../webauthn.ts:askAuthenticator`), or a
  recovery code, with the attempts left after a rejection. A failed
  step-up offers to start again; `console.step_up_unreachable` or a step it
  does not know offers to sign out and in again.
- `StepUp.tsx:reasonOf(failure)` - `recent` for `console.step_up_required`,
  `idle` otherwise.
- `ChooseByName.tsx:ChooseByName` - a typeahead that chooses a user or a
  group by name. Props: `kind` (`user` or `group`), `client`, `label`,
  optional `description` (the hint of its kind unless given), `value` and
  `onChange` (a `Chosen`, `{ id, label }`, or `null`), `text`. From two
  characters, 250 milliseconds after the last key, it asks
  `client.searchUsers` or `client.searchGroups` and offers what they answer,
  a user by name and primary address; an identifier typed or pasted whole
  is offered as it is, lowercased, without asking the server.
- `download.ts:download(contents, fileName, type)` - hands a text to the browser as a
  named file through a `Blob`; it does nothing where `URL.createObjectURL` is
  missing, as in the test environment.
- `Logo.tsx:Swatch({ color })` - a sample of a color: an `svg.console-swatch`
  whose square has the color as its `fill`, which the Content Security Policy
  allows where it allows no inline style; a dashed empty square for a color
  not written `#rrggbb` (`WRITTEN_COLOR`).
- `Logo.tsx:LogoShown({ logo, owner, text })` - `img.console-logo` from the
  logo's `address`, named `text.logoOf(owner)`, with its size; `text.noLogo`
  without one.
- `Logo.tsx:ChooseLogo({ action, title, send, onClose, text })` - a `Confirm`
  of level 1 with a file field taking `image/png`; a file larger than
  `LARGEST_LOGO_BYTES` (262,144) is refused before it is sent; `send` gets
  the file's bytes. `Logo.tsx:RemoveLogo` - the `Confirm` that removes one.
- `Loaded.tsx:Loading<T>` - `loading`, `failed` with a `Failure`, or `loaded`
  with a value.
- `Loaded.tsx:useLoaded(load)` - returns `[state, again, replace]`.
- `Loaded.tsx:asFailure(thrown)` - `thrown` if it is a `Failure`, otherwise
  `new Failure(null, 500)`.
- `Loaded.tsx:Waiting` - a spinner labelled `text.loading`.
- `Loaded.tsx:Failed` - an error banner titled `describe(failure, text)`, with
  a try-again button only when `again` is given.

## Invariants

- `Confirm.tsx:Confirm` asks for typing only when
  `ACTIONS[action].level >= 2` and `typed` is given; the action is allowed only
  when `ready` is true and, if typing is asked for, the trimmed input equals
  `typed` exactly.
- `Confirm.tsx:Confirm` cancels form submission, so Enter never confirms; only
  the button does, and it is disabled while busy or not allowed.
- `Confirm.tsx:Confirm` keeps the dialog open and shows the failure when
  `onConfirm` throws; when it succeeds the dialog does not close itself, the
  caller closes it.
- `SettingsForm.tsx:SettingsForm` saves on submit only when `ready` and, if
  typing is asked for, the trimmed input equals `typed`; the button is
  disabled otherwise and while busy. A failure keeps the form open with what
  was typed; busy ends after every submit, succeeded or not. The caller
  closes it.
- `StepUp.tsx:StepUp` calls `onDone(true)` only on a completed step-up;
  cancelling or closing calls `client.cancelStepUp()` and `onDone(false)`.
- `Loaded.tsx:useLoaded` starts in `loading`, settles to `loaded` or `failed`
  (through `asFailure`), drops results from runs that are no longer current,
  and loads again when `load` changes or `again()` is called; `again()` goes
  back to `loading` first. `replace(value)` sets `loaded` without a request.

## Side Effects

- `Identifier.tsx:Identifier` writes the full value to the clipboard through
  `useClipboard` from `@astryxdesign/core/hooks`.
- `Loaded.tsx:useLoaded` calls the caller's `load()` on mount and on each
  reload; the request itself is whatever `load` does (a `Client` method from
  `../client.ts`).
- `Confirm.tsx:Confirm` calls `onConfirm()` on the allowed confirm button and
  `onClose()` on cancel or when the dialog closes; `SettingsForm` calls
  `onSubmit()` and `onClose()` the same way, and `onLatest()` from its
  failure banner.
- `ChooseByName.tsx:ChooseByName` sends a search through the client for
  each query of two characters or more that is not an identifier.

## Verification

- Run from `frontend/admin-console`: `npm test` (Vitest; these parts are
  exercised through `App.test.tsx`, `clients.test.tsx`, `oauth.test.tsx`,
  `authorization.test.tsx`, `policies.test.tsx` and the tests of Issue-175's
  screens; `ChooseByName.test.tsx` holds the search from two characters and
  the identifier pasted whole).
