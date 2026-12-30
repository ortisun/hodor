# Decision 0129: A tenant's brand is its name, a PNG logo that Hodor decodes, writes again and serves itself, six colors checked for contrast from which Hodor writes the style sheet, a message on the sign-in page and a default language; an organization has a logo of its own, shown on the consent page

Status: Accepted (requested by the project owner's coordinator on 2026-12-05). It builds Issue-187 of [Milestone 25](../product/epics.md#milestone-25-tenants-of-their-own), the second part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Requirement-Tenancy-05 asks for a brand per tenant: a logo, colors, copy and a default language. Until now the hosted pages showed every tenant the same way, Hodor's colors with the tenant's slug above each heading, and always offered a link to register, even in a tenant that accepts no registrations.

The pages are strict about what they load ([their Content Security Policy](../architecture/hosted-pages.md#content-security-policy)): scripts, style sheets, fonts and images from Hodor's own origin only, no inline style, no inline script, and Trusted Types for scripts. A brand must fit inside that policy, not loosen it. Three things a tenant could give would each break it, or the people who see the pages:

- **A style sheet or a script of the tenant's.** A style sheet can read a page through selectors on attributes and load images from anywhere, which tells another site what a person typed or that they visited. A script can do anything the pages can.
- **A logo at the tenant's own address.** The browser would fetch it from another site at every visit, telling that site who visited, when and from where: a tracking pixel. The address could also change what it serves at any moment.
- **A logo of any image format.** An image Hodor serves as it was given carries whatever it holds: metadata, a second file appended to the first, or, for SVG, markup and script that run when the image is opened on its own.

And the epics ask more of the brand: a theme below level AA of the Web Content Accessibility Guidelines is refused with the pair named, and the organization a person signs in for is shown with its name and logo on the consent page.

## Decision

### What a brand is

A tenant's brand is:

| Part | What it is |
|---|---|
| Name | The tenant's display name, 1 to 100 characters, which the pages show in place of the slug |
| Logo | A PNG image, which the pages show above the name |
| Theme | Six colors, or none for Hodor's own |
| Message on the sign-in page | A sentence of at most 300 characters in each language of the pages, shown as text under the sign-in heading |
| Default language | `en` or `pt-BR`: the language of the pages for a person whose browser asks for none of the pages' languages |

An organization of the tenant has a logo of its own, kept as the tenant's is, and its name, which it already has.

### The logo is a PNG that Hodor writes again

- **PNG only.** A logo is sent as the PNG file itself, at most 256 kibibytes. It must decode whole, every chunk's checksum included, and be at most 1024 pixels wide and 1024 high.
- **Hodor writes it again.** The decoded pixels are written as a new PNG of 8-bit red, green, blue and alpha, holding the image's header, its data and its end and nothing else. No text chunk, no metadata, no color profile, no frame of an animation but the first, and nothing appended after the end survives: what is stored and served is pixels Hodor wrote.
- **SVG is refused**, and so is every other format. Sanitizing SVG means parsing a format that holds markup, styles, scripts, links and references to other files, and keeping up with every way a browser reads it; refusing it costs a tenant one export to PNG.
- **An address is refused.** A logo is never fetched from the tenant's site, neither by the browser nor by Hodor: the browser would tell that site of every visit, and Hodor fetching it would be one more address to guard against.
- **Hodor serves it**, from the tenant's own addresses, at `/tenants/{slug}/branding/logos/{sha256}.png`, named by the SHA-256 of the PNG it wrote. It is sent as `image/png` with `X-Content-Type-Options: nosniff`, a Content Security Policy of `default-src 'none'; sandbox`, `Cross-Origin-Resource-Policy: same-origin`, and cached for a year: a new logo has a new name. A name of another tenant's logo is not found.
- **It is kept in the database**, in `tenant.logo` (migration 0188), one row for the tenant's logo and one for each organization's, under row-level security. A logo is small, and a table keeps it with the tenant's other data: in its backups, its purge and its isolation, with no store of files to run beside PostgreSQL. An organization's logo goes with the organization, through a foreign key that removes it.

### The theme is colors, and Hodor writes the style sheet

- **A theme is six colors**, each written `#rrggbb`, for the two appearances of the pages:

  | Color | What it paints | Checked against, at least |
  |---|---|---|
  | `accent` | Primary buttons and the focus ring | Each background of its appearance, 3 to 1 (success criteria 1.4.11 and 2.4.13) |
  | `text_on_accent` | The text of a primary button | `accent` of its appearance, 4.5 to 1 (success criterion 1.4.3) |
  | `accent_text` | Links and words in the accent | Each background of its appearance, 4.5 to 1 (success criterion 1.4.3) |

  each given once for `light` and once for `dark`. The backgrounds are the Hodor theme's: `#ffffff` and `#eff1f2` in the light appearance, `#181c20` and `#22262b` in the dark one. A test of the pages holds them to the compiled theme.
- **Checked when it is saved.** A theme that breaks any pair is refused with `422` and `tenant.theme_contrast_too_low`, and the message names the first pair that fails: its appearance, its two colors and their ratio, such as "in the light appearance, accent_text #7fb2c0 on the background #ffffff has a contrast of 2.32 to 1, below 4.5 to 1". Nothing of a refused theme is kept. A color written another way, with an alpha, a name or a function, is refused as invalid, since a ratio with a transparent color depends on what is behind it.
- **Hodor writes the style sheet itself**, from the six colors, as custom properties of the Hodor theme on the element the theme is drawn on, and nothing else. It is served at `/tenants/{slug}/branding/theme/{tag}.css`, where the tag is the first 16 hexadecimal digits of the SHA-256 of the sheet, as `text/css`, cached for a year. The pages add it with a link element. The Content Security Policy does not change: the sheet comes from Hodor's origin, and no inline style is written. Since every value in it is three bytes Hodor wrote in hexadecimal, nothing a tenant gives can end a declaration, open a rule, load an image or name a selector.
- **A tenant never gives a style sheet**, a font, a script, a template or markup. The epics list a style sheet of a tenant's own as explicitly not in Milestone 25, and this decision keeps it out.

### The message, the name and the language

- **Shown as text.** The name, the message on the sign-in page and an organization's name are text, at most 100, 300 and 100 characters, without control characters; the pages show them as text, never as markup.
- **The default language comes after the browser's.** The pages show the language the person chose, then the first one an application asked for with `ui_locales` that they have, then the first of the browser's languages that they have, then the tenant's default language. It was English. Messages sent by email keep their own rule, the person's language; templates per tenant come with Issue-188.

### What the pages learn, and the closed registration

- **A public description**, `GET /tenants/{slug}/interaction/tenant`, answers without a session what the pages need before they show anything: the name, whether registration is `open` or `closed`, the default language, the message on the sign-in page in each language, and the addresses of the logo and of the theme's sheet. It holds nothing else of the tenant's settings.
- **A closed tenant hides registration.** The sign-in page shows no link to register when the description says `closed`, and the register page says the tenant creates accounts itself instead of asking for an address. The server's own refusal, `authentication.registration_closed`, stays: the pages only stop offering what would be refused.
- **The consent page names the organization.** When an application's request names an [organization](../architecture/contexts/oauth.md#the-organization-of-a-sign-in), `GET /interaction/consent` answers its name and the address of its logo, and the page shows them under the heading: "For Acme Corporation".

### Rights and surfaces

- Two new permissions: `branding:read`, which the tenant auditor holds, and `branding:write`. `GET` and `PUT /branding` read and replace the name, the theme, the message and the default language; `PUT` and `DELETE /branding/logo` set and remove the tenant's logo. An organization's logo is set and removed with `PUT` and `DELETE /organizations/{organization_id}/logo`, under `organizations:write`, and shown in `GET /organizations/{organization_id}`.
- The body of a logo is the PNG file, not JSON. Every other request of the public listener stays within 64 kibibytes; the two requests that set a logo are allowed 256.
- `hodor-cli tenant branding` reads and changes a brand, and `hodor-cli tenant logo` sets and removes a tenant's or an organization's logo.
- The console's screen of the tenant's settings gains a card for the brand, with a field to choose the logo's file; the screen of an organization, one for its logo.
- Events: `tenant.branding_changed`, with the name, the theme, the messages and the default language; `tenant.logo_changed`, with the organization, `null` for the tenant's own, and the logo's SHA-256 and size; `tenant.logo_removed`.

## Consequences

- Nothing a tenant gives runs as a script or a style: the policy of the pages is the same for every tenant, and the browser tests keep failing on any violation of it.
- A browser that opens a tenant's pages asks Hodor's origin for everything, the logo included. No other site learns of a visit.
- A tenant's colors are checked once, when saved, against Hodor's backgrounds. A later change of the Hodor theme's backgrounds must check the themes already saved, which the test of the pages points at by failing when the backgrounds move.
- A tenant whose logo is an SVG exports it to PNG first. A logo is at most 1024 pixels on each side and 256 kibibytes as sent, more than the pages need: they show it at most 48 pixels high.
- The theme changes the accent of the pages, not their layout, their font or their other colors. A tenant can look like itself, not like another product's sign-in page.
- A tenant on a shared installation can still name itself after another organization and use its logo: the pages show what a tenant says it is. The address bar shows the installation's host, or the tenant's own host once it [proved its domain](0123-verified-domains.md), and every change of a brand is in the tenant's audit log. This is written as a residual risk of the threat model.

## Alternatives considered

- **SVG, sanitized.** Set aside: a sanitizer of SVG is a parser of a format that carries scripts, styles and references, and its failures are cross-site scripting on Hodor's origin. PNG covers logos, and Hodor can check every byte of what it writes.
- **PNG kept as given, after checking its signature and size.** Set aside: a file that decodes as a PNG can carry text, metadata or another file after its end. Writing it again from its pixels is the only way to know what is served.
- **A logo at an HTTPS address of the tenant's**, as a registered client's `logo_uri` is. Set aside: it is a tracking pixel for the tenant's site, it changes without Hodor knowing, and the policy would have to allow images from anywhere for the pages of every tenant. A registered client's logo stays as it is, since OpenID Connect gives it as an address and the consent page says that nobody checked it.
- **A style sheet of the tenant's, checked by a list of allowed properties.** Set aside: CSS keeps growing, and a check of a language is the weakest point of a policy. The epics leave it out.
- **Colors applied by the pages' script**, setting custom properties on the page. Set aside: the pages write no style themselves, and a sheet written by the server is tested where it is made, cached and the same for every page.
- **A whole palette, or any token of the theme.** Set aside for now: every token is one more pair to check and one more way to make the pages look like another product. The accent is what a brand changes; more tokens can be added under the same rule.
- **Files of logos on a disk or in an object store.** Set aside: a second store to back up, purge and keep apart by tenant, for images of a few kilobytes.
- **The organization's logo in the identity context**, beside its name. Set aside: the identity context would need its own PNG decoder, and a logo is presentation, which the tenant context already holds for the tenant. One decoder, in one context, checks every logo.
