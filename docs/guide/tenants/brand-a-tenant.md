# Brand a tenant

A tenant's hosted pages, where its people sign in, register, consent and manage their account, can show the tenant as itself: its name, its logo, its accent color, a sentence on the sign-in page and the language its pages fall back to. An organization of the tenant can have a logo too, shown on the consent page when an application asks on its behalf. Hodor checks every color against the contrast of the Web Content Accessibility Guidelines before it keeps it, and serves the logo itself ([the brand](../../architecture/contexts/tenant.md#the-brand), [Decision 0129](../../decisions/0129-a-tenants-brand.md)).

![How a tenant's brand reaches its pages: an administrator sets the brand through the administration interface, which checks the theme's contrast and writes the logo again, and stores both in the tenant; the hosted pages in the person's browser read the tenant's description, then load the logo and the theme's style sheet, both served by Hodor from the tenant's own addresses](../../images/diagrams/tenant-brand.svg)

1. You replace the brand. Hodor checks every pair of the theme's colors against level AA, and refuses a theme that breaks one.
2. You send the logo as a PNG file. Hodor decodes it and writes its pixels again as a new PNG.
3. Hodor keeps both with the tenant's data.
4. A page opens in a person's browser and reads the tenant's description.
5. The page loads the logo and the theme's style sheet from Hodor, under the tenant's own address.

## Before you begin

- A token whose role holds `branding:write` in your tenant, such as `tenant_administrator`; to read the brand, `branding:read`, which `tenant_auditor` holds too. An organization's logo needs `organizations:write`.
- A logo as a PNG file of at most 256 kibibytes and at most 1024 pixels on each side. The pages show it at most 48 pixels high, so a logo about 192 pixels high stays sharp on every screen. Export an SVG logo to PNG first: Hodor takes no other format.
- Your colors, written `#rrggbb`, for the light and the dark appearance of the pages.

## To set the name, the message, the language and the theme

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/branding \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{
    "name": "Acme",
    "default_language": "en",
    "sign_in_message": {
      "en": "Use your Acme account.",
      "pt-BR": "Use a sua conta da Acme."
    },
    "theme": {
      "light": { "accent": "#0b5cad", "text_on_accent": "#ffffff", "accent_text": "#0b5cad" },
      "dark": { "accent": "#4d9be6", "text_on_accent": "#0f1114", "accent_text": "#8cc0f2" }
    }
  }'
```

Every member is required: `PUT` replaces the brand whole. The answer is the brand as it is now. A person who opens a page after it sees it.

- **`name`** is the tenant's name, 1 to 100 characters, shown above every heading in place of the slug.
- **`default_language`** is `en` or `pt-BR`: the language of the pages for a person whose browser asks for neither. A person who chose a language on the pages keeps it.
- **`sign_in_message`** holds one sentence per language, at most 300 characters, shown under the heading of the sign-in page in that language. `{}` shows none.
- **`theme`** holds three colors for each appearance. `accent` paints the primary buttons and the focus ring; `text_on_accent` is the text on those buttons; `accent_text` paints links. `null` goes back to Hodor's colors.

### What the contrast must reach

| Pair | At least |
|---|---|
| `text_on_accent` on `accent` | 4.5 to 1 |
| `accent_text` on the pages' backgrounds: `#ffffff` and `#eff1f2` in the light appearance, `#181c20` and `#22262b` in the dark one | 4.5 to 1 |
| `accent` on the same backgrounds | 3 to 1 |

A theme below any of them is refused with `422` and `tenant.theme_contrast_too_low`, and nothing of the brand changes. The message names the first pair that fails:

```json
{
  "code": "tenant.theme_contrast_too_low",
  "detail": "in the light appearance, accent_text #7fb2c0 on the background #ffffff has a contrast of 2.32 to 1, below 4.5 to 1"
}
```

Darken that color in the light appearance, or lighten it in the dark one, and send the brand again. A dark accent in the light appearance usually needs a light text on it; a light accent in the dark appearance, a dark text.

An operator does the same from the command line, as Hodor itself:

```bash
hodor-cli tenant branding --slug acme --name "Acme" --default-language en \
  --sign-in-message en="Use your Acme account." --theme acme-theme.json
hodor-cli tenant branding --slug acme
```

`acme-theme.json` holds the `theme` member above, `{ "light": { … }, "dark": { … } }`. Without a change, the command prints the brand: `acme branding name Acme default-language en sign-in-messages en theme custom logo none`.

In the console, **Settings** shows the brand in a card of its own: **Change** opens its form, with a sample beside each color, and says a refusal with the pair the server names.

## To set the logo

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/branding/logo \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: image/png' \
  --data-binary @acme-logo.png
```

The answer is the logo Hodor keeps:

```json
{
  "sha256": "4b1c…e09a",
  "width": 192,
  "height": 48,
  "address": "/tenants/acme/branding/logos/4b1c…e09a.png",
  "changed_at": "2026-12-05T10:00:00Z"
}
```

Hodor decodes the file and writes its pixels again, so `sha256` is that of what Hodor wrote, not of your file, and whatever your file carried beside its pixels, its text, metadata or color profile, is gone. The pages show it from `address`, on your tenant's own host. A new logo replaces the one before; `DELETE /branding/logo` removes it.

From the command line, `hodor-cli tenant logo --slug acme --png acme-logo.png` sets it, and `hodor-cli tenant logo --slug acme --remove` removes it. In the console, the brand's card has **Choose a logo** and **Remove the logo**.

## To give an organization its logo

When an application [signs a person in for an organization](../../architecture/contexts/oauth.md#the-organization-of-a-sign-in), its consent page says "For Acme Corporation" with the organization's logo, when it has one:

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/organizations/<organization id>/logo \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: image/png' \
  --data-binary @acme-corporation.png
```

The rules are those of the tenant's logo. `hodor-cli tenant logo --slug acme --organization <organization id> --png acme-corporation.png` does the same, and the organization's page in the console has **Choose a logo**. Removing the organization removes its logo.

## To close registration on the pages

When the tenant does not accept registrations, its pages say so on their own: the sign-in page offers no link to register, and the registration page asks for nothing and says that the tenant creates its accounts. Close registration with `PUT /registration-policy` and `{ "registration": "closed" }`, or `hodor-cli tenant registration --slug acme --policy closed`, as [the policies for people](../people/set-the-policies-for-people.md) say; the pages show it from the next page a person opens.

## Security

- **Nothing you give runs.** The name and the message are shown as text. The logo is an image Hodor wrote. The theme is six colors, from which Hodor writes the style sheet; you never give a style sheet, a font or a script. The pages' [Content Security Policy](../../architecture/hosted-pages.md#content-security-policy) is the same for every tenant.
- **No other site learns of a visit.** The pages fetch the logo and the theme from Hodor, never from your site.
- **Every change is recorded** in the tenant's audit log: `tenant.branding_changed`, `tenant.logo_changed` and `tenant.logo_removed`, with who made it.
- **A brand does not prove who a tenant is.** On an installation shared by several tenants, the pages show what a tenant says it is. People should check the address of the page; a tenant on [its own verified domain](verify-a-domain.md) is easier to recognize.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `422` `tenant.theme_contrast_too_low` | A pair of colors is below level AA; the detail names it | Change the color it names, and send the brand again |
| `422` `tenant.theme_invalid` | A color not written `#rrggbb`, such as `#fff`, `#0b5cad80` or `blue`; or a color missing | Write every color with six hexadecimal digits, for both appearances |
| `422` `tenant.branding_invalid` | A language other than `en` and `pt-BR`, or a message that is empty, longer than 300 characters or holds a line break | Keep one sentence per language; remove the language instead of sending an empty message |
| `422` `tenant.logo_invalid` | Not a PNG, a PNG that does not decode, such as a truncated file, or one wider or higher than 1024 pixels | Export the logo again as PNG, at most 1024 pixels on each side |
| `413` `request.body_too_large` | The file is larger than 256 kibibytes | Export it smaller, or with fewer colors |
| The pages still show the old logo or colors | A page opened before the change | Open the page again: the description is read at every page |
| The pages show the slug instead of the name | The page could not read the tenant's description | Check that `GET /tenants/acme/interaction/tenant` answers; the pages fall back to the slug and Hodor's colors |

## Related

- [The tenant context: the brand](../../architecture/contexts/tenant.md#the-brand)
- [The administration interface: the brand](../../api/admin-api.md#the-brand)
- [The hosted pages: the tenant's brand](../../architecture/hosted-pages.md#the-tenants-brand)
- [Decision 0129](../../decisions/0129-a-tenants-brand.md)
