---
name: hodor-documentation
description: Write and illustrate Hodor's documentation the way the documentation of Amazon Web Services is written — a guide per capability with "What is", "How it works", concepts, getting started, task pages, security, quotas and troubleshooting, each with professional architecture diagrams drawn in D2 with Hodor's icon set and numbered steps, never Mermaid. Use for any page under docs/, for a feature that changes what a reader sees, for a new or changed diagram, when replacing a Mermaid diagram, when a pull request needs its documentation updated, or on "document this", "update the docs", "draw a diagram", "how it works page", "concepts page".
---

# Hodor's documentation, in the manner of AWS service guides

Hodor's documentation is a product of its own. A reader should be able to learn a capability
the way they learn an AWS service: what it is, how it works with a diagram whose numbered
steps match a numbered list, the concepts with their exact meaning, a first working example,
then one page per task, its security, its limits and what to do when it fails.

This skill adds two things to the project's rules (`CLAUDE.md`, `docs/development/conventions.md`,
and the user's `documentation-system` skill when it is installed): **the shape of the pages**
and **the diagrams**. It never overrides these rules of the project:

- **Every change of a specification and every feature updates the documentation**, in the same
  pull request, written before the code (docs commit first). The check "Documentation updated"
  fails a pull request that changes `crates/`, `apps/`, `migrations/`, `frontend/` or
  `deploy/` without changing `docs/` or the changelog; only a change no reader can see carries
  the label `documentation: unchanged`.
- **Pages are read on GitHub and on the site**: use what both draw (tables, pictures, GitHub's
  alerts `> [!NOTE]`), never the theme's tabs or `!!!` admonitions.
- **No abbreviations** in pages or comments: words in full; a protocol's own name (OAuth,
  OpenID Connect, SAML, SCIM, JWT, DPoP) is spelled out at its first use on a page when the
  existing pages do so.
- **One page owns each subject** and is edited in place: never a section "Update of …",
  never a second page beside the first.
- **What is not built is marked** where the reader meets it, with the issue that builds it.

## The shape of a capability's guide

A capability is something a reader uses: tenants, people and sign-in, applications and
OAuth, OpenID Connect, federation, multi-factor authentication, authorization, workloads and
service meshes, keys and certificates, webhooks and events, administration. Its guide is a
folder `docs/guide/<capability>/` with these pages, in this reading order (leave out a page
only when it would be empty, and say so in the folder's `README.md`):

| Page | File | The question it answers |
|---|---|---|
| What is | `README.md` | What is this capability, what is it for, what are its main features, how do I start |
| How it works | `how-it-works.md` | What happens, step by step, with a diagram whose numbered steps match a numbered list |
| Concepts | `concepts.md` | What does each term mean exactly, and how do the terms relate (a diagram of their relations) |
| Getting started | `getting-started.md` | The shortest path to a working result, with prerequisites, numbered steps and real output |
| Tasks | `<verb>-<object>.md` | How do I do one thing: create, configure, rotate, connect, remove |
| Security | `security.md` | What protects it, what an administrator must do, which threats of the threat model apply |
| Quotas and limits | `quotas.md` | Every limit, its default, whether it can be changed, and how |
| Monitoring | `monitoring.md` | Its metrics, logs, audit events and alerts |
| Troubleshooting | `troubleshooting.md` | Each symptom, its cause and its fix, as a table or one heading per symptom |

Reference material stays where it is: the administration interface in `docs/api/`, settings
and commands in their reference pages, the design of each part in `docs/architecture/`,
decisions in `docs/decisions/`. A guide page links to them; it does not copy them.

Templates for each page are in `templates/`. The patterns of AWS pages that make them easy to
read, and how each is written in Hodor's site, are in `reference/page-patterns.md`. Read it
once per session before writing a page.

## The diagrams

Every diagram is a D2 source in `docs/diagrams/<name>.d2` that imports the project's style,
drawn into `docs/images/diagrams/<name>.svg`, which the page shows. Both are committed.
**Never write a Mermaid diagram**: no page has one, and the site does not load it ([Decision 0108](../../../docs/decisions/0108-diagrams-are-drawn-with-d2.md)).

```d2
# What the diagram shows. Shown in docs/guide/oauth/how-it-works.md.
...@../../site/diagrams/style.d2

direction: right

person: Person in a browser {class: actor; icon: ../../site/diagrams/icons/browser.svg}
hodor: Hodor {
  class: hodor-area
  authorize: Authorization endpoint {class: hodor; icon: ../../site/diagrams/icons/hodor-server.svg}
}
person -> hodor.authorize: ① {class: step}
```

Then:

```bash
python3 site/diagrams/render.py <name>     # draws docs/images/diagrams/<name>.svg
python3 site/diagrams/render.py --check    # what continuous integration runs
```

and in the page:

```markdown
![How an application signs a person in: the browser, the application, Hodor's authorization
endpoint, its sign-in pages and its token endpoint](../../images/diagrams/authorization-code-flow.svg)

1. The person opens the application.
2. The application sends the person to Hodor's authorization endpoint, with a PKCE challenge.
```

The rules, the classes of the style, the icons and when to use which kind of diagram are in
`reference/diagrams.md`. The ones that matter most:

- **One idea per diagram**, at most about twelve icons. A second idea is a second diagram.
- **Numbered steps carry only the number** on the arrow (`①`, `②`, …); the words are in the
  numbered list right under the picture, which repeats every number in order.
- **Areas say where things run**: `hodor-area` for Hodor, `tenant-area` for one tenant's
  things, `cluster-area` for a Kubernetes cluster or a mesh, `outside-area` for anything
  outside Hodor.
- **Icons come from the set** in `site/diagrams/icons.json`; a new icon is added there (a
  Lucide glyph and a category) and drawn with `python3 site/diagrams/make_icons.py`.
- **Look at the picture before committing it.** On macOS:
  `qlmanage -t -s 1400 -o <scratch folder> docs/images/diagrams/<name>.svg`, then open the PNG.
  Arrows that cross labels, crowded icons or a jagged column mean the source must change
  (fewer arrows, arrows between areas instead of between icons, `grid-columns` in an area
  that no arrow enters).
- **The text alternative** of the image names every element and says what the diagram shows.

## When a pull request changes what a reader sees

1. Find the pages that own the subject: the capability's guide, the architecture page, the
   reference pages (administration interface, settings, commands, events), the threat model,
   the progress page, the changelog.
2. Edit each in place, before the code. A changed flow changes its diagram source and its
   numbered list together; re-draw with `render.py`.
3. A new capability gets its guide folder, its `README.md` line in `docs/README.md`, and its
   place in `site/mkdocs.yml` under "User guide".
4. Run `python3 site/diagrams/render.py --check`, `python3 site/diagrams/make_icons.py --check`
   and the site's strict build
   (`site/.venv/bin/mkdocs build -f site/mkdocs.yml --strict`, see
   `docs/development/documentation-site.md`).
5. Say in the pull request which pages and diagrams changed.

## Files of this skill

| File | What it is |
|---|---|
| `reference/page-patterns.md` | The AWS patterns: topic lists, prerequisites, procedures, callouts, tabs, examples, related links, and how each is written for the site |
| `reference/diagrams.md` | The diagram system: kinds of diagram, the style's classes, the icon categories, layout rules, review checklist |
| `templates/*.md` | A starting text for each page of a capability's guide |
| `site/diagrams/` (in the repository) | `style.d2`, `icons.json`, `make_icons.py`, `render.py`, the Lucide glyphs and their licence |
