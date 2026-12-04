# Hodor's diagrams

The diagrams look like the architecture diagrams of AWS documentation: flat square icons in
the colour of their category with their name underneath, framed areas that say where things
run, thin orthogonal arrows, and numbered steps in circles that a numbered list under the
picture explains. They are drawn by [D2](https://d2lang.com) from text, so a diagram is
reviewed in a pull request like code and drawn the same way every time.

## Where things are

| Path | What it is |
|---|---|
| `docs/diagrams/<name>.d2` | The source of one diagram. Its first comment says what it shows and which pages show it |
| `docs/images/diagrams/<name>.svg` | The picture, drawn by `render.py`, committed, shown by the pages |
| `site/diagrams/style.d2` | The classes every diagram uses: imported, never copied |
| `site/diagrams/icons.json` | The icon set: each icon's Lucide glyph and category, and each category's colours |
| `site/diagrams/icons/<icon>.svg` | The icon tiles, drawn by `make_icons.py` from `icons.json` |
| `site/diagrams/lucide/` | The Lucide glyphs used (ISC licence, `LICENSE` beside them) |
| `site/diagrams/render.py` | Draws every diagram, or checks that every picture is current (`--check`) |

D2 is pinned at the version in `render.py` (`D2_VERSION`): install that version
(`brew install d2` on macOS, or the release archive on Linux), because another version draws
other bytes and fails the check.

## Kinds of diagram, and which to use

| Kind | Shows | Use it in | Layout |
|---|---|---|---|
| **Context** | Hodor as one area, who uses it on one side and what it calls on the other | "What is" pages, the overview | `direction: right`; arrows between areas, one label each |
| **How it works** | The parts a request goes through, in order, with numbered steps | "How it works" pages, tutorials | `direction: right`; arrows between icons, `①`, `②`… only |
| **Deployment** | Where each part runs: clusters, nodes, meshes, databases, the internet | Installation and operations pages | areas nested from outside in: internet, load balancer, cluster, Hodor |
| **States** | The states of a lifecycle and what moves between them | Concepts and architecture pages | `direction: down`; `box` states, `start` and `end`, arrows labelled with the command |
| **Relations** | How the concepts relate: holds, belongs to, refers to | Concepts pages | `direction: down`; `box` shapes or icons; arrows labelled with the verb |
| **Sequence** | Messages over time between a few participants | Protocol pages, when order and replies both matter | `shape: sequence_diagram` with the style's colours |

Prefer "how it works" over a sequence diagram: it shows where things are as well as what
happens. Use a sequence diagram when replies and their order are the point (a protocol
exchange of more than one round trip between two or three parties).

## The classes of the style

| Class | For | Looks like |
|---|---|---|
| `hodor` | A part of Hodor | The icon, its name in bold underneath |
| `actor` | A person, an application, a store, an outside service | The icon, its name underneath |
| `box` | A step, a record, a message, something without an icon | A white rectangle with a thin grey border |
| `note` | A remark beside the drawing | A page shape in the colours of a note callout |
| `hodor-area` | Hodor itself | A teal frame on a light teal ground, its name at the top left |
| `tenant-area` | What belongs to one tenant | A dashed teal frame |
| `cluster-area` | A Kubernetes cluster, a node, a mesh | A purple frame on a light purple ground |
| `outside-area` | Anything outside Hodor, grouped | A dashed grey frame |
| `flow` | An arrow with a short label | Grey, two pixels |
| `step` | An arrow of a numbered sequence | Teal, its label only the circled number |
| `optional` | Something that happens only in some installations | Dashed grey |
| `start`, `end` | Where the states of a lifecycle start and end, with an empty label (`start: "" {class: start}`) | A dot; a ringed dot |
| `participant` | Added to `hodor` or `actor` in a sequence diagram (`class: [actor; participant]`) | A thin, grey, dashed lifeline |
| `reply` | An answer in a sequence diagram, back to whoever asked | Dashed grey |
| `sequence-group` | A group of messages in a sequence diagram: one of two alternatives, one transaction | A dashed grey frame, its name at the top left |
| `record` | A record of the domain model or a table, drawn as `sql_table` | A teal header with the name, then one row per field and operation |
| `row` | Lines boxes up in a row, with `direction: right`, without a frame of its own | Nothing |

The circled numbers are the characters `①②③④⑤⑥⑦⑧⑨⑩⑪⑫`. More than twelve steps is
two diagrams.

## The icons

Each icon is a 64 by 64 tile with rounded corners, coloured by its category, with a white
glyph. The categories, and what each means, are in `icons.json`:

| Category | Colour | For |
|---|---|---|
| `hodor` | Teal | A part of Hodor: the server, the worker, the command line, the hosted pages, the consoles |
| `people` | Dark slate | A person, administrators, operators |
| `application` | Orange | Applications, clients, workloads, agents, resource servers, browsers |
| `data` | Blue | PostgreSQL, Redis, the outbox |
| `security` | Red | Keys, certificates, authorities, policies, tokens, key management services |
| `integration` | Pink | Webhooks, email, events, SCIM clients |
| `network` | Purple | Meshes, proxies, load balancers |
| `external` | Grey | Identity providers, directories, other clouds |
| `observability` | Green | Audit, telemetry, security events |

To add an icon: choose a glyph among the Lucide icons (`npm pack lucide-static` gives all of
them), copy its SVG into `site/diagrams/lucide/`, add a line to `icons.json`, run
`python3 site/diagrams/make_icons.py`. Never draw or edit a tile by hand, and never use the
icons of a cloud provider or another product: Hodor's diagrams are about Hodor.

## Layout rules

1. **Left to right** for flows (`direction: right`); top to bottom only for relations.
2. **Arrows between areas** when several things on one side talk to one thing: one arrow and
   one label instead of a fan of crossing arrows.
3. **`grid-columns` aligns icons** in an area that no arrow enters (a list of users, of
   outside services). Never put `grid-columns` on an area whose icons arrows reach: grid
   edges are drawn straight and cross.
4. **Labels are short**: two to six words on an arrow, one to four words under an icon.
   Explanations go in the page's text.
5. **No colour outside the style.** A diagram that needs a new kind of thing needs a class
   in `style.d2`, added for every diagram.
6. **Names match the pages**: the label of an icon is the name the text uses.

## Checking a diagram before it is committed

Draw it, then look at it as a browser draws it:

```bash
python3 site/diagrams/render.py <name>
qlmanage -t -s 1400 -o "$TMPDIR" docs/images/diagrams/<name>.svg   # macOS: WebKit draws it
```

Open the PNG and check:

- [ ] Every arrow is clear of every label, and no two arrows cross where it can be avoided.
- [ ] Icons in a column or row line up.
- [ ] Every number on an arrow is in the list under the picture, in order, and the list has no
      other number.
- [ ] Every name on the picture is the word the page uses.
- [ ] Nothing is smaller than the other labels, and the picture is readable at the page's width.
- [ ] `python3 site/diagrams/render.py --check` passes.

## Mermaid is gone

No page of the repository has a Mermaid diagram, `docs/` and the root `README.md` included,
and the site no longer loads Mermaid: `site/mkdocs.yml` has neither its script nor a `mermaid`
fence, so a fence marked `mermaid` shows as its source. Mermaid must not come back, on a page or
in the site's configuration ([Decision 0108](../../../../docs/decisions/0108-diagrams-are-drawn-with-d2.md)).
Every diagram is a D2 source drawn into a picture, as above. The root `README.md` shows a
picture by its path from the root, `docs/images/diagrams/<name>.svg`.

To replace a Mermaid diagram brought from elsewhere:

1. Read the diagram and the text around it: find the one idea it shows. If it shows two, make
   two diagrams.
2. Choose the kind of diagram above, write `docs/diagrams/<name>.d2`, name it after what it
   shows (`authorization-code-flow`, not `oauth-diagram-1`).
3. Replace the fenced block with the image and, for steps, the numbered list.
4. Check the picture as above, then remove nothing else from the page.
