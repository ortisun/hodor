# Decision 0108: Diagrams are drawn with D2, not Mermaid

Status: Accepted (requested by the project owner on 2026-12-03). It supersedes the part of [Decision 0021](0021-documentation-site.md) that has the site draw Mermaid diagrams.

## Context

[Decision 0021](0021-documentation-site.md) made the documentation site and required that "Mermaid diagrams are drawn": the pages held Mermaid diagrams in fenced blocks, GitHub drew them, and the site loaded Mermaid at one exact version from `unpkg.com` to draw them too.

The owner asked for the documentation to be shaped like the guides of Amazon Web Services, with professional diagrams in that manner and not Mermaid. Mermaid lays a diagram out by itself and gives little control over it: its diagrams had no icons, no framed areas that say where things run, and no numbered steps tied to a list under the picture. Each page also styled its own, so no two looked alike.

What the diagrams must keep:

- **A diagram is reviewed as text.** A change to a diagram is a change to a source file in a pull request, read like code.
- **GitHub and the site need nothing to show it.** A page reads the same on both, and the site fetches nothing from elsewhere to draw it.
- **One style.** Every diagram uses the same icons, colours, areas and arrows.

## Decision

- **Every diagram is a D2 source**, `docs/diagrams/<name>.d2`, drawn by [D2](https://d2lang.com) at one pinned version into a picture, `docs/images/diagrams/<name>.svg`. The source and the picture are both committed, and a page shows the picture.
- **Every source imports one style**, `site/diagrams/style.d2`, and uses its classes and the icons of `site/diagrams/icons.json` only. The icons are drawn by `site/diagrams/make_icons.py` from [Lucide](https://lucide.dev)'s glyphs, under the ISC licence.
- **No page holds a Mermaid diagram**, and the site does not load Mermaid: `site/mkdocs.yml` has neither its script nor a `mermaid` fence. This holds for the root `README.md` too, which shows the same pictures by their path from the root.
- **The check is `python3 site/diagrams/render.py --check`**, with `site/diagrams/make_icons.py --check`, in the job "The diagrams are drawn from their sources" of the workflow "Documentation updated", on every pull request. It installs D2 at the pinned version, and fails when a picture is missing, out of date, or has no source.

How a diagram is drawn is in [the documentation site](../development/documentation-site.md#diagrams); the rules of the style and the kinds of diagram are in the skill `.claude/skills/hodor-documentation`.

## Consequences

- The diagrams look alike and like those of the guides of Amazon Web Services: icons coloured by what they stand for, framed areas, thin arrows, and numbered steps that a list under the picture explains.
- The site fetches nothing from elsewhere. The one thing it took from `unpkg.com`, Mermaid, is gone.
- Drawing a diagram needs D2 at the pinned version on the writer's machine. Another version draws other bytes, and the check fails.
- A picture is reviewed twice: its source in the diff, and the picture itself, which the writer looks at before committing it.
- A `mermaid` fence that comes back is not drawn anywhere on the site: it shows as its source, which a review sees.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Keep Mermaid, with a shared theme | Mermaid places everything itself: no icons, no areas that say where things run, no control over where an arrow goes. The owner asked for diagrams that are not Mermaid |
| Draw the diagrams by hand, in a drawing tool | The picture would not be reviewed as text, and a change would depend on one person's file and tool |
| Draw the pictures when the site is built, without committing them | GitHub would show nothing, since it does not run D2 |
| PlantUML or Graphviz | Both draw from text too. D2's classes, icons and framed areas gave the style asked for with the least of our own, and D2 is one binary, where PlantUML also needs Java |
