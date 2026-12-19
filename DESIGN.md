# Zega Guard console

## Direction contract

**Thesis.** Give the operator one continuous surface for reading recent activity and opening the evidence behind it.

**Visual language.** Use the Stealth Carbon base with cool slate borders and primary controls, short headers, and compact status labels. Use red for critical events and containment, amber for review, and green for normal or connected states. Reserve monospace for measurements and identifiers.

**Workflow.** Start with an interactive activity timeline and a service context column. Keep the incident table close to the chart. Use shared panel, toolbar, and form structure across topology, access, analysis, and audit. Provide a keyboard-accessible command menu.

**First viewport.** A workspace rail and top command bar lead into a single status strip. The activity timeline occupies the largest region. Selecting a time bucket exposes its actual counts.

**Form.** Code-first operator console. Seed none (pinned) for the project-required Stealth Carbon palette and the user’s whole-console redesign.

**Finish.** “unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance”

## Interaction and surface rules

- Provide keyboard focus, explicit selected states, and readable empty and unavailable states.
- Collapse mobile navigation into the top bar and preserve readable tables through local scrolling.
- Use brief view, dialog, and route transitions with transform and opacity. With reduced motion, keep the short opacity feedback and remove movement. Keep data marks proportional to actual recorded counts.
- The activity timeline uses the most recent 200 operational records and labels that limit.
