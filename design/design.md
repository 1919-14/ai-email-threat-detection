# Hand-Drawn Design System

This is the frontend design system for the AI-Powered Email Threat Detection, Geolocation & Forensic
Intelligence Platform. Every frontend screen, component and test must follow it. The goal is a
sketchbook / sticky-note / napkin-diagram feel that still stays readable for a security analyst under
pressure.

# Design Philosophy

The Hand-Drawn design style celebrates authentic imperfection and human touch in a digital world. It
rejects the clinical precision of modern UI design in favor of organic, playful irregularity that
evokes sketches on paper, sticky notes on a wall, and napkin diagrams from a brainstorming session.

**Core Principles:**

- **No Straight Lines**: Every border, shape, and container uses irregular border-radius values to
  create wobbly, hand-drawn edges that reject geometric perfection.
- **Authentic Texture**: The design layer paper grain, dot patterns, and subtle background textures to
  simulate physical media (notebook paper, post-its, sketch pads).
- **Playful Rotation**: Elements are deliberately tilted using small rotation transforms (-2deg to 2deg)
  to break rigid grid alignment and create casual energy.
- **Hard Offset Shadows**: Reject soft blur shadows entirely. Use solid, offset box-shadows
  (`4px 4px 0px`) to create a cut-paper, layered collage aesthetic.
- **Handwritten Typography**: Use exclusively handwritten or marker-style fonts (`Kalam`,
  `Patrick Hand`) that feel human and approachable, never corporate or sterile.
- **Scribbled Decoration**: Add visual flourishes like dashed lines, hand-drawn arrows, tape effects,
  thumbtacks, and irregular shapes to reinforce the sketched aesthetic.
- **Limited Color Palette**: Stick to pencil blacks, paper whites, correction marker red, and post-it
  yellow for bold but cohesive simplicity.
- **Intentional Messiness**: Embrace overlap, asymmetry, and visual "mistakes" that make the design
  feel spontaneous and creative rather than manufactured.

**Emotional Intent:**

This style should feel approachable, creative, human-centered, and fun. It lowers barriers and invites
interaction by appearing unfinished and work-in-progress, making users feel like collaborators rather
than consumers. Perfect for creative tools, brainstorming platforms, educational content, or any product
that wants to emphasize human creativity over corporate polish.

# Design Token System

## Colors (Single Palette - Light Mode)

| Token | Hex | Name | Usage |
|---|---|---|---|
| Background | `#fdfbf7` | Warm Paper | Page background |
| Foreground | `#2d2d2d` | Soft Pencil Black | Text, borders (never pure black) |
| Muted | `#e5e0d8` | Old Paper / Erased Pencil | Secondary surfaces, dots, secondary buttons |
| Accent | `#ff4d4d` | Red Correction Marker | Primary hover fill, alerts, pins |
| Border | `#2d2d2d` | Pencil Lead | All outlines |
| Secondary Accent | `#2d5da1` | Blue Ballpoint Pen | Focus rings, links, secondary hover |
| Card | `#ffffff` | Paper White | Card surfaces |
| Post-it | `#fff9c4` | Post-it Yellow | Feature / highlight cards |

Risk-level colors stay inside this palette: low = blue ballpoint, medium = post-it yellow, high =
correction red, critical = correction red on a filled/dashed treatment (never introduce new hues).

## Typography

- **Headings**: `Kalam` (wght 700) — looks like a thick felt-tip marker.
- **Body**: `Patrick Hand` (wght 400) — legible but distinctly handwritten.
- **Scale**: Large and readable. Headings should vary in size dramatically to look like emphasized
  notes.
- **Loading**: Bundle the fonts locally in `frontend/public/fonts` (woff2) via `@font-face` so the
  dashboard works offline and in CI without Google Fonts; fall back to `cursive`.

## Radius & Border

- **Wobbly Borders**: CRITICAL. Do NOT use standard `rounded-*` classes alone.
- **Technique**: Use inline `style={{ borderRadius: ... }}` with multiple values to create irregular
  organic ellipses.
- Example: `border-radius: 255px 15px 225px 15px / 15px 225px 15px 255px;`
- Store reusable radius values in config as `wobbly` and `wobblyMd`.
- **Border Width**: Thick and variable. `border-2` is the minimum. Use `border-[3px]` or `border-4`
  for emphasis.
- **Style**: `border-solid` is default for most elements. Use `border-dashed` for secondary elements,
  dividers, and sketchy overlays.

```ts
// frontend/src/theme/tokens.ts
export const wobbly = '255px 15px 225px 15px / 15px 225px 15px 255px';
export const wobblyMd = '15px 255px 15px 225px / 225px 15px 255px 15px';
export const wobblySm = '125px 10px 115px 10px / 10px 115px 10px 125px';
```

## Shadows / Effects

- **Hard Offset Shadows**: No blur. Just a solid offset to create a cut-paper, layered collage
  aesthetic.
  - Standard: `box-shadow: 4px 4px 0px 0px #2d2d2d;`
  - Emphasized: `box-shadow: 8px 8px 0px 0px #2d2d2d;`
  - Card base: `3px 3px 0px 0px rgba(45, 45, 45, 0.1)`
  - Hover state: reduce offset to `2px 2px` (or grow to `6px 6px` for lift effects) — never blur.
- **Paper Texture**: `radial-gradient` dot pattern on body background:
  - `backgroundImage: radial-gradient(#e5e0d8 1px, transparent 1px)`
  - `backgroundSize: 24px 24px`
- **Subtle Animations**: Gentle bounce (3s duration) for decorative elements, rotation on hover for
  playful interaction. Respect `prefers-reduced-motion`.

# Component Stylings

## Buttons

- **Shape**: Irregular wobbly oval using the `wobbly` radius from config.
- **Normal State**: White background, `border-[3px]` black border, black text; hard offset shadow
  `shadow-[4px_4px_0px_0px_#2d2d2d]`; font Patrick Hand (body font).
- **Hover State**: Background fills with Accent red `#ff4d4d`, text turns white; shadow reduces to
  `shadow-[2px_2px_0px_0px_#2d2d2d]`; subtle translate `translate-x-[2px] translate-y-[2px]`.
- **Active State**: Shadow disappears completely (button "presses flat"); translate increases to
  `translate-x-[4px] translate-y-[4px]`.
- **Secondary Variant**: Muted background `#e5e0d8`, hovers to blue `#2d5da1`.
- **Touch target**: minimum `h-12` (48px).

## Cards / Containers

- **Base Style**: White background `#ffffff` with wobbly black border (`border-2` minimum).
- **Border Radius**: Use `wobblyMd` radius from config for medium containers.
- **Shadow**: Subtle `3px 3px 0px 0px rgba(45, 45, 45, 0.1)` for depth.
- **Decoration Options**:
  - `decoration="tape"`: translucent gray bar positioned at top center with slight rotation.
  - `decoration="tack"`: red circular thumbtack at top center.
  - No decoration for minimal aesthetic.
- **Special Treatments**: Post-it yellow background `#fff9c4` for feature cards; speech bubble style
  for testimonials with geometric tail using a border-based triangle; sticky-note tags for section
  labels.

## Inputs

- **Style**: Full box with wobbly borders (not just an underline).
- **Border**: `border-2` with wobbly radius matching the button aesthetic.
- **Font**: Patrick Hand (body font) for an authentic hand-written feel.
- **Background**: White; placeholder text in muted color `#2d2d2d/40`.
- **Focus State**: Border changes to blue `#2d5da1`; ring `ring-2 ring-[#2d5da1]/20`; no standard
  outline — keeps the wobbly aesthetic.

# Layout Strategy

- **Grid System**: Tailwind responsive grid (`md:grid-cols-2`, `md:grid-cols-3`) with visual
  irregularity.
- **Rotation**: Small rotations (`rotate-1`, `-rotate-2`) on cards, images and decorative elements.
- **Breaking Alignment**: Organic stat shapes with varied border-radius instead of perfect circles;
  slight card rotation on hover (`hover:rotate-1` / `hover:-rotate-1`); highlighted card scaled up
  slightly on desktop (`md:scale-105`).
- **Overlap & Layering**: Overlapping avatar circles with negative margin (`-space-x-4`); decorative
  elements absolutely positioned outside parent bounds; speech bubble tails extending beyond card
  borders.
- **Whitespace**: Section padding `py-20`; grid gap `gap-8`; max-width containers `max-w-5xl`,
  `max-w-3xl` for focused content.
- **Z-Index Layering**: Decorative SVG backgrounds at low z-index; step numbers elevated with `z-10`.

# Non-Genericness (Bold Choices)

- **NO STRAIGHT LINES**: Every container, button, card and frame uses irregular border-radius values —
  never standard Tailwind rounded classes.
- **Hand-Drawn SVG Decorations**: Arrow pointing to hero CTA with dashed path; squiggly connector
  between steps; corner frame marks on image placeholders.
- **Authentic Paper Effects**: Tape strips on cards; thumbtack pins; dashed circle overlay; speech
  bubble tails.
- **Playful Typography Treatments**: Rotating exclamation mark in hero headline; wavy underline on
  navigation links and footer headers; drop-cap first letter; post-it yellow sticky-note tag.
- **Scribbled Accents**: Bouncing decorative circle near the hero (desktop only); dashed borders on
  secondary elements and dividers; emoji sketches in placeholders; line-through hover on footer links.
- **Interactive Personality**: Buttons "press flat" on active; cards rotate slightly on hover; lift
  cards grow their hard shadow offset on hover.

# Effects & Animation

- **Hover**: "Jiggle" effect — `hover:rotate-1` or `hover:-rotate-2`.
- **Transition**: `transition-transform duration-100` (fast and snappy).

# Spacing, Layout & Iconography

- **Max Width**: `max-w-5xl` (keep it contained like a sketchbook).
- **Icons**: `lucide-react` icons with `strokeWidth={2.5}` or `{3}`; key icons enclosed in rough
  circles.

# Responsive Strategy

Mobile-first:

- **Typography Scaling**: Headings `text-4xl md:text-5xl` or `text-5xl md:text-6xl`; body
  `text-lg md:text-xl` or `text-base md:text-xl`; buttons `text-lg md:text-2xl`.
- **Layout Stacking**: All grids collapse to one column on mobile and expand at `md:`. Stats are
  `grid-cols-2` on mobile and `md:grid-cols-4` on desktop.
- **Hide Decorative Elements on mobile**: hand-drawn arrow near CTA (`hidden md:block`), bouncing
  circle (`hidden md:block`), squiggly connector (`hidden md:block`), dashed pricing circle
  (`hidden md:block`).
- **Maintain Core Aesthetic**: Keep wobbly borders and handwritten fonts on every screen size; reduce
  rotation slightly if needed (`-rotate-1` instead of `-rotate-2`); keep hard offset shadows (never
  blur); preserve irregular shapes.
- **Touch-Friendly Targets**: Buttons minimum `h-12` (48px); generous spacing (`gap-8`).
- **Spacing Adjustments**: Sections `py-20`; horizontal padding `px-6`; stats scale
  `h-24 w-24 md:h-32 md:w-32`; cards `p-6 md:p-8`.

# Application to This Product (Dashboard Notes)

- **Screens**: login, inbox/report list with risk badges, report detail (four module cards, evidence,
  sender map, Explain + Feedback), admin (accounts, reference pages, system status).
- **Login**: sketchbook cover / napkin-title card, tilted, with tape decoration, wobbly inputs and
  pressing button.
- **Inbox / reports**: paper sheets pinned to the wall; each row is a wobbly card with a sticky-note
  risk badge, slight alternating rotation, hard shadow; filters are wobbly pill buttons.
- **Report detail**: big hand-lettered risk score in an organic circle; INCOMPLETE shown as a red
  correction-marker stamped banner (dashed border, rotated slightly); four module cards (one per
  analyzer) with tape/tack decorations; evidence items as dashed checklist lines; sender location in
  a paper-framed Leaflet map with a "sending server location" caption; suspicious links rendered as
  non-clickable plain text with red underline.
- **Explain / Feedback**: "Explain" button presses flat on active; explanation appears on a post-it
  yellow note; feedback form uses wobbly radio pills + textarea.
- **Admin**: accounts as index cards, reference pages as pinned polaroids, system status as a sticky
  note checklist.
- **Never** render raw email HTML; email bodies are shown as sanitised plain text in a paper card.
- **Accessibility**: keep strong contrast (pencil black `#2d2d2d` on warm paper), visible focus
  (blue ballpoint ring), semantic buttons/inputs/labels, `aria-live` for async status, and respect
  reduced motion.
- **Fonts**: `Kalam` (700) for headings, `Patrick Hand` (400) for body, loaded locally from
  `frontend/public/fonts` so the app works offline.
