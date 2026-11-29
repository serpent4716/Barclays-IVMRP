---
name: "IVMRP Obsidian Bento"
description: "Obsidian-dark, bento-structured enterprise security design system for the Intelligent Vulnerability Management and Risk Prioritization (IVMRP) platform."
---

## Overview

IVMRP is an enterprise vulnerability management and risk prioritization platform built for a bank's security engineering, operations, and executive governance teams. Adopting the **Obsidian Bento** direction, the interface pairs deep obsidian-charcoal surfaces (`#090A0F` / `#11131B` / `#181B26`) with crisp hairline borders (`#232738`), electric emerald (`#10B981`) primary accents, rose (`#F43F5E`) critical signals, amber (`#F59E0B`) high alerts, and violet (`#8B5CF6`) role/AI highlights.

- **Style:** Modern Bento Command. Top floating command bar (`⌘K`) with segmented pill navigation—eliminating heavy left sidebars—paired with asymmetric 12-column bento grids.
- **Strict Constraints:** No decorative illustrations, no gradients on data surfaces, no decorative 3D. Status is always communicated through a combination of text label, icon, and surface tint—never color alone.

## Colors

Dark-first obsidian surfaces tuned for WCAG AA (4.5:1) contrast, with matching light-mode support.

```yaml
colors:
  primary: "#10B981"
  on-primary: "#090A0F"
  primary-hover: "#34D399"
  accent-violet: "#8B5CF6"
  light:
    page-bg: "#F3F4F8"
    surface: "#FFFFFF"
    on-surface: "#0F172A"
    surface-raised: "#F8FAFC"
    surface-subtle: "#F1F5F9"
    muted: "#475569"
    border: "#E2E8F0"
    critical: "#DC2626"
    on-critical: "#FFFFFF"
    critical-container: "#FEE2E2"
    on-critical-container: "#CB2323"
    high: "#B45309"
    on-high: "#FFFFFF"
    high-container: "#FEF3C7"
    on-high-container: "#B45309"
    medium: "#047857"
    on-medium: "#FFFFFF"
    medium-container: "#D1FAE5"
    on-medium-container: "#047857"
    low: "#475569"
    on-low: "#FFFFFF"
    low-container: "#F1F5F9"
    on-low-container: "#475569"
    verified: "#047857"
    on-verified: "#FFFFFF"
    verified-container: "#D1FAE5"
    on-verified-container: "#047857"
  dark:
    page-bg: "#090A0F"
    surface: "#11131B"
    on-surface: "#F1F5F9"
    surface-raised: "#181B26"
    surface-subtle: "#1E2230"
    muted: "#8B95A8"
    border: "#232738"
    critical: "#FB7185"
    on-critical: "#090A0F"
    critical-container: "#33101B"
    on-critical-container: "#FB7185"
    high: "#FBBF24"
    on-high: "#090A0F"
    high-container: "#2F2106"
    on-high-container: "#FBBF24"
    medium: "#34D399"
    on-medium: "#090A0F"
    medium-container: "#062C22"
    on-medium-container: "#34D399"
    low: "#8B95A8"
    on-low: "#090A0F"
    low-container: "#181B26"
    on-low-container: "#8B95A8"
    verified: "#34D399"
    on-verified: "#090A0F"
    verified-container: "#062C22"
    on-verified-container: "#34D399"
    violet-container: "#21163A"
    on-violet-container: "#A78BFA"
```

## Typography

**Alata** provides crisp geometric authority for headlines and metrics, **Instrument Sans** serves as the high-legibility UI and table workhorse (with `tabular-nums` on all scores, counts, and timestamps), and **Spline Sans Mono** renders CVE IDs, finding IDs, asset names, hashes, and masked secrets.

```yaml
typography:
  headline-lg:
    fontFamily: "Alata"
    fontSize: 32px
    fontWeight: 400
    lineHeight: 40px
    letterSpacing: -0.5px
  headline-md:
    fontFamily: "Alata"
    fontSize: 24px
    fontWeight: 400
    lineHeight: 32px
    letterSpacing: -0.25px
  headline-sm:
    fontFamily: "Alata"
    fontSize: 20px
    fontWeight: 400
    lineHeight: 28px
    letterSpacing: -0.15px
  title-md:
    fontFamily: "Alata"
    fontSize: 16px
    fontWeight: 400
    lineHeight: 24px
    letterSpacing: 0px
  body-md:
    fontFamily: "Instrument Sans"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Instrument Sans"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 16px
    letterSpacing: 0px
  label-lg:
    fontFamily: "Instrument Sans"
    fontSize: 14px
    fontWeight: 500
    lineHeight: 20px
    letterSpacing: 0px
  label-sm:
    fontFamily: "Instrument Sans"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.2px
  mono-md:
    fontFamily: "Spline Sans Mono"
    fontSize: 14px
    fontWeight: 500
    lineHeight: 20px
    letterSpacing: 0px
  mono-sm:
    fontFamily: "Spline Sans Mono"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0px
```

## Layout & Spacing

Desktop-first at `1440px` max canvas width with `24px` gutters and an 8px spacing grid.

- **App Shell:** Top floating command bar (`56px`–`64px`) with wordmark, segmented pill navigation, `⌘K` global search trigger, theme toggle, and role badge.
- **Bento Composition:** Asymmetric 12-column grid combining hero KPI tiles, full-width trajectory charts, choke-point blast radius cards, and compact asset ledgers.

```yaml
spacing:
  xs: 4px
  sm: 8px
  md: 16px
  lg: 24px
  xl: 32px
  2xl: 48px
```

## Elevation & Depth

Flat obsidian surfaces separated by `1px` hairline borders (`#232738` dark / `#E2E8F0` light). Elevated panels use `#181B26` over `#11131B` over `#090A0F`. Soft ambient shadows are reserved exclusively for floating drawers (`560px`) and modals.

## Shapes

Modern bento geometry: `8px` (`sm`) on controls and inputs, `16px` (`DEFAULT`) on bento cards and panels, `16px` (`md`) on drawers/modals, and `9999px` (`full`) on segmented nav pills and status badges.

```yaml
rounded:
  sm: 8px
  DEFAULT: 16px
  md: 16px
  full: 9999px
```

## Motion & Micro-interaction

Interactive hover and focus states settle in `100ms` with a crisp `2px` emerald (`#10B981`) focus ring and `2px` offset.

```yaml
motion:
  state-change:
    duration: 100ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 200ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  surface-exit:
    duration: 150ms
    delay: 0ms
    timingFunction: cubic-bezier(0.3, 0, 1, 1)
```

## Voice & Content Strategy

- **Tone:** Authoritative, calm, factual, and concise.
- **Capitalisation:** Sentence case for headings, buttons, and navigation pills. All-caps for urgency badges (`EMERGENCY`, `HIGH`, `MEDIUM`, `LOW`) and monospace IDs (`FND-000001`).

## Components

Component implementations live as individual HTML sticker sheet files in `components/`.

- **Badge** → `@components/badge.html` — `badge-numeric`, `badge-dot`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Drawer** → `@components/drawer.html` — `drawer-left`
- **Input Field** → `@components/input-field.html` — `input-field-text`, `input-field-icon`
- **Table** → `@components/table.html` — `table-standard`, `table-interactive`, `table-selectable`
