# Five-Pillar Brand System Overhaul and Drift Control

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-29
* **Version:** `0.0.1`
* **Status:** Implemented (Phases 0–4 and v4 Visual Polish)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [Design Tokens](./brand.md) | [Icon System](./icons.md) | [Font Suite](./font.md) | [Narrative](./narrative.md) | [Verbal Identity](./voice.md) | [Merchandise Store](./shop.md) | [Iconography](../brand/ICONOGRAPHY.md) | [REUSE Map](../REUSE.toml) | [Workspace Rules](../AGENTS.md)

---

## Overview

This design defines one pure-Rust brand pipeline and fail-closed drift gate for five repositories: `Tantrh/sharbh`, `Tantrh/shulni`, `Tantrh/prangri`, `Tantrh/mandrh`, and `Tantrh/tantrh`.

Each repository mixes source art, draft files, derived social rasters, and site copies today. Low manifest coverage lets visual fixes drift after later edits.

Six architecture decisions govern this design:

1. **Two-tier social kit:** Commit active Register A assets to Git. Build deferred or legacy social kits into gitignored `dist/brand/social/`.
2. **Lossless subject plates:** Store one transparent RGBA8 PNG plate (`>= 2560 px` wide) in each repository. Composite each plate onto a dark tinted vignette canvas.
3. **Curated legacy assets and draft removal:** Keep retained legacy wallpapers as `curated` files with `source_master: null`. Commit only the five active `foundry-subject.png` plates. Stage candidate renders in gitignored `.srx/brand-drafts/` and install them through `srx-brand sync --master <path>`. Delete all `385` `brand/drafts/` files and all unlisted legacy Register B social rasters.
4. **Static Register A plates and raster overlays:** Store previewable vector plates (`emblem-full.svg`, `emblem-mono.svg`, `lockup-dark.svg`, `lockup-light.svg`, plus `trinity-lockup-{dark,light}.svg` in `sharbh`) with valid default hex fills and `data-slot` attributes. Store pre-rendered RGBA8 lockup overlays (`lockup-overlay.png`, plus `trinity-overlay.png` in `sharbh`) so `compositor.rs` needs zero SVG rasterizer.
5. **Pinned standalone neutral tool:** Keep `tools/srx-brand` outside the 44-crate workspace and free of Zone-2 terms (exempting the `repository` URL). Record `tool_commit: "workspace"` in `Tantrh/sharbh`. Pin a 40-char lowercase hex `tool_commit` and `tool_version` (from `VERSION`) in each sibling `brand/manifest.yaml`.
6. **Canonical `tantrh/brand/` with mirrors:** Keep `tantrh/brand/` as the single source in `Tantrh/tantrh`. Require byte-identical `mirrors` copies at `site/assets/` and `site/favicon.ico`.

### Baseline Five-Repository Audit (`2026-12-29` `origin/main` Snapshot)

| Repository | Zone | Total `brand/` Files | Drafts | Social Files | Social README Rows | Wallpapers | Manifest-Governed |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Tantrh/sharbh` | Zone-2 | `252` | `127` | `29` | `28` (`6` A + `22` B) | `21` | `15` |
| `Tantrh/shulni` | Zone-2 | `216` | `133` | `28` | `27` (`5` A + `22` B) | `23` | `14` |
| `Tantrh/prangri` | Zone-2 | `208` | `125` | `28` | `27` (`5` A + `22` B) | `23` | `14` |
| `Tantrh/mandrh` | Zone-2 | `38` | `0` | `7` | `3` | `9` | `14` |
| `Tantrh/tantrh` | Zone-1 | `29` | `0` | `6` | `0` (no README) | `4` | `14` |
| **Total** | — | **`743`** | **`385`** | **`98`** | **`85`** | **`80`** | **`71`** |

Only `71` of `743` files (`9.6%`) under `brand/` are tracked in `brand/manifest.yaml`. Local checkouts for `mandrh`, `prangri`, and `tantrh` can lag behind `origin/main`. Phase 1 starts with a pull preflight and `pre-brand-v2` tag.

### Taxonomy and Project Glossary

| Term | Definition |
| :--- | :--- |
| `Zone-1` | Corporate umbrella repo (`Tantrh/tantrh`). Bans deity names, `SharbhDev`, bare `CVD`, `Trika`, and `Vyuha`. |
| `Zone-2` | Four product repos (`sharbh`, `shulni`, `prangri`, `mandrh`). May use `Trika` or `Vyuha` terminology. |
| `Trika` | Three-pillar core suite (`sharbh`, `shulni`, `prangri`). |
| `Vyuha` | Multi-repository Sharbh ecosystem (`Trika` plus `mandrh`, `hub`, `catalog`, and `gateway`). |
| `SharbhDev` | Legacy GitHub organization name banned from `Zone-1` surfaces. |
| `bare CVD` | Standalone acronym `CVD` written without `color-vision deficiency` in `Zone-1` copy. |
| `Register A` | Flat geometric vector marks, monochrome icons, lockups, and opaque print SVGs. |
| `Register B` | Illustrative or mythological art (`hero.jpg`, `face.jpg`, `emblem.jpg`, `trinity-banner.jpg`, legacy wallpapers). |
| `Foundry` | 3D emblem render suite (`foundry-hero.jpg`, `icon.jpg`, favicons, social banners, wallpapers). Distinct from font typography. |
| `masters` | Source plates owned by `srx-brand` (`brand/masters/foundry-subject.png`, `brand/plates/*.{svg,png}`). |
| `generated` | Deterministic assets built by `srx-brand` from `masters` and theme tokens. |
| `curated` | Retained static files that `srx-brand` hashes but does not build (`demo.gif`, Register B art, legacy wallpapers). |
| `delegated` | Files under `brand/` owned by peer tools or docs (`tokens.toml`, `themes/`, `community/`, `fonts/`, `shop/`, `*.md`). |
| `mirrors` | Required byte-identical copies outside `brand/` (for example `tantrh/site/favicon.ico`). |
| `trinity` | Combined three-pillar lockup or banner that pairs `shulni`, `sharbh`, and `prangri`. |
| `srx-icons` | Runtime crate that owns UI and file icon vectors (separate from `brand/`). |
| `srx-docgen` | Zero-dependency tool in `tools/srx-docgen` that builds tokens, docs, and eight UI diagram SVGs. |
| `srx-font` | Zero-dependency tool in `tools/srx-font` that builds the `Apache-2.0` font suite. |
| `*-site` | Static website crates: `srx-site` (`sharbh`), `sn-site` (`shulni`), `pn-site` (`prangri`), `mn-site` (`mandrh`), `tn-site` (`tantrh`). |
| `EGM` | Elephant-Goldfish Model review workflow for design documents. |
| `ADR-0009` / `ADR-0033` | Architecture records that gate dedicated LinkedIn pages for `shulni` and `mandrh`. |
| `44-crate workspace` | Runtime workspace members in root `Cargo.toml`. Tools under `tools/` stay excluded from it. |
| `SRX_NO_PREBUILT` | Environment variable that forces `cargo xtask` to compile local tool sources. |
| `cargo xtask` | Pure-Rust task runner (`brand`, `docs check`, `validate`). |

---

## The Problem

Six defects cause visual drift, repository bloat, validator conflict, and cross-repo risk:

1. **Inconsistent Foundry masters and lossy upscales:** `tantrh/brand/assets/icon.jpg` has a baked-in rounded-square bezel that creates double frames on `social-preview.png`. The ruby centerpiece in `sharbh/brand/assets/icon.jpg` falls below the `[0.62, 0.84]` icon fill-ratio band. Current `foundry-hero.jpg` files in `sharbh`, `shulni`, `prangri`, and `tantrh` are lossy `1344×756` JPEGs (`90–119 KiB`, near `0.8 bpp`). (`mandrh` currently documents `1600×900` hero and `1200×630` social preview in `mandrh/brand/social/README.md`.) Upscale factors reach `1.9×–2.56×` linear (`3.6×–6.5×` by pixel area) for `2560×1440` and `3440×1440` wallpapers, which expose ringing and banding.
2. **Low manifest coverage and draft provenance gaps:** Only `71` of `743` files under `brand/` are tracked in `brand/manifest.yaml`. Three repos commit `385` files inside `brand/drafts/` because no gitignored staging directory exists. Roughly `38` published wallpapers cite `brand/drafts/` sources, and `brand/ICONOGRAPHY.md` links `brand/drafts/containment_legacy.jpg`. In `Tantrh/tantrh`, `site/assets/mark-light.svg` lacks a source file in `tantrh/brand/assets/`.
3. **Social kit bloat versus channel policy:** `brand/VOICE.md`, `shulni/brand/VOICE.md`, and `prangri/brand/VOICE.md` defer Instagram, Threads, and YouTube. `shulni` and `mandrh` defer dedicated LinkedIn pages under `ADR-0009` and `ADR-0033`. Storing `22` legacy Register B social rasters in each of `sharbh`, `shulni`, and `prangri` (`66` files) increases Git history size on every regeneration wave. It competes with static-site caps (`pn-site`: `12 MiB` `gh-pages`, `32 MiB` `website`; `srx-site`: `25 MiB` slim, `96 MiB` full) and breaks the `0 B` generated-font rule in [brand.md](./brand.md).
4. **Token schema divergence and validator conflict:** Each repo uses a different `brand/tokens.toml` layout (`sharbh`: top-level `v2`, `446` lines; `shulni`: `[meta] v2`, `55` lines; `prangri`: top-level `v2`, `84` lines; `mandrh`: `[meta] v1`, `45` lines; `tantrh`: absent). `tools/srx-docgen/src/check.rs` scans `brand/assets/*.svg` (not `brand/print/*.svg`) and already exempts `#EC008C` on `sticker-diecut.svg`. The real conflict hits artwork gradient stops in `brand/assets/*.svg`. Stale inventory prose (`22` official assets, `15` Foundry assets) and an outdated `social-preview.png` `og:image` note also remain in `brand/ICONOGRAPHY.md`.
5. **Non-portable SVG text and dependency policy:** `lockup-dark.svg` and `lockup-light.svg` use macOS `<text>` fonts (`SF Pro Display` on titles and `SF Mono` on subtitles), which shift metrics on Linux CI. (In the worktree, `lockup-dark.svg` already spells `SHARBH`; `SHAHRB` is the phonetic guide in `brand/VOICE.md`.) `mark.svg` and `mono.svg` require separate `16–24 px` optical geometry. `deny.toml` bans `resvg:<0.45.0` and `usvg:<0.45.0` (`MPL-2.0`); versions `>= 0.45.0` are `Apache-2.0 OR MIT` and allowed, though unnecessary for static plates.
6. **Cross-repo coupling, consumer duplication, and Zone-1 leaks:** `deny.toml` sets `unknown-git = "deny"` with one existing `allow-git` exception for `https://github.com/Tantrh/prangri` (used by `tools/srx-site/Cargo.toml`). Floating `Tantrh/sharbh@main` checkouts can break four sibling CI pipelines together. `tools/srx-brand/Cargo.toml`, `tools/srx-brand/src/lib.rs`, and `tools/srx-xtask/src/main.rs` still contain the Zone-2 phrase `"Sharbh Trika Foundry"`. Site crates duplicate brand work: `tn-site favicons` and `mn-site/src/og.rs` build procedural favicons, `sn-site/src/og.rs` falls back silently to procedural favicons, and `mn-site/src/wallpaper.rs` tells operators to run macOS `sips`. Floating-point `libm` calls can theoretically differ by `±1 LSB` across OSes.

---

## Goals

* **Visual parity:** Remove the baked-in bezel on `Tantrh`, enlarge the ruby centerpiece in `Sharbh`, and align scale and vignette framing across all five repos.
* **Native lossless masters:** Build `foundry-hero.jpg` (`1344×756`), favicons (`<= 32,768 B`), `social-preview.png` (`1280×640`, `< 900,000 B`), `social-banner.jpg`, active headers, and three Foundry wallpapers from `>= 2560 px` RGBA8 PNG plates.
* **100% closed-class `brand/` coverage:** Assign every regular file under `brand/` to one class (`masters`, `generated`, `curated`, `delegated`) or control files (`spec.yaml`, `manifest.yaml`).
* **Draft and legacy social cleanup:** Freeze retained legacy wallpapers as `curated` (`source_master: null`). Delete all `385` `brand/drafts/` files and all non-active Register B social files (`22` each in `sharbh`, `shulni`, `prangri`; unlisted legacy files in `mandrh` and `tantrh`).
* **Two-tier social kit:** Keep only active Register A social files in Git (`6` in `sharbh`, `5` in `shulni`/`prangri`, exact active set in `mandrh`/`tantrh`). Generate full kits into gitignored `dist/brand/social/`.
* **Exact Register A SVG sets:** Lock `sharbh` at `11` (`8` digital incl. `mark-sm.svg`, `3` print) and `shulni`, `prangri`, `mandrh`, `tantrh` at `8` each (`5` digital, `3` print). Emit zero `<text>` tags and opaque print layers.
* **Cross-OS verification and neutrality:** Generate assets canonically on `ubuntu-latest` and pass `check --strict` on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
* **Passing downstream gates:** Pass `srx-site`, `sn-site`, `pn-site`, `mn-site`, `tn-site`, `docs check`, `validate`, and `cargo deny check licenses`.

---

## Non-Goals

* Do not rewrite Git history with `git filter-repo` or force-push `main`.
* Do not add `resvg:<0.45.0`, `usvg:<0.45.0`, `OFL-1.1`, copyleft crates, or non-Rust scripts (`python`, `node`, `ruby`, `perl`, `php`).
* Do not add `resvg >= 0.45.0` to `tools/srx-brand`; pre-rendered PNG overlays cover all raster lockups.
* Do not modify the existing `allow-git` exception for `https://github.com/Tantrh/prangri` used by `tools/srx-site`.
* Do not run AI image generation inside CI or release workflows.
* Do not change `tools/srx-docgen` UI theme math, `OKLCH` ramps, or `WCAG` rules in [brand.md](./brand.md).
* Do not add any crate to the 44-crate runtime workspace in root `Cargo.toml`.

---

## Open Questions

All four technical questions (`Q1`–`Q4`) are resolved:

* **Q1 (Wordmark and lockup outlines, see §4):** Pre-outline wordmarks and subtitles once offline into `brand/plates/lockup-{dark,light}.svg` (plus `trinity-lockup-{dark,light}.svg` in `sharbh`) and PNG overlays (`lockup-overlay.png`, `trinity-overlay.png`).
* **Q2 (Subject plate format, see §3):** Store one lossless RGBA8 PNG (`>= 2560 px` wide, transparent background) at `brand/masters/foundry-subject.png`.
* **Q3 (Optical QA bounds, see §3):** Lock fill ratios in `brand/spec.yaml`, outer `4%` `alpha <= 15`, inset `4%–12%` frame check, expected-canvas delta `<= 12`, and strict chunk allowlists.
* **Q4 (`srx-docgen` SVG boundary, see §4):** Skip only SVG paths listed under `generated:` in `brand/manifest.yaml` inside both `srx-docgen/src/check.rs` and `srx-docgen/src/lib.rs`.

---

## Critical User Journeys (CUJs)

### CUJ 1: Maintainer Updates a Foundry Subject Plate

* **Given:** A maintainer places a transparent `>= 2560 px` PNG inside `.srx/brand-drafts/` and runs `srx-brand sync --master .srx/brand-drafts/candidate.png --repo .`.
* **When:** `srx-brand` runs optical QA, chunk allowlist checks, and atomic writes.
* **Then:** `srx-brand` rejects bezels, bad scale, or symlinks before any write. On pass, it strips metadata, copies the plate to `brand/masters/foundry-subject.png`, writes derived assets through temporary files, and updates `brand/manifest.yaml` plus `srx:brand` blocks.

### CUJ 2: Designer Edits a Register A Vector Plate

* **Given:** A designer edits a plate in `brand/plates/*.svg` using valid default hex fills with `data-slot` attributes.
* **When:** The designer runs `srx-brand sync --repo .`.
* **Then:** `srx-brand` substitutes canonical colors from the pillar theme file, emits digital marks, lockups with zero `<text>` tags, and opaque `brand/print/*.svg` files. It leaves all eight `srx-docgen` UI diagram SVGs untouched.

### CUJ 3: Contributor Commits an Untracked File Under `brand/`

* **Given:** Strict CI is active and a contributor commits `brand/drafts/foo.png`.
* **When:** CI runs `srx-brand check --strict --repo .`.
* **Then:** `srx-brand` exits non-zero with `[BRAND_UNTRACKED]` and prints the command to delete the file, move it to `.srx/brand-drafts/`, or register it.

### CUJ 4: CI Enforces Zone-1 Airlock and Mirrors in `Tantrh/tantrh`

* **Given:** A pull request edits `tantrh/brand/` or `tantrh/site/assets/`.
* **When:** CI runs pinned `srx-brand check --strict --repo .` and `tn-site check`.
* **Then:** `srx-brand` checks byte-identical `mirrors` copies (`site/assets/*`, `site/favicon.ico`) and `zone1-denylist.yaml`, and fails with `[BRAND_MIRROR_DRIFT]` or `[BRAND_ZONE1]` on any violation.

### CUJ 5: Sibling CI Runs Pinned `srx-brand` Across Three OSes

* **Given:** `shulni`, `prangri`, `mandrh`, or `tantrh` pins a 40-char `tool_commit` SHA in `brand/manifest.yaml`.
* **When:** CI runs `srx-brand check --strict --repo .` on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
* **Then:** Each runner restores the commit-keyed cache, verifies `--print-commit` matches `tool_commit`, checks hashes, QA, SVG security, and math-only social bounds.

---

## Technical Plan (Architecture)

### 1. System Architecture and Single-Writer Partition

Two disjoint pure-Rust pipelines share `brand/`. Each tool writes only its own files and Markdown sync markers.

```mermaid
flowchart LR
    subgraph BrandInputs["Brand Inputs (per repo)"]
        D0[".srx/brand-drafts/ (gitignored)"] -->|"sync --master"| M["brand/masters/foundry-subject.png"]
        P["brand/plates/*.svg and *-overlay.png"]
        S["brand/spec.yaml (plus zone1-denylist.yaml in Zone-1)"]
    end

    T["brand/themes/*.toml (or tantrh tokens.toml)"] -.->|"read-only theme colors"| B
    M --> B["tools/srx-brand (Zone-1 neutral)"]
    P --> B
    S --> B

    B --> A1["Active rasters and Register A SVGs"]
    B --> A2["brand/manifest.yaml (schema v2)"]
    B --> A3["srx:brand blocks in ICONOGRAPHY and READMEs"]
    B --> A4["Enforced mirrors (tantrh/site/*)"]
    B --> A5["On-demand dist/brand/social/ (gitignored)"]

    subgraph DocgenPipeline["Disjoint UI Token Pipeline"]
        T --> D["tools/srx-docgen"]
        A2 -.->|"generated SVG skip list"| D
        D --> D1["brand/DESIGN.md and ICONOGRAPHY.md Sec 2"]
        D --> D2["brand/generated/tokens.rs and community.rs"]
        D --> D3["8 UI diagram SVGs"]
    end
```

`tools/srx-brand` stays inside `tools/` (excluded from the 44-crate workspace and covered by `tools/**` in [REUSE.toml](../REUSE.toml)). Both `tools/srx-brand/Cargo.toml` and `tools/srx-brand/src/lib.rs` replace `"Sharbh Trika Foundry"` with a Zone-1-neutral description. `tools/srx-brand/build.rs` embeds `SRX_BRAND_COMMIT` (or `"workspace"` when unset) for `--print-commit`.

### 2. Declarative Schemas and Single Palette Authority

Each repository keeps one `brand/spec.yaml` and one generated `brand/manifest.yaml` (schema version `2`). `tools/srx-brand` uses a zero-dependency strict YAML subset parser (`MAX_SPEC_BYTES = 64 KiB`, `MAX_WALK_DEPTH = 64`, `MAX_WALK_ENTRIES = 4096`).

#### Single Palette Authority

All four Zone-2 repos read `bg_recessed` and `accent_primary` directly from `brand/themes/<pillar>.toml` under `[themes.<pillar>-dark.chrome]`. This intentionally updates legacy hardcoded canvas colors in `tools/srx-brand/src/lib.rs` for `shulni`, `prangri`, and `mandrh`:

| Repository | `theme_file` | `theme_section` | `bg_recessed` | `accent_primary` | Prior `lib.rs` Canvas |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Tantrh/sharbh` | `brand/themes/sharbh.toml` | `[themes.sharbh-dark.chrome]` | `#100408` | `#DC820A` | `#100408` (unchanged) |
| `Tantrh/shulni` | `brand/themes/shulni.toml` | `[themes.shulni-dark.chrome]` | `#041811` | `#10B981` | `#05130D` (updated) |
| `Tantrh/prangri` | `brand/themes/prangri.toml` | `[themes.prangri-dark.chrome]` | `#030F17` | `#ED9C0A` | `#051925` (updated) |
| `Tantrh/mandrh` | `brand/themes/mandrh.toml` | `[themes.mandrh-dark.chrome]` | `#0B0D14` | `#F472B6` | `#181021` (updated) |
| `Tantrh/tantrh` | `brand/tokens.toml` | `[anchors.dark]` | `#0B0C10` | `#D4AF37` | `#0B0C10` (unchanged) |

`../tantrh/brand/tokens.toml` is a flat `schema_version = 2` palette-only file owned by `tantrh` (not `srx-docgen`).

#### Normative `brand/spec.yaml` Schema (v2)

```yaml
schema_version: 2
pillar: sharbh
zone: zone2 # zone1 | zone2
zone1_denylist: null # required path in zone1, e.g. brand/zone1-denylist.yaml
theme_file: brand/themes/sharbh.toml
theme_section: "[themes.sharbh-dark.chrome]"
rim_rgb: [56, 189, 248] # [u8, u8, u8]
artwork_stops: ["#86EFAC", "#7DD3FC", "#4ADE80", "#0284C7", "#14532D", "#1E3A8A", "#334155"]
cut_contour: "#EC008C"

master:
  path: brand/masters/foundry-subject.png
  min_width: 2560
  focal_rect: [0.18, 0.12, 0.64, 0.76] # x, y, w, h normalized
  target_fill_ratio: [0.58, 0.84]
  icon_fill_ratio: [0.62, 0.84]
  max_centroid_offset: 0.04

plates:
  emblem_full: brand/plates/emblem-full.svg
  emblem_mono: brand/plates/emblem-mono.svg
  lockup_dark: brand/plates/lockup-dark.svg
  lockup_light: brand/plates/lockup-light.svg
  trinity_lockup_dark: brand/plates/trinity-lockup-dark.svg # null on siblings
  trinity_lockup_light: brand/plates/trinity-lockup-light.svg # null on siblings
  lockup_overlay_png: brand/plates/lockup-overlay.png
  trinity_overlay_png: brand/plates/trinity-overlay.png # null on siblings

svg_outputs:
  - { plate: emblem_full, out: brand/assets/mark.svg, variant: dark }
  - { plate: emblem_full, out: brand/assets/mark-light.svg, variant: light }
  - { plate: emblem_mono, out: brand/assets/mark-sm.svg, variant: small } # sharbh only
  - { plate: emblem_mono, out: brand/assets/mono.svg, variant: mono }
  - { plate: lockup_dark, out: brand/assets/lockup-dark.svg, variant: dark }
  - { plate: lockup_light, out: brand/assets/lockup-light.svg, variant: light }
  - { plate: trinity_lockup_dark, out: brand/assets/trinity-lockup-dark.svg, variant: dark }
  - { plate: trinity_lockup_light, out: brand/assets/trinity-lockup-light.svg, variant: light }
  - { plate: emblem_mono, out: brand/print/mark-dark.svg, variant: print_dark }
  - { plate: emblem_mono, out: brand/print/mark-light.svg, variant: print_light }
  - { plate: emblem_mono, out: brand/print/sticker-diecut.svg, variant: print_sticker }

curated:
  - { path: brand/assets/demo.gif, source_master: null }
  - { path: brand/assets/hero.jpg, source_master: null }

delegated:
  - { path: brand/tokens.toml, owner: srx-docgen }
  - { prefix: brand/themes/, owner: srx-docgen }
  - { prefix: brand/community/, owner: community }
  - { prefix: brand/fonts/, owner: srx-font }
  - { path: brand/shop/catalog.yaml, owner: shop }
  - { path: brand/generated/tokens.rs, owner: srx-docgen }
  - { path: brand/generated/community.rs, owner: srx-docgen }
  - { path: brand/assets/budgets-dark.svg, owner: srx-docgen } # repeat all 8 diagram SVGs
  - { glob: "brand/**/*.md", owner: docs }

mirrors:
  - { source: brand/assets/favicon.ico, target: site/favicon.ico }
```

#### Normative `brand/manifest.yaml` Schema (v2)

```yaml
schema_version: 2
tool_version: "0.0.1" # matches VERSION via tools/srx-brand/Cargo.toml
tool_commit: "workspace" # or 40-char lowercase hex in siblings
pillar: sharbh
zone: zone2
spec_sha256: "..."
masters:
  - { path: brand/masters/foundry-subject.png, width: 2560, height: 2560, bytes: 0, sha256: "..." }
generated:
  - { path: brand/assets/foundry-hero.jpg, width: 1344, height: 756, bytes: 0, sha256: "..." }
curated:
  - { path: brand/assets/demo.gif, width: null, height: null, bytes: 0, sha256: "...", source_master: null }
delegated:
  - { path: brand/tokens.toml, owner: srx-docgen }
mirrors:
  - { source: brand/assets/favicon.ico, target: site/favicon.ico, bytes: 0, sha256: "..." }
```

#### Normative `brand/zone1-denylist.yaml` Schema (`Tantrh/tantrh` Only)

```yaml
schema_version: 1
exempt_prefixes: ["srx", "srx-brand", "srx-docgen", "srx-font"]
zone2_banned: ["sharbh vyuha", "trika", "dakshinacara", "vamacara"]
rust_brand_banned: [] # seeded from tantrh/crates/tn-site/src/main.rs RUST_BRAND_BANNED
legacy_urls: ["github.com/sharbhdev", "sharbhdev.github.io"]
```

Control files (`brand/spec.yaml`, `brand/manifest.yaml`) are self-governed and exempt from self-hashing. The parser rejects empty `delegated` prefixes, `brand/` catch-all prefixes, duplicate paths, and overlaps between `curated` and `delegated`. Any unlisted regular file fails with `[BRAND_UNTRACKED]`. Any symlink under `brand/` or along a `mirrors` ancestor fails with `[BRAND_SYMLINK]`.

### 3. Lossless Subject Plate Compositor, Optical QA, and Determinism

* **Master format (Q2):** One transparent RGBA8 PNG at `brand/masters/foundry-subject.png` (`width >= 2560`, max dim `4096`, max pixels `16_777_216`, max file `32 MiB`).
* **Native compositing:** Composite `focal_rect` centered onto a dark vignette canvas built with integer LUTs (`bg_recessed` edge, radial `rim_rgb` peak `0.18` alpha behind subject center, cosine falloff). Render `foundry-hero.jpg` (`1344×756`), desktop (`2560×1440`), ultrawide (`3440×1440`), and mobile (`1290×2796`) wallpapers directly at `1×` target size. Overlay pre-rendered `lockup-overlay.png` (or `trinity-overlay.png`) onto raster cards using straight-alpha integer blending.
* **Optical QA math (Q3, `[BRAND_MASTER_QA]`):**
  1. **Dimensions:** Plate meets `[2560, 4096]` bounds; derived outputs match exact target dimensions.
  2. **Outer and inset bezel check:** Outer `4%` border of `foundry-subject.png` must have `alpha <= 15`. Across inset rows and columns (`4%`–`12%`), reject any axis-aligned line segment spanning `>= 85%` of the frame with mean Rec. 709 delta `>= 18` against its outward neighbor.
  3. **Derived perimeter check:** On `foundry-hero.jpg` and `icon.jpg`, compare outer `4%` pixels against the expected procedural canvas (`Y = (54*R + 183*G + 19*B) >> 8`). Require `max |Y_actual - Y_expected| <= 12` and `std_dev(Y_actual - Y_expected) <= 3.0`. This blocks solid white or wrong-tint borders.
  4. **Scale and centering:** Foreground pixels use `alpha >= 16` on RGBA plates and `max(|R - cr|, |G - cg|, |B - cb|) > 36` on opaque `icon.jpg`. Bounding-box ratio `max(bw / w, bh / h)` must sit in `master.target_fill_ratio` (`[0.58, 0.84]`) on plates and `master.icon_fill_ratio` (`[0.62, 0.84]`) on `icon.jpg`. Bounding-box center offset `max(|cx - w/2|, |cy - h/2|) / max(w, h)` must stay `<= master.max_centroid_offset` (`0.04`).
* **Strict metadata allowlists:** PNG allows only `IHDR`, `PLTE`, `IDAT`, `IEND`, `tRNS`. JPEG allows only `SOI`, `APP0`, `DQT`, `SOF0`, `SOF2`, `DHT`, `DRI`, `SOS`, `EOI`. GIF rejects `0x21 0xFE` comment extensions.
* **Encoding and fallback ladder:** Reuse `image 0.25.10` `FilterType::Lanczos3`. Encode JPEGs at quality `86` (hero, banners, wallpapers) and `88` (icon) with 4:2:0 subsampling. Encode PNGs with `CompressionType::Best` and `FilterType::Adaptive`. For `social-preview.png` (`< 900,000 B`, baseline `896,537 B`), apply fallback ladder: RGB8 PNG → `256`-color indexed PNG → `128`-color indexed PNG → fail `[BRAND_CAP_EXCEEDED]`. Favicons must stay `> 0 B` and `<= 32,768 B`.
* **Determinism:** `tools/srx-brand/Cargo.lock` resolves `zlib-rs`, `moxcms`, and `pxfm`. Run canonical `sync` on `ubuntu-latest`. Run `check --strict` across `ubuntu-latest`, `macos-latest`, and `windows-latest`. Add `.gitattributes` `eol=lf` rules for `*.yaml`, `*.toml`, `*.svg`, and `*.md`. Retain `sha256_hex` and its NIST test in `tools/srx-brand/src/lib.rs`.

### 4. Register A Vector Plates and Manifest-Driven Ownership

* **`data-slot` contract (Q1):** Plates store valid default hex fills with `data-slot="<name>"` attributes (`bg_recessed`, `bg_canvas`, `fg_primary`, `fg_muted`, `accent_primary`, `stop_0..stop_6`, `cut_contour`). `srx-brand` rewrites `fill`, `stroke`, and `stop-color` on tagged elements from the theme file and `spec.yaml`.
* **Zero-`<text>` lockups:** Generate `brand/plates/lockup-{dark,light}.svg` (and `trinity-lockup-{dark,light}.svg` in `sharbh`), plus matching `lockup-overlay.png` / `trinity-overlay.png`, once offline with `tools/srx-font` (or clean-room vector export). Pre-outline both title and subtitle paths so CI needs zero `<text>`, zero font binaries, and zero cross-submodule reads.
* **Exact Register A SVG counts:**
  * `Tantrh/sharbh` (`11`): `8` digital (`mark.svg`, `mark-light.svg`, `mark-sm.svg`, `mono.svg`, `lockup-dark.svg`, `lockup-light.svg`, `trinity-lockup-dark.svg`, `trinity-lockup-light.svg`) + `3` print (`mark-dark.svg`, `mark-light.svg`, `sticker-diecut.svg`).
  * `Tantrh/shulni`, `Tantrh/prangri`, `Tantrh/mandrh`, `Tantrh/tantrh` (`8` each): `5` digital (`mark.svg`, `mark-light.svg`, `mono.svg`, `lockup-dark.svg`, `lockup-light.svg`) + `3` print (`mark-dark.svg`, `mark-light.svg`, `sticker-diecut.svg`).
* **Print flatness:** Digital `brand/assets/mark-light.svg` stays distinct from `brand/print/mark-light.svg`. Preserve `<g id="artwork">`, stroke-only `<g id="cut-contour">`, `#EC008C`, and `256` cut / `12` bleed units in `brand/print/sticker-diecut.svg` (per [shop.md](./shop.md) and `brand/print/README.md`). Reject gradients, `opacity < 1`, `fill-opacity`, `stroke-opacity`, `<filter>`, `mix-blend-mode`, and `<mask>` in `brand/print/*.svg`.
* **Manifest-driven `srx-docgen` partition (Q4):** Both `tools/srx-docgen/src/check.rs` and `tools/srx-docgen/src/lib.rs` read `brand/manifest.yaml` `generated:` paths (if missing or `schema_version: 1`, skip nothing). They skip only SVG paths listed in `generated:` and emit violation code `OWNERSHIP_CONFLICT` if any of the eight UI diagram SVGs (`budgets-dark.svg`, `budgets-light.svg`, `terminal-dark.svg`, `terminal-light.svg`, `topology-dark.svg`, `topology-light.svg`, `typography-dark.svg`, `typography-light.svg`) appear under `generated:`.
* **Full `[BRAND_SVG_SECURITY]` parity:** Match `check_brand_svgs` in `tools/srx-xtask/src/validate.rs`. Reject `<!doctype`, `<!ENTITY>`, `<script>`, `<iframe>`, `<object>`, `<embed>`, `foreignObject`, `<animate*>`, `<set>`, `<use>`, `<image>`, `<text>`, event handlers, `srcdoc`, `data:`, `<style>` `url()`/`@import`, external URLs (except `xmlns`), unresolved `data-slot`, non-hex colors (`#RGB`, `#RRGGBBAA`, `rgb()`, `hsl()`, `oklch()`, named colors), oversize SVGs, and symlinks.

### 5. Social Recipe Table, WIP Staging, and Doc Sync Markers

#### Canonical Generated Asset and Social Recipe Table

| Output Path | Size | Format | Source / Overlay | Tier |
| :--- | :--- | :--- | :--- | :--- |
| `brand/assets/foundry-hero.jpg` | `1344×756` | JPEG q86 | Subject plate + vignette | Committed |
| `brand/assets/icon.jpg` | `512×512` | JPEG q88 | Subject plate (`1:1` crop) | Committed |
| `brand/assets/favicon-32x32.png` | `32×32` | PNG (`<= 32 KiB`) | `icon.jpg` resize | Committed |
| `brand/assets/apple-touch-icon.png` | `180×180` | PNG (`<= 32 KiB`) | `icon.jpg` resize | Committed |
| `brand/assets/favicon.ico` | `32×32` | ICO-PNG (`<= 32 KiB`) | `favicon-32x32.png` wrap | Committed |
| `brand/assets/social-preview.png` | `1280×640` | PNG (`< 900 KiB`) | Hero + squircle + `lockup-overlay.png` | Committed |
| `brand/assets/social-banner.jpg` | `1200×630` | JPEG q86 | Hero + `lockup-overlay.png` (`og:image`, `OQ-V3`) | Committed |
| `brand/social/avatar-mark-512.png` | `512×512` | PNG Best | Squircle `icon.jpg` on `bg_recessed` | Committed |
| `brand/social/x-header-foundry.jpg` | `1500×500` | JPEG q86 | Subject plate + `lockup-overlay.png` | Committed |
| `brand/social/linkedin-banner-foundry.jpg` | `1584×396` | JPEG q86 | Subject plate + `lockup-overlay.png` | Committed |
| `brand/social/youtube-banner-foundry.jpg` | `2560×1440` | JPEG q86 | Subject plate inside `1546×423` safe band | Committed |
| `brand/social/og-foundry-1200x630.jpg` | `1200×630` | JPEG q86 | Subject plate + rim hairlines + `lockup-overlay.png` | Committed |
| `brand/social/x-header-trinity-lockup.jpg` | `1500×500` | JPEG q86 | Subject plate + `trinity-overlay.png` (`sharbh` only) | Committed |
| `brand/wallpapers/desktop-<p>-foundry-2560x1440.jpg` | `2560×1440` | JPEG q86 | Subject plate + vignette | Committed |
| `brand/wallpapers/ultrawide-<p>-foundry-3440x1440.jpg` | `3440×1440` | JPEG q86 | Subject plate + wide fade | Committed |
| `brand/wallpapers/mobile-<p>-foundry-1290x2796.jpg` | `1290×2796` | JPEG q86 | Subject plate + vertical fade | Committed |
| `dist/brand/social/*` (`22` legacy B rows in `sharbh`/`shulni`/`prangri`; `OQ-L2` notes `1128×191` vs `1512×256`; `x-header-trinity.jpg` in `shulni`/`prangri`) | Per `social/README.md` | PNG/JPEG | Subject plate / `curated` art | On-demand |

`check --strict` runs math-only bounds checks (`< 10 ms`) across all recipes. Full pixel encoding runs inside `cargo test` and path-filtered CI jobs. Each test drops an image buffer immediately after hashing.

#### WIP Staging and Atomic Writes

All five repos ignore `.srx/brand-drafts/`. Candidate renders stay there until installed by `srx-brand sync --master <path>`. `--master` and `--social-kit` may point outside the repo root, but `--master` must be a regular file (zero symlinks, FIFOs, or directories). POSIX writes use `O_NOFOLLOW` temporary files. Windows writes use `create_new(true)` plus `symlink_metadata` reparse-point checks. Both platforms rename atomically after QA passes.

#### Disjoint Markdown Sync Markers

`srx-brand` owns `<!-- srx:brand:start:<id> -->` and `<!-- srx:brand:end:<id> -->` blocks. Missing markers fail `[BRAND_SPEC_INVALID]` after one-time seeding in Phases 2 and 4:

* `brand/ICONOGRAPHY.md`: `inventory_assets` (official asset table).
* `brand/print/README.md`: `inventory_print` (print SVG table).
* `brand/social/README.md`: `inventory_social` (preserves `Channel Key` and `Register` columns from existing rows).
* `brand/wallpapers/README.md`: `inventory_wallpapers` (Foundry plus curated rows).

`srx-docgen` keeps sole ownership of `<!-- srx:sync:start:<id> -->` blocks.

### 6. Cross-Repo Pinned CI, Zone-1 Airlock, Consumer Alignment, CLI, and Diagnostics

* **Hardened pinned CI:** Sibling workflows extract `tool_commit` with POSIX `awk`. They validate `^[0-9a-f]{40}$`. They sparse-checkout `tools/srx-brand` from hardcoded `Tantrh/sharbh`. They set `permissions: contents: read` and `persist-credentials: false`. They pin Rust `1.92.0+`. They restore cache `srx-brand-<tool_commit>-<runner.os>`. They assert `srx-brand --print-commit` equals `tool_commit`.
* **External Zone-1 airlock:** When `zone: zone1` is set (`Tantrh/tantrh`), `srx-brand` loads `brand/zone1-denylist.yaml`. It scans specs, manifests, plates, SVGs, docs, and image metadata. This scope is stricter than `tn-site`, which checks `RUST_BRAND_BANNED` only on `.html` and `.txt`.
* **Downstream consumer alignment:**
  * `Tantrh/tantrh` (`tn-site`): Retire `write_favicons` and `favicons_are_deterministic_valid_ico_and_png`; assert `site/favicon.ico` and `site/assets/*` match `brand/`.
  * `Tantrh/mandrh` (`mn-site`): Replace `og::write_favicons` call in `lib.rs` with copies from `brand/assets/favicon*`; retire `og::write_favicons`, the `sips` helper in `wallpaper.rs`, and both tests (`favicons_are_deterministic_valid_ico_and_png`, `render_thumbnail_is_deterministic_png`).
  * `Tantrh/shulni` (`sn-site`): Update `og.rs` to return an error on missing, symlinked, or oversize `brand/assets/favicon*`. Update `favicons_from_repo_rejects_symlinks_and_falls_back_on_oversize_or_missing`.
  * `Tantrh/prangri` (`pn-site`): Keep `brand/assets/social-banner.jpg` as default website `og:image` per `design/narrative.md` and `design/voice.md`.
  * `Tantrh/sharbh`: Keep `ALLOWED_SUBMODULES` in `tools/srx-xtask/src/validate.rs` and `.gitmodules` on `https://github.com/Tantrh/*.git`.

#### CLI Surface

| Command | Purpose |
| :--- | :--- |
| `srx-brand --print-commit` | Print embedded `SRX_BRAND_COMMIT` (40-char hex or `"workspace"`) for CI verification. |
| `srx-brand sync [--repo <path>] [--master <path>] [--tool-commit <sha40>] [--social-kit <dir>]` | Validate inputs, strip metadata, generate active assets, update `brand/manifest.yaml`, `mirrors`, and `srx:brand` blocks. |
| `srx-brand check [--strict \| --allow-untracked] [--repo <path>]` | Verify hashes, optical QA, SVG security, hexes, mirrors, Zone-1 airlock, and math-only social bounds. |

Legacy `--pillar` prints a deprecation warning and fails if it disagrees with `brand/spec.yaml`. Legacy `--skip-social-card` is removed.

#### Structured Diagnostic Codes

| Code | Trigger | Remediation |
| :--- | :--- | :--- |
| `[BRAND_DRIFT]` | Asset SHA-256, bytes, or size differs from `brand/manifest.yaml`. | Run `srx-brand sync --repo .`. |
| `[BRAND_UNTRACKED]` | Unlisted regular file exists under `brand/` (under `--strict`). | Delete file, move to `.srx/brand-drafts/`, or classify in `brand/spec.yaml`. |
| `[BRAND_SYMLINK]` | Symlink, reparse point, or traversal in `brand/`, `--master`, or `mirrors` ancestors. | Replace symlink with a regular file inside the allowed path. |
| `[BRAND_MIRROR_DRIFT]` | External `mirrors` target differs from or lacks `source`. | Run `srx-brand sync --repo .`. |
| `[BRAND_SPEC_INVALID]` | Bad YAML, duplicate/unknown key, bad `schema_version`, bad `tool_commit`, or missing `srx:brand` marker. | Fix `brand/spec.yaml`, `brand/manifest.yaml`, or doc marker. |
| `[BRAND_CAP_EXCEEDED]` | Favicon `> 32,768 B`, `social-preview.png >= 900,000 B` after fallback, or master over cap. | Reduce plate complexity or dimension cap. |
| `[BRAND_HEX_DRIFT]` | SVG color literal missing from theme file, `artwork_stops`, or `cut_contour`. | Update plate `data-slot` or `spec.yaml`. |
| `[BRAND_SVG_SECURITY]` | Disallowed tag, `<text>`, attribute, DTD, URL, non-hex color, or print opacity. | Fix vector plate and re-run `srx-brand sync`. |
| `[BRAND_MASTER_QA]` | Plate fails width, bezel, perimeter delta, fill ratio, centroid, or chunk allowlist. | Fix plate margins, framing, or metadata. |
| `[BRAND_ZONE1]` | `zone: zone1` repo matches `zone1-denylist.yaml`. | Remove forbidden term or URL. |

---

## Alternatives Considered

### Alternative A: Commit All Legacy and Deferred Social Rasters to Git

* **Pros:** Every platform image sits ready in Git with zero build step.
* **Cons:** Retains `66` legacy Register B social rasters across `sharbh`, `shulni`, and `prangri` alone (`22` each), increasing Git size on each regeneration. Competes with `pn-site` (`12 MiB` `gh-pages`, `32 MiB` `website`) and `srx-site` (`25 MiB` slim, `96 MiB` full) caps. Ships files for channels deferred in `VOICE.md` and `ADR-0009`/`ADR-0033`.
* **Reason for Rejection:** Violates channel deferrals, increases repository size, and breaks the `0 B` generated-font precedent in [brand.md](./brand.md).

### Alternative B: Keep Lossy `1344×756` JPEG as Canonical Master

* **Pros:** Needs zero re-exported plates.
* **Cons:** Scaling `1344×756` JPEGs by `3.6×–6.5×` by pixel area (`1.9×–2.56×` linear) exposes ringing and banding. Capping at `<= 1.0×` drops desktop and ultrawide wallpapers.
* **Reason for Rejection:** Cannot produce banding-free `2560×1440` or `3440×1440` wallpapers without lossless `>= 2560 px` plates.

### Alternative C: Delete All Pre-Foundry Register B Artwork

* **Pros:** Keeps only Foundry files inside `brand/`.
* **Cons:** Removes roughly `38` published legacy wallpapers and breaks references in `brand/ICONOGRAPHY.md`.
* **Reason for Rejection:** Breaks active wallpaper links. Freezing legacy wallpapers as `curated` (`source_master: null`) and removing `brand/drafts/containment_legacy.jpg` keeps Git small without dead links.

### Alternative D: Rewrite Git History with `git filter-repo`

* **Pros:** Reclaims historical packfile bytes from `385` drafts.
* **Cons:** Invalidates SSH-signed SHAs, release tags, submodule pins, and clones. Violates no-force-push policy on `main`.
* **Reason for Rejection:** Breaks signed commit history and branch-protection rules.

### Alternative E: Add `resvg >= 0.45.0` or Encode Paths in Rust/TOML

* **Pros:** `resvg >= 0.45.0` (`Apache-2.0 OR MIT`) is allowed under `deny.toml` (`<0.45.0` is banned) and rasterizes SVGs directly.
* **Cons:** Adds a large renderer dependency tree to `tools/srx-brand` when pre-rendered PNG overlays cover all raster lockups. Raw Bezier paths in Rust or TOML break visual editing.
* **Reason for Rejection:** Unnecessary dependency and poor editing workflow compared with previewable `brand/plates/*.svg` and PNG overlay files.

### Alternative F: Build `srx-font export-wordmark-glyphs` and `wordmark_glyphs.rs`

* **Pros:** Generates Latin outlines dynamically from `tools/srx-font` source.
* **Cons:** Builds a permanent cross-tool codegen pipeline and CI freshness gate solely for five constant pillar names.
* **Reason for Rejection:** Over-engineered once pre-outlined `brand/plates/lockup-*.svg` plates and PNG overlays solve all five lockups.

### Alternative G: Runtime `.ttf` Outline Reader via `ttf-parser`

* **Pros:** Reads any `Apache-2.0` `.ttf` file at runtime.
* **Cons:** Adds a dependency and requires staged `.ttf` files on every CI run because Git keeps `0 B` of font binaries.
* **Reason for Rejection:** Adds build-order friction without solving a real problem.

### Alternative H: Floating `Tantrh/sharbh@main` or Five Separate Verifiers

* **Pros:** Avoids `tool_commit` bumps (floating `main`) or cross-repo fetch (five scripts).
* **Cons:** Floating `main` breaks four sibling CIs from one commit. Five scripts drift in QA and SVG security rules.
* **Reason for Rejection:** Trades reproducibility for fragile coupling or five-way drift.

### Alternative I: Drop `tantrh/brand/` and Store Assets Only in `site/assets/`

* **Pros:** Eliminates duplicate mirror files in `Tantrh/tantrh`.
* **Cons:** Breaks uniform `brand/` layout across all five repositories.
* **Reason for Rejection:** Breaks cross-repo layout parity when enforced `mirrors` keep both paths identical.

---

## Non-Functional Requirements

### Security, Licensing, and Zone-1 Isolation

* **Licenses:** `tools/srx-brand` stays `Apache-2.0`, passes `cargo deny check licenses`, and adds zero `resvg`, `usvg`, `OFL-1.1`, or copyleft crates. `REUSE.toml` covers `tools/**`.
* **Safety:** `tools/srx-brand/Cargo.toml` sets `unsafe_code = "forbid"`, `unwrap_used = "deny"`, and `expect_used = "deny"`.
* **Sanitization:** Enforce full `[BRAND_SVG_SECURITY]`, strict chunk allowlists, `MAX_IMAGE_DIM = 4096`, `MAX_WALK_DEPTH = 64`, `MAX_WALK_ENTRIES = 4096`, POSIX `O_NOFOLLOW`, Windows `create_new(true)` plus reparse-point checks, and atomic renames.
* **Zone-1 airlock:** Load `brand/zone1-denylist.yaml` inside `Tantrh/tantrh` and reject matches with `[BRAND_ZONE1]`.

### Performance, Storage, and Site Caps

* **Favicons:** Each favicon must stay `> 0 B` and `<= 32,768 B`.
* **Social card:** `brand/assets/social-preview.png` must stay `< 900,000 B`.
* **Static-site budgets:** Committed active assets must stay within `pn-site` (`12 MiB` `gh-pages`, `32 MiB` `website`) and `srx-site` (`25 MiB` slim, `96 MiB` full) caps.
* **CI speed:** Commit-keyed caching (`srx-brand-<tool_commit>-<runner.os>`) avoids repeated release builds. Math-only social checks keep `check --strict` fast.

### Determinism, Rollout, and Rollback

* **Generation and verification:** Run canonical `sync` on `ubuntu-latest`. Verify `check --strict` on `ubuntu-latest`, `macos-latest`, and `windows-latest` with `.gitattributes` `eol=lf`.
* **Pre-migration tags:** Create annotated `pre-brand-v2` tags on all five repos (including `Tantrh/sharbh`) before Phase 1 edits or destructive cleanup.
* **Rollback:** Separate additive sync commits from `brand/drafts/` deletion commits. Reverting a deletion commit restores files and requires temporarily switching CI from `check --strict` to `check --allow-untracked` (or checking out `pre-brand-v2`) until drafts are removed again.

---

## Risks and Mitigations

| Risk | Mitigation |
| :--- | :--- |
| Optical QA false positives on dark or asymmetric emblems | Tune `target_fill_ratio`, `icon_fill_ratio`, `focal_rect`, and `rim_rgb` per repo in `brand/spec.yaml`. |
| `social-preview.png` overflows `900,000 B` from sharper plates | Fall back deterministically through `256`-color and `128`-color indexed PNGs before `[BRAND_CAP_EXCEEDED]`. |
| Cross-OS `zlib-rs` / `image` float differences | Run canonical generation on `ubuntu-latest` and hash/QA verification across three OSes. |
| Sibling `tool_commit` skew across repos | Each repo upgrades intentionally via PR; cache keys isolate binaries per SHA. |
| Spoofed SVG bypass of `srx-docgen` checks | Skip strictly by `brand/manifest.yaml` `generated:` membership, never by comment strings. |
| Partial file writes on failed `sync --master` | Run QA before writes, stage into temporary files, and rename atomically. |

---

## Additional Resources

* [Design Index](./README.md)
* [Design-Token System Spec](./brand.md)
* [Icon System Spec](./icons.md)
* [Font Suite Spec](./font.md)
* [Narrative Architecture](./narrative.md)
* [Verbal Identity Spec](./voice.md)
* [Merchandise Store Design](./shop.md)
* [Iconography Reference](../brand/ICONOGRAPHY.md)
* [REUSE Licensing Map](../REUSE.toml)
* [Workspace Rules](../AGENTS.md)

## Future Improvements

* **Signed prebuilt `srx-brand` release binaries:** Publish signed multi-OS binaries keyed to `tool_commit` so fresh CI runners skip first-time compilation.
* **Automated Release ZIP publishing:** Attach `dist/brand/social/` archives as verifiable GitHub Release assets on each pillar tag.
* **Extended-script lockup plates:** Add non-Latin pre-outlined `lockup-*.svg` plates and overlays if future Zone-2 lockups require Devanagari.

---

## Detailed Implementation Plan

All changes use pure Rust (`Edition 2024`, Cargo resolver `3`). `shulni`, `prangri`, and `mandrh` are both standalone sibling repos (`../shulni`, `../prangri`, `../mandrh`) and submodules inside `Tantrh/sharbh`. `tantrh` (`../tantrh`) is standalone only.

### Unified Target Files (Phases 0–4)

#### Phase 0 — `Tantrh/sharbh` Tooling Foundation (Transitional CI Mode)

1. `tools/srx-brand/Cargo.toml` (`Modify`), `tools/srx-brand/build.rs` (`Create`), and `tools/srx-xtask/src/main.rs` (`Modify`) — Replace `"Sharbh Trika Foundry"` wording in `Cargo.toml` and `srx-xtask` help text. Keep `image` (`jpeg`, `png`) and `flate2` (`rust_backend`). Embed `SRX_BRAND_COMMIT` in `build.rs`.
2. `tools/srx-brand/src/spec.rs` (`Create`) — Build strict YAML subset parser for `brand/spec.yaml` with hard caps. Read `bg_recessed` and `accent_primary` from `theme_file` and `theme_section`. Reject empty, `brand/`, or overlapping `delegated` prefixes.
3. `tools/srx-brand/src/manifest.rs` (`Create`) — Build schema v2 `brand/manifest.yaml` parser and writer (`tool_commit: "workspace"` or 40-char hex). Walk `brand/` with depth/entry caps. Verify external `mirrors` and ancestor symlinks.
4. `tools/srx-brand/src/compositor.rs` (`Create`) — Add transparent plate compositing, PNG overlay blending, optical QA math, strict chunk allowlists, `social-preview.png` fallback ladder, math-only social checks, and full encoding test helper.
5. `tools/srx-brand/src/svg.rs` (`Create`) — Substitute `data-slot` colors into `brand/plates/*.svg`. Run full `[BRAND_SVG_SECURITY]`, print flatness, `zone1-denylist.yaml`, and `srx:brand` doc-block updates (fail closed on missing markers).
6. `tools/srx-brand/src/lib.rs` and `tools/srx-brand/src/main.rs` (`Modify`) — Replace `"Sharbh Trika Foundry"` in `lib.rs` line 1. Wire `--print-commit`, `sync`, and `check`. Use POSIX `O_NOFOLLOW` or Windows `create_new(true)` plus reparse-point checks and atomic renames. Keep `sha256_hex` and migrate `sync_and_check_roundtrip_and_drift_detection`, `sharbh_canvas_matches_brand_tokens_recessed`, `mandrh_pillar_parse_and_spec_match_contract`, and `tantrh_pillar_parse_and_spec_match_contract`.
7. `tools/srx-docgen/src/check.rs` and `tools/srx-docgen/src/lib.rs` (`Modify`) — Skip SVG paths listed under `generated:` in schema v2 `brand/manifest.yaml` (skip nothing if missing or `v1`). Emit `OWNERSHIP_CONFLICT` if any of the eight UI diagram SVGs appear under `generated:`.
8. `.gitattributes` (`Modify`) and `.github/workflows/brand-sync.yml` (`Modify`) — Enforce `eol=lf` for `*.yaml`, `*.toml`, `*.svg`, and `*.md`. Run transitional `check --allow-untracked` across `ubuntu-latest`, `macos-latest`, and `windows-latest` until Phase 4 cleanup.

#### Phase 1 — Preflight, Tags, Masters, Plates, and Specs

9. Preflight and tag (`../tantrh`, `../mandrh`, `../prangri`, `../shulni`, and `Tantrh/sharbh`) — Pull `origin/main` in each standalone checkout. Create annotated tag `pre-brand-v2` in all five repos before any Phase 1 file write.
10. `brand/masters/foundry-subject.png` in all five repos (`Create`) — Add lossless RGBA8 `>= 2560 px` transparent plates (borderless `Tantrh`, enlarged `Sharbh` ruby). Do not commit legacy `curated-*.png` files.
11. `brand/plates/{emblem-full,emblem-mono,lockup-dark,lockup-light}.svg` and `brand/plates/lockup-overlay.png` in all five repos, plus `trinity-lockup-{dark,light}.svg` and `trinity-overlay.png` in `sharbh` (`Create`) — Author default-hex `data-slot` vector plates and pre-outlined lockups (zero `<text>`) plus transparent PNG overlays.
12. `brand/spec.yaml` in all five repos (`Create`) — Populate normative v2 `spec.yaml` (exact `11` SVG outputs in `sharbh`, `8` in siblings; `curated` with `source_master: null`; `delegated`; `mirrors` in `tantrh`).
13. `../tantrh/brand/tokens.toml` and `../tantrh/brand/zone1-denylist.yaml` (`Create`) — Add flat `schema_version = 2` palette file and externalized Zone-1 denylist seeded from `tn-site`.

#### Phase 2 — Leaf Repo Additive Sync and Consumer Updates

14. `../tantrh/` — `brand/manifest.yaml`, `brand/assets/*`, `brand/print/*`, `brand/social/*`, `brand/wallpapers/*`, `site/assets/*`, `site/favicon.ico` (`Create/Modify`), `crates/tn-site/src/main.rs` (`Modify`, retire `write_favicons` and `favicons_are_deterministic_valid_ico_and_png`), `.gitignore` (`Modify`, add `.srx/brand-drafts/` and `dist/brand/`), and `.github/workflows/deploy.yml` (`Modify`, commit-keyed transitional CI). Run pinned `srx-brand sync --tool-commit <sha40>`.
15. `../mandrh/` — `brand/manifest.yaml`, `brand/assets/*`, `brand/print/*`, `brand/social/*`, `brand/wallpapers/*`, `brand/{ICONOGRAPHY,print/README,social/README,wallpapers/README}.md` (`Create/Modify`, seed `srx:brand` markers; note hero/social dimensions standardize from `1600×900`/`1200×630` to `1344×756`/`1280×640`), `crates/mn-site/src/lib.rs` (`Modify`, replace `og::write_favicons` call), `crates/mn-site/src/og.rs` (`Modify`, retire `write_favicons` and `favicons_are_deterministic_valid_ico_and_png`), `crates/mn-site/src/wallpaper.rs` (`Modify`, retire macOS `sips` helper and `render_thumbnail_is_deterministic_png`), `.gitignore` (`Modify`, add `.srx/brand-drafts/`), and `.github/workflows/brand-sync.yml` (`Create`). Run pinned `srx-brand sync --tool-commit <sha40>`.
16. `../prangri/` — `brand/manifest.yaml`, `brand/assets/*`, `brand/print/*`, `brand/social/*`, `brand/wallpapers/*`, `brand/{ICONOGRAPHY,print/README,social/README,wallpapers/README}.md` (`Create/Modify`, seed `srx:brand` markers), `.gitignore` (`Modify`, add `.srx/brand-drafts/`), and `.github/workflows/brand-sync.yml` (`Create`). Keep `brand/assets/social-banner.jpg` in `crates/pn-site/src/prangri/routes.rs`. Run pinned `srx-brand sync --tool-commit <sha40>`.
17. `../shulni/` — `brand/manifest.yaml`, `brand/assets/*`, `brand/print/*`, `brand/social/*`, `brand/wallpapers/*`, `brand/{ICONOGRAPHY,print/README,social/README,wallpapers/README}.md` (`Create/Modify`, seed `srx:brand` markers), `crates/sn-site/src/og.rs` (`Modify`, fail closed and update `favicons_from_repo_rejects_symlinks_and_falls_back_on_oversize_or_missing`), `.gitignore` (`Modify`, add `.srx/brand-drafts/`), and `.github/workflows/brand-sync.yml` (`Create`). Run pinned `srx-brand sync --tool-commit <sha40>`.

#### Phase 3 — Leaf Repo Draft Cleanup and Strict CI

18. `../shulni/` (`133` drafts + `22` Register B social rasters), `../prangri/` (`125` drafts + `22` Register B social rasters), `../mandrh/` (`0` drafts + unlisted legacy social files), `../tantrh/` (`0` drafts + unlisted legacy social files) (`Delete/Modify`) — In one revertible signed commit per repo, delete drafts and unlisted legacy social files. Switch CI from `--allow-untracked` to `--strict`.

#### Phase 4 — `Tantrh/sharbh` Lockstep Sync, Submodules, and Draft Cleanup

19. `brand/manifest.yaml`, `brand/assets/*`, `brand/print/*`, `brand/social/*`, `brand/wallpapers/*`, `brand/ICONOGRAPHY.md`, `brand/{print,social,wallpapers}/README.md`, `.gitignore` (`Modify`) — Seed `srx:brand` markers. Run `SRX_NO_PREBUILT=1 cargo xtask brand sync --repo .`. Remove the `containment_legacy.jpg` note, update stale `22`/`15` asset counts, and update `social-preview.png` `og:image` text to `brand/assets/social-banner.jpg` in `brand/ICONOGRAPHY.md`. Add `.srx/brand-drafts/` to `.gitignore`.
20. `shulni`, `prangri`, `mandrh` submodule gitlinks (`Modify`) — Advance pointers to verified Phase 3 commits.
21. `brand/drafts/**` (`127` files), `22` Register B social rasters (lines 13–34 of `brand/social/README.md`), and `.github/workflows/brand-sync.yml` (`Delete/Modify`) — In one revertible signed commit, delete drafts and Register B social rasters. Switch CI to `check --strict`.

### Verification Plan

* **Build, Lint, and Licenses:**
  * `cargo clippy --manifest-path tools/srx-brand/Cargo.toml --all-targets -- -D warnings`
  * `cargo deny check licenses`
* **Unit and Negative Tests:**
  * `cargo test --manifest-path tools/srx-brand/Cargo.toml` — Cover NIST SHA-256, optical QA (bezel, white border, fill ratio, centroid), chunk allowlists, `social-preview.png` fallback ladder, `[BRAND_DRIFT]`, `[BRAND_UNTRACKED]`, `[BRAND_SYMLINK]`, `[BRAND_MIRROR_DRIFT]`, `[BRAND_SPEC_INVALID]`, `[BRAND_CAP_EXCEEDED]`, `[BRAND_HEX_DRIFT]`, `[BRAND_SVG_SECURITY]`, `[BRAND_ZONE1]`, full social encoding, and `--master` error paths.
  * `cargo test --manifest-path tools/srx-docgen/Cargo.toml` — Verify manifest-driven SVG skip ignores `generated:` paths, skips nothing on missing/`v1` manifest, and emits `OWNERSHIP_CONFLICT` if any UI diagram SVG appears under `generated:`.
* **Cross-OS Determinism and Five-Repo Checks:**
  * Run canonical `sync` on `ubuntu-latest` and assert `git diff --exit-code`.
  * Run `check --strict --repo .` on `ubuntu-latest`, `macos-latest`, and `windows-latest` across all five repos.
  * `Tantrh/sharbh`: `SRX_NO_PREBUILT=1 cargo xtask docs check`, `SRX_NO_PREBUILT=1 cargo xtask validate`, `cargo test --manifest-path tools/srx-site/Cargo.toml`.
  * Siblings: `cargo test` for `sn-site`, `pn-site`, `mn-site`, and `tn-site check site`.
* **On-Demand Social Kit Smoke Check:**
  * `srx-brand sync --repo . --social-kit dist/brand/social` builds all on-demand files and leaves `git status --short` clean.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1109/tvcg.2009.113`](https://doi.org/10.1109/tvcg.2009.113) | `adopt` | [editor](../research/editor.md) | Machado (2009) grounds linear-RGB color-vision deficiency matrices in `brand/themes/*.toml`, which `srx-brand` reads as the single palette source. |
| [`10.1145/1073204.1073303`](https://doi.org/10.1145/1073204.1073303) | `baseline` | [editor](../research/editor.md) | Resolution-independent curve rendering informs clean vector plate geometry across Register A digital and print SVGs. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `baseline` | [editor](../research/editor.md) | Response-time thresholds inform keeping `check --strict` social recipe validation math-only and under `10 ms`. |

---

*Reviewed with EGM (Stages 5–9 + re-audit)*
