# Sharbh Social Media Brand Kit (`sr`)

* **Author:** Sarvex Jatasra
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **References:** [Verbal Identity Kit](../VOICE.md) | [LinkedIn Presence](../../design/linkedin.md)

This directory stores active Register A platform-sized social media assets for **Sharbh (`sr`)**. Deferred Register B social kits build on demand into gitignored `dist/brand/social/` via `srx-brand sync --social-kit dist/brand/social`.

## Active Register A Social Kit

<!-- srx:brand:start:inventory_social -->
| Path | Size | Channel Key | Register | Bytes |
| :--- | :--- | :--- | :--- | ---: |
| `brand/social/avatar-mark-512.png` | 512x512 | active | A | 144780 |
| `brand/social/linkedin-banner-foundry.jpg` | 1584x396 | active | A | 57283 |
| `brand/social/og-foundry-1200x630.jpg` | 1200x630 | active | A | 79853 |
| `brand/social/x-header-foundry.jpg` | 1500x500 | active | A | 75188 |
| `brand/social/x-header-trinity-lockup.jpg` | 1500x500 | active | A | 56244 |
| `brand/social/youtube-banner-foundry.jpg` | 2560x1440 | active | A | 158462 |
<!-- srx:brand:end:inventory_social -->

## LinkedIn `M0` Asset Notes

* **Logo and Company Page cover (`OQ-L2`):** LinkedIn's live creation form recommends `300 x 300px` logos (`JPG`, `JPEG`, `PNG`) and shows cover upload settings after page creation. Confirm live Company Page cover dimensions (`1128×191` vs. `1512×256`) inside the created `Tantrh` page before adding a new cover target to `crates/srx-brand`.
* **Personal vs. Company banners:** `linkedin-banner-personal.jpg`, `linkedin-banner-trinity.jpg`, and `linkedin-banner-foundry.jpg` (`1584×396`, `4:1`) serve personal LinkedIn profiles only, not the `Tantrh` Company Page cover.
* **Active `M0` uploads:** Use `avatar-mark-512.png` for the `Tantrh` Company and `Sharbh` Product logos, and `og-foundry-1200x630.jpg` for link previews and post shares.
