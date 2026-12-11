# Sift branding

The Sift identity: a sieve. The mark is one continuous **S** ribbon with three
square **apertures** punched along it, shrinking from top to bottom - many
things go in, fewer come out. It is the product in one glyph: filtering noise
down to signal.

## Files

| File | Use |
|---|---|
| `sift-mark.svg` | Primary icon: mint S on an ink tile. App icon, favicon, avatar. |
| `sift-mark-mono.svg` | One-colour S (ink) on transparent. Print, stamps, light surfaces. |
| `sift-logo-dark.svg` | Horizontal lockup for dark surfaces. |
| `sift-logo-light.svg` | Horizontal lockup for light surfaces. |
| `*.png` | Rendered previews (512 px mark, lockups at 2x). |

All SVGs are hand-built and flat: no gradients, no filters, no embedded
fonts in the mark. The wordmark is live text in the system UI sans stack
(`Helvetica Neue`/`Arial` fallback) so it can be re-set in a licensed
typeface later without touching the mark.

## Colour

| Token | Hex | Use |
|---|---|---|
| Ink | `#0B0F14` | Tile background, mono mark, wordmark on light |
| Signal (mint) | `#3DDC97` | The S on the tile |
| Paper | `#F2F5F9` | Wordmark on dark |
| Muted | `#8A93A6` | Tagline on dark |
| Slate | `#5B6472` | Tagline on light |
| Surface | `#F7F8FA` | Light preview background |

## Rules

- The mark is the whole tile or the whole lockup; never redraw the S with a
  different stroke, mirror it, or move the apertures off the ribbon.
- Keep clear space of at least one tile corner radius (56/256 of the tile
  width) on every side.
- Minimum sizes: tile 16 px (the S and one aperture still read), lockup
  160 px wide.
- On a busy photo, use the tile version; the mono version is for one-colour
  output only.

## Re-rendering the previews

```sh
cd branding
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
"$CHROME" --headless --hide-scrollbars --window-size=512,512 \
  --screenshot=sift-mark.png "file://$PWD/sift-mark.svg"
"$CHROME" --headless --hide-scrollbars --window-size=780,560 \
  --screenshot=preview.png "file://$PWD/preview.html"
```
