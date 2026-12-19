# Lockpick brand

![Lockpick brand board](brand-board.png)

**The idea:** A pick in a lock: testing your own door the way a burglar would, so you find the weak spot first.

## Files

All in [`assets/brand`](../assets/brand).

| File | Use it for |
| --- | --- |
| `lockpick-logo.svg` | The main logo on dark backgrounds. |
| `lockpick-logo-on-light.svg` | The logo on light backgrounds. |
| `lockpick-logo-transparent.png` | The main logo where SVG isn't accepted. |
| `lockpick-logo-on-bg.svg` / `.png` | The logo on its own background colour, for social posts and previews. |
| `lockpick-wordmark.svg`, `lockpick-wordmark-on-light.svg` | The name alone, where the symbol already appears nearby. |
| `lockpick-symbol.svg`, `lockpick-symbol-on-light.svg` | The symbol alone: avatars, favicons, small spaces. |
| `lockpick-app-icon.svg`, `lockpick-app-icon-1024.png` | App and home screen icons. |

## Colour

| Name | Hex | Use |
| --- | --- | --- |
| Deep green | `#07170F` | The main background. |
| Card | `#0D2318` | Cards and panels. |
| Ink | `#E8FFF1` | Text on Deep green. |
| Body | `#9DBFAB` | Longer text. |
| Signal | `#3BFF8C` | The accent: buttons, links, passed checks. |
| Amber | `#FFC24B` | Medium findings. |
| Red | `#FF5C6C` | High findings. |

Ink on Deep green has a contrast of 17.6 to 1, Body on Deep green 9.2 to 1 and Signal on Deep green 13.9 to 1. Signal buttons use Deep green text.

## Type

- **Logo:** the wordmark is drawn as outlines in the SVG files. Use the files instead of retyping it.
- **Headings:** Space Grotesk.
- **Everything else you read:** Inter.
- **Evidence, records and codes:** JetBrains Mono.

All are free under the SIL Open Font Licence and ship in [`site/fonts`](../site/fonts).

## Logo rules

- Leave clear space around the logo at least half the symbol's height on every side.
- Smallest size: 96 pixels wide for the full logo, 20 pixels for the symbol.
- Use the main files on dark backgrounds and the `-on-light` files on light ones. Don't put the logo on busy photos.
- Don't stretch, rotate, recolour, add shadows or outlines, or rearrange the symbol and the name.

## Voice

Calm and direct, like a good security lead talking to a founder. Say what an attacker could do and what to change: "Your .env file can be downloaded. It holds your database password. Block it in your server settings, then change the password."

## Using the name and logo

The code is released under the GNU Affero General Public Licence, version 3, but the Lockpick name and logo identify this project. You're welcome to use them to point to Lockpick, for example in an article, a tutorial or a link to this repository. Please don't use them as the name or logo of your own product, a fork you publish, or a hosted service, and don't suggest that Lockpick or Aman Dudeja endorses something it doesn't. If you publish your own version, give it its own name.
