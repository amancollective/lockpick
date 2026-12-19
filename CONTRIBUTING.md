# Contributing to Lockpick

Thanks for helping. Lockpick checks websites from the outside. Changes that keep every check gentle, only ever aimed at sites the owner has proved are theirs, and explained in words a non-expert can act on are the easiest to accept.

## Before you start

- **Bugs:** open an issue with the "Something's broken" form. Say what you did, what you expected and what you saw.
- **Ideas:** open an issue with the "Idea" form before writing code, so we can agree on the shape first.
- **Small fixes** (typos, docs, a clear bug) can go straight to a pull request.

## Working on the code

You need [Node.js](https://nodejs.org) 22 or newer. There's nothing to install: Lockpick uses only what comes with Node.

```bash
npm run dev     # the dashboard at http://localhost:8080
npm test        # run the tests (they scan pretend sites on your own computer)
```

How it fits together:

| Path | What it does |
| --- | --- |
| `server.mjs` | The HTTP routes: the dashboard, scans, the weekly schedule and alerts. |
| `src/checks.js` | Every check Lockpick runs, each with what it means and how to fix it. |
| `src/scan.js` | Runs the checks against one site and works out its grade. |
| `src/verify.js` | Checks that you own a site before Lockpick will scan it. |
| `src/net.js` | Gentle requests, certificate reads, DNS look-ups and port checks, refusing private addresses. |
| `src/store.js` | Sites and their scans, kept as JSON files. |
| `src/auth.js` | The dashboard password and sign-in sessions. |
| `site/app/` | The dashboard, and the demo with a made-up scan. |
| `test/` | Tests that scan pretend sites on your own computer. |

## Guidelines

- **Only sites you've proved are yours.** Lockpick won't scan a site until its owner adds a DNS record or a file, and it checks again before every scan.
- **Look, don't break in.** Checks only read: GET, HEAD and plain connections. No logins tried, no forms sent, no attacks run.
- **Gentle.** A full scan is a few dozen requests, one or two at a time.
- **Every finding says what to do.** A check isn't finished until its fix is written for someone who isn't a security expert.
- **No false alarms if we can help it.** Exposed-file checks look for what the file really contains, not just a 200.
- **Plain language.** Messages and docs are read by people who aren't developers. Say what to do, not what went wrong inside.
- Add or update tests with your change, and run `npm test` before opening a pull request.

## Pull requests

Keep each one to a single change, describe what someone would see before and after, and add a screenshot for anything visual.

By contributing, you agree that your contribution is licensed under the [GNU Affero General Public Licence, version 3](LICENSE).

## Be kind

Assume good intent, keep feedback about the work, and help newcomers. Harassment of any kind isn't welcome here.
