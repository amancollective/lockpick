<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/lockpick-logo-on-light.svg">
    <img src="assets/brand/lockpick-logo.svg" alt="Lockpick" width="280">
  </picture>
</p>

<p align="center"><b>Find the holes in your site before someone else does.</b><br>An outside-in security check for websites you own: HTTPS, headers, exposed files, cookies, open databases and spoofable email, each with a fix in plain words. It checks again every week. You host it.</p>

<p align="center">
  <a href="#install-it"><b>Install it</b></a> ·
  <a href="https://amancollective.github.io/lockpick/app/">Try the demo</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="https://amancollective.github.io/lockpick/">Website</a>
</p>

![A Lockpick scan of an example site: grade D, an exposed .env file, a clickjacking risk and a missing DMARC record, each with how to fix it.](docs/example.png)

## What it does

Most small companies never get a security review until a customer's questionnaire asks for one, or something leaks. Yet most break-ins start with things anyone can see from outside: an `.env` file left downloadable, a database open to the internet, a certificate about to run out. Lockpick looks for those.

- **Add a site, prove it's yours, press Scan.** In about a minute you get a grade from A to F and a short list of problems, worst first.
- **Every finding says what it means and what to change,** written for a founder or a developer who isn't a security expert. Download the list as a report to hand to whoever fixes it.
- **Checks again on a schedule,** every week or every day, and posts to Slack when something new turns up.
- **Accept a risk** you've decided to live with, and it stops counting against the grade.
- **Gentle and honest.** It only reads. A full scan is a few dozen requests, one at a time. [Try the demo](https://amancollective.github.io/lockpick/app/) to see a scan of a made-up site.

## Only sites you own

Lockpick won't scan a site until you prove you control it, in one of two ways:

- **A DNS record:** a TXT record named `_lockpick.yoursite.com` with the value Lockpick shows you.
- **A file:** a text file at `https://yoursite.com/.well-known/lockpick.txt` holding the code Lockpick shows you.

It checks for the record again before every scan, so removing it stops the scans. It also refuses private and internal addresses, so it can't be used to look around a network it runs on.

## What it checks

| Area | Checks |
| --- | --- |
| **HTTPS** | The site works over HTTPS; plain HTTP redirects to it; the certificate is trusted and has more than 30 days left; TLS 1.0 and 1.1 are off; HSTS is set. |
| **Headers** | Clickjacking protection; a Content Security Policy; `nosniff`; a Referrer-Policy; no software versions shown; cookies marked Secure, HttpOnly and SameSite; CORS doesn't let other sites read signed-in pages. |
| **Exposed files** | `.git`, `.env`, AWS credentials, `.htpasswd`, `wp-config.php` backups, database dumps, `server-status`, `phpinfo.php`, `.DS_Store`, debug logs, folder listings, phpMyAdmin and Adminer, scripts loaded over plain HTTP, and a `security.txt`. Each file is confirmed by what's inside, so a site that answers every address with the same page doesn't cause false alarms. |
| **Email and DNS** | SPF and DMARC, so nobody can easily send email as you; DNS records pointing at a GitHub Pages, Heroku, S3, Azure, Shopify or Ghost site that no longer exists, which someone else could claim. |
| **Open ports** | MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, Memcached, Docker, FTP, Telnet, Remote Desktop and VNC. Lockpick connects and closes; it sends nothing. |

The grade starts at 100. Each high finding takes off 25, medium 10 and low 3. Any high finding means a D or an F.

**What it isn't.** Lockpick is a quick, careful health check from outside, not a penetration test. It doesn't sign in, try passwords, fill in forms, look for bugs in your code or test anything behind a login. A clean grade means none of the common, visible mistakes, not that the site can't be broken into.

## Install it

Lockpick needs to run somewhere that's always on, for the weekly checks. Pick one way:

### On Render

1. Fork this repository on GitHub.
2. In [Render](https://render.com), click **New**, then **Blueprint**, and pick your fork. Render reads `render.yaml` and sets everything up, with a small disk for your results. The disk needs a paid plan; on the free plan everything would be lost each time the app restarts.
3. When Render asks for `LOCKPICK_ALERT_WEBHOOK`, paste a Slack incoming-webhook address if you want alerts, or leave it empty.
4. Open your app's address and sign in. The password is the `LOCKPICK_PASSWORD` value Render made for you, under **Environment**.

### With Docker

```bash
docker build -t lockpick .
docker run -d -p 8080:8080 -v lockpick-data:/data \
  -e LOCKPICK_PASSWORD='choose-a-long-password' \
  lockpick
```

Open `http://your-server:8080` and sign in with that password.

### On your own computer

You need [Node.js](https://nodejs.org) 22 or newer.

```bash
git clone https://github.com/amancollective/lockpick.git
cd lockpick
npm start
```

Open [http://localhost:8080](http://localhost:8080). Without a password, the dashboard only opens on the computer running it. Scans run from wherever Lockpick runs, so on your laptop they stop when it sleeps.

## Your first scan

1. Click **Add a site** and type its address, like `example.com`.
2. Add the TXT record Lockpick shows you in your DNS settings (at Cloudflare, your registrar or your host), or upload the file. DNS changes can take a few minutes to an hour.
3. Click **Check now**. Once it's found, the first scan starts by itself.
4. Fix the findings, worst first, and press **Scan now** to check your work. **Download report** gives the list as a Markdown file to send to your developer.

## Settings

| Setting | What it does |
| --- | --- |
| `LOCKPICK_PASSWORD` | Your dashboard password. Needed on any server. |
| `LOCKPICK_ALERT_WEBHOOK` | Optional. A Slack incoming-webhook address (or anything that accepts the same message). Lockpick posts when a scan finds a new high or medium problem, and when a site's verification record disappears. |
| `LOCKPICK_DATA_DIR` | Where sites and scans are kept. Default `./data`. |
| `LOCKPICK_TRUST_PROXY` | Set to `1` behind a proxy such as Render's. |
| `LOCKPICK_ALLOW_PRIVATE` | Set to `1` to scan sites on private addresses, like an office network. Leave it off on a public server. |
| `PORT`, `HOST` | Where to listen. Default `127.0.0.1:8080`; use `HOST=0.0.0.0` on a server. |

## Making changes

```bash
npm test     # the tests scan pretend sites, so they touch nothing on the internet
```

Every check is in `src/checks.js`, with its wording and its fix. Network access is in `src/net.js`; ownership checks are in `src/verify.js`; the dashboard and demo are in `site/app/`. New checks should only read, and must explain their fix in plain words. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Want help?

Lockpick is made by **Aman Dudeja**. If you'd like it set up for your sites, or a full security review and SOC 2 readiness for your company, get in touch at **[amandudeja.com](https://amandudeja.com)**.

## Licence

Lockpick is released under the [GNU Affero General Public License v3.0](LICENSE). You can use it, change it and run it for your own sites or your clients' sites. If you change it and offer it to others as a service, you have to share your changes under the same licence. We chose the AGPL so improvements to the checks come back to everyone who relies on them.

The fonts are under the SIL Open Font Licence (see [site/fonts](site/fonts/README.md)). The example site and its findings are made up. The Lockpick name and logo identify this project; see [docs/brand.md](docs/brand.md) for how to use them.

## Contributing

Bug reports, ideas and fixes are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md). If you find a security problem in Lockpick itself, follow [SECURITY.md](SECURITY.md) instead of opening an issue.
