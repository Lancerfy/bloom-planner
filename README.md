# Bloom planner

A cute, phone-first daily planner, checklists and weekly meal planner. Plain static site: no build step.

Files: `index.html` (the whole app), `manifest.webmanifest` + icons (add to home screen), `sw.js` (offline + reminder notifications).

Host it anywhere static (GitHub Pages or Cloudflare Pages): serve this folder as the site root over HTTPS.

Data lives in the browser on the device (localStorage). Use Me > Make share code to back up or move to another phone.

## Reminders

`push/` is a small Cloudflare Worker (free plan) that sends reminder notifications even when Bloom is closed, the same way the LFC Tracker's alerts work. The app sends it the next week's timed reminders whenever they change; a cron every minute sends the ones that are due, encrypted for the phone.

It deploys itself from `.github/workflows/alerts.yml` once the repo has two Actions secrets: `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. The workflow writes the worker's address to `push/config.json`, which the app reads. Tests: `node push/test.mjs`.

On iPhone, reminders need Bloom added to the Home Screen and opened from there.
