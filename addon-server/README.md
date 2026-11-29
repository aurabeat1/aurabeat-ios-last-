# BitChord Addon Server

Node.js 20+ Express server implementing BitChord addon auth (`bitchord-addon-auth.mjs`), Dolby Atmos metadata/query handling, and short-lived HMAC-signed `/media/:id` URLs.

## Setup

```bash
cd addon-server
npm install
cp .env.example .env
```

Edit `.env`:
- `BITCHORD_HOSTS`: comma-separated public hostname(s) users paste into BitChord (lowercase, no scheme/port/path, e.g. `myaddon.example.com`).
- `BITCHORD_AUTH_MODE`: `log` (default, logs failures without blocking) or `enforce` (returns `401`/`503` with `WWW-Authenticate: BitChord ...`).
- `MEDIA_SECRET`: long random string for signing `/media/:id` URLs.

## Run & Test

```bash
npm test
npm start
```

## Acceptance Checks (after deploying with `BITCHORD_AUTH_MODE=enforce`)

```bash
# 1. Manifest stays public and declares bitchordAuth
curl -s https://myaddon.example.com/manifest.json

# 2. Protected routes refuse missing or forged credentials with 401 + WWW-Authenticate
curl -si 'https://myaddon.example.com/search?q=test' | head -5
curl -si https://myaddon.example.com/stream/track-atmos-1 | head -1
curl -si -H 'X-BitChord-Token: x.y.z' -H 'X-BitChord-Proof: v1.0.x' 'https://myaddon.example.com/search?q=test' | head -1
```
