import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { createBitChordAuth } from './bitchord-addon-auth.mjs';

const DEFAULT_HOSTS = (process.env.BITCHORD_HOSTS ?? 'aurabeat-ios-last-sigma.vercel.app')
  .split(',')
  .map((h) => h.trim())
  .filter(Boolean);

// One verifier instance per process at module scope so the JWKS key cache is shared across requests.
const defaultVerifier = createBitChordAuth({ hosts: DEFAULT_HOSTS });

const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');
if (!process.env.MEDIA_SECRET) {
  console.warn('[bitchord-addon] MEDIA_SECRET is not set; using an ephemeral secret (signed media URLs will invalidate on restart).');
}

export const MANIFEST = {
  id: 'com.example.bitchord.dolby',
  name: 'BitChord Dolby & Lossless Addon',
  version: '1.0.0',
  description: 'BitChord addon with Dolby Atmos support and BitChord addon auth.',
  resources: ['search', 'stream'],
  bitchordAuth: true,
  settings: [
    {
      key: 'quality',
      default: 'LOSSLESS',
      options: [{ value: 'LOSSLESS' }, { value: 'HIGH' }, { value: 'LOW' }],
    },
    {
      key: 'atmos',
      default: 'auto',
      options: [{ value: 'auto' }, { value: 'on' }, { value: 'off' }],
    },
  ],
};

// Replace this sample catalog with your own search & media backend (S3/R2/local/etc.).
const SAMPLE_CATALOG = [
  {
    id: 'track-atmos-1',
    title: 'Sample Track (Dolby Atmos)',
    artist: 'Example Artist',
    album: 'Spatial Sessions',
    duration: 215,
    format: 'eac3-joc',
    audioQuality: 'LOSSLESS',
    audioMode: 'DOLBY_ATMOS',
    audioModes: ['DOLBY_ATMOS'],
    atmos: true,
    codec: 'eac3-joc',
  },
  {
    id: 'track-lossless-1',
    title: 'Sample Track (Stereo Lossless)',
    artist: 'Example Artist',
    album: 'Spatial Sessions',
    duration: 215,
    format: 'flac',
    audioQuality: 'LOSSLESS',
    audioMode: 'STEREO',
    audioModes: ['STEREO'],
    atmos: false,
    codec: 'flac',
  },
];

export function signMediaUrl({ id, baseUrl, mediaSecret, ttlSeconds = 1800 }) {
  const safeTtl = Math.max(300, Number(ttlSeconds) || 1800);
  const exp = Math.floor(Date.now() / 1000) + safeTtl;
  const sig = crypto.createHmac('sha256', mediaSecret).update(`${id}.${exp}`).digest('base64url');
  const cleanBase = baseUrl.replace(/\/+$/, '');
  return `${cleanBase}/media/${encodeURIComponent(id)}?exp=${exp}&sig=${sig}`;
}

export function mediaAllowed({ id, exp, sig, mediaSecret, nowSeconds = Date.now() / 1000 }) {
  if (!/^\d+$/.test(String(exp)) || Number(exp) < nowSeconds) return false;
  const want = crypto.createHmac('sha256', mediaSecret).update(`${id}.${exp}`).digest();
  const got = Buffer.from(String(sig ?? ''), 'base64url');
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

/**
 * Builds the Express app.
 *
 * @param {object} [config]
 * @param {string[]} [config.hosts]
 * @param {'log'|'enforce'} [config.authMode]
 * @param {string} [config.mediaSecret]
 * @param {number} [config.mediaTtlSeconds]
 * @param {string} [config.publicBaseUrl]
 * @param {ReturnType<typeof createBitChordAuth>} [config.verifier]
 */
export function createApp(config = {}) {
  const hosts = config.hosts ?? DEFAULT_HOSTS;
  const authMode = (config.authMode ?? process.env.BITCHORD_AUTH_MODE ?? 'log').toLowerCase();
  const mediaSecret = config.mediaSecret ?? process.env.MEDIA_SECRET ?? EPHEMERAL_SECRET;
  const mediaTtlSeconds = Number(config.mediaTtlSeconds ?? process.env.MEDIA_TTL_SECONDS ?? 1800);
  const publicBaseUrl = config.publicBaseUrl ?? process.env.PUBLIC_BASE_URL ?? `https://${hosts[0]}`;
  const verifier = config.verifier ?? (config.hosts ? createBitChordAuth({ hosts }) : defaultVerifier);

  const app = express();

  // Task 1: /manifest.json (including prefixed paths like /:token/manifest.json) stays public.
  app.get(['/manifest.json', '/*/manifest.json'], (_req, res) => {
    res.json(MANIFEST);
  });

  // Task 4: /media/:id is fetched by the audio player WITHOUT X-BitChord-* headers;
  // it is gated by a short-lived HMAC signature instead.
  app.get('/media/:id', (req, res) => {
    const { id } = req.params;
    const { exp, sig } = req.query;
    if (!mediaAllowed({ id, exp, sig, mediaSecret })) {
      return res.status(403).json({ error: 'invalid_or_expired_media_url' });
    }
    const track = SAMPLE_CATALOG.find((item) => item.id === id);
    if (!track) {
      return res.status(404).json({ error: 'track_not_found' });
    }
    // In production, stream the audio bytes from storage/upstream or redirect to a pre-signed URL.
    res.status(200).json({ ok: true, id: track.id, codec: track.codec, note: 'Replace with audio stream or pre-signed redirect' });
  });

  // Task 3 & Task 5: Protect all remaining routes (/search, /stream, etc.).
  if (authMode === 'enforce') {
    app.use(verifier.express());
  } else {
    app.use(async (req, _res, next) => {
      const result = await verifier.verifyRequest(req);
      if (result.ok) {
        req.bitchord = result.claims;
      } else {
        console.log('bitchord-auth would refuse:', result.error, req.method, req.path);
      }
      next();
    });
  }

  app.get('/search', (req, res) => {
    const q = String(req.query.q ?? '').trim().toLowerCase();
    const atmosParam = String(req.query.atmos ?? '').trim().toLowerCase();
    const wantsAtmos = atmosParam === 'auto' || atmosParam === 'on' || atmosParam === 'true' || atmosParam === '1';

    const tracks = SAMPLE_CATALOG
      .filter((t) => (wantsAtmos ? true : !t.atmos))
      .filter((t) => !q || `${t.title} ${t.artist} ${t.album}`.toLowerCase().includes(q));

    res.json({ tracks });
  });

  app.get('/stream/:id', (req, res) => {
    const track = SAMPLE_CATALOG.find((t) => t.id === req.params.id);
    if (!track) {
      return res.status(404).json({ error: 'track_not_found' });
    }
    const url = signMediaUrl({
      id: track.id,
      baseUrl: publicBaseUrl,
      mediaSecret,
      ttlSeconds: mediaTtlSeconds,
    });
    res.json({
      url,
      format: track.format,
      codec: track.codec,
      audioMode: track.audioMode,
      atmos: track.atmos,
    });
  });

  return app;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT ?? 3000);
  const app = createApp();
  app.listen(port, () => {
    const mode = (process.env.BITCHORD_AUTH_MODE ?? 'log').toLowerCase();
    console.log(`BitChord addon server listening on :${port} (hosts=${DEFAULT_HOSTS.join(',')}, mode=${mode})`);
  });
}
