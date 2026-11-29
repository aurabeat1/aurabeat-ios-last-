import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createApp, mediaAllowed, signMediaUrl } from '../server.mjs';

function startServer(app) {
  return new Promise((resolve) => {
    const server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

describe('BitChord addon server (enforce mode)', () => {
  let server;
  let baseUrl;

  before(async () => {
    const app = createApp({
      hosts: ['myaddon.example.com'],
      authMode: 'enforce',
      mediaSecret: 'test-secret-key-for-hmac',
      publicBaseUrl: 'http://127.0.0.1',
    });
    ({ server, baseUrl } = await startServer(app));
  });

  after(() => server.close());

  it('serves /manifest.json and prefixed manifest.json publicly with bitchordAuth: true', async () => {
    for (const path of ['/manifest.json', '/tok123/manifest.json']) {
      const res = await fetch(`${baseUrl}${path}`);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.bitchordAuth, true);
      assert.deepEqual(body.resources, ['search', 'stream']);
    }
  });

  it('refuses /search and /stream without BitChord headers with 401 and WWW-Authenticate', async () => {
    for (const path of ['/search?q=test', '/stream/track-atmos-1']) {
      const res = await fetch(`${baseUrl}${path}`);
      assert.equal(res.status, 401);
      const wwwAuth = res.headers.get('www-authenticate') ?? '';
      assert.match(wwwAuth, /^BitChord realm="bitchord-addons", error="missing"/);
      const body = await res.json();
      assert.equal(body.error, 'bitchord_auth');
      assert.equal(body.code, 'missing');
    }
  });

  it('refuses forged BitChord headers with 401', async () => {
    const res = await fetch(`${baseUrl}/search?q=test`, {
      headers: {
        'X-BitChord-Token': 'x.y.z',
        'X-BitChord-Proof': 'v1.0.x',
      },
    });
    assert.equal(res.status, 401);
    const body = await res.json();
    assert.equal(body.error, 'bitchord_auth');
  });
});

describe('BitChord addon server (log mode + Dolby Atmos + signed media URLs)', () => {
  let server;
  let baseUrl;
  const mediaSecret = 'test-secret-key-for-hmac';

  before(async () => {
    const app = createApp({
      hosts: ['myaddon.example.com'],
      authMode: 'log',
      mediaSecret,
      mediaTtlSeconds: 1800,
    });
    ({ server, baseUrl } = await startServer(app));
  });

  after(() => server.close());

  it('serves /search in log mode and includes Dolby Atmos tracks when atmos=auto', async () => {
    const atmosRes = await fetch(`${baseUrl}/search?q=sample&atmos=auto`);
    assert.equal(atmosRes.status, 200);
    const atmosBody = await atmosRes.json();
    assert.ok(atmosBody.tracks.some((t) => t.atmos === true && t.audioModes.includes('DOLBY_ATMOS')));

    const stereoRes = await fetch(`${baseUrl}/search?q=sample`);
    assert.equal(stereoRes.status, 200);
    const stereoBody = await stereoRes.json();
    assert.ok(stereoBody.tracks.every((t) => t.atmos === false));
  });

  it('issues short-lived signed media URLs that work without X-BitChord-* headers and reject expired/tampered ones', async () => {
    const streamRes = await fetch(`${baseUrl}/stream/track-atmos-1`);
    assert.equal(streamRes.status, 200);
    const streamBody = await streamRes.json();
    assert.equal(streamBody.atmos, true);
    assert.equal(streamBody.codec, 'eac3-joc');

    const parsed = new URL(streamBody.url);
    const mediaRes = await fetch(`${baseUrl}${parsed.pathname}${parsed.search}`);
    assert.equal(mediaRes.status, 200);
    const mediaBody = await mediaRes.json();
    assert.equal(mediaBody.id, 'track-atmos-1');

    // Tampered signature is rejected
    const badRes = await fetch(`${baseUrl}${parsed.pathname}?exp=${parsed.searchParams.get('exp')}&sig=tampered`);
    assert.equal(badRes.status, 403);

    // Expired signature is rejected
    const expiredUrl = new URL(signMediaUrl({ id: 'track-atmos-1', baseUrl, mediaSecret, ttlSeconds: 300 }));
    assert.equal(
      mediaAllowed({
        id: 'track-atmos-1',
        exp: Number(expiredUrl.searchParams.get('exp')) - 1000,
        sig: expiredUrl.searchParams.get('sig'),
        mediaSecret,
        nowSeconds: Math.floor(Date.now() / 1000),
      }),
      false
    );
  });
});
