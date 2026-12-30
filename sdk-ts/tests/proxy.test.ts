/**
 * #856: with NODE_USE_ENV_PROXY=1 (or --use-env-proxy) and HTTP_PROXY set,
 * plain http:// requests to this machine must go directly to the local server,
 * never to the proxy. https:// and allowInsecureHttp remote http:// keep using
 * the configured proxy.
 */

import { spawn } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import { readFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { brotliCompressSync, constants as zlibConstants, deflateSync, gzipSync } from 'node:zlib';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { MAX_DIRECT_RESPONSE_BYTES, QWEDClient, directLocalFetch } from '../src/client';

const DIST_ENTRY = fileURLToPath(new URL('../dist/index.mjs', import.meta.url));

interface RecordedRequest {
    method: string;
    url: string;
    apiKey: string | null;
}

async function listen(server: Server, host = '127.0.0.1'): Promise<number> {
    await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, host, () => {
            server.off('error', reject);
            resolve();
        });
    });
    return (server.address() as AddressInfo).port;
}

async function close(server: Server): Promise<void> {
    await new Promise<void>((resolve) => server.close(() => resolve()));
}

// Node 22 calls its env proxy agent experimental, on stderr, once per process.
const EXPERIMENTAL_PROXY_WARNING = /^\(node:\d+\) \[UNDICI-EHPA\] Warning: [^\n]*\r?\n\(Use `node --trace-warnings \.\.\.` to show where the warning was created\)\r?\n?/m;

function runChild(
    args: string[],
    env: Record<string, string | undefined>,
    code: string,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
    return new Promise((resolve) => {
        const cleanEnv: NodeJS.ProcessEnv = { ...process.env };
        for (const key of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'NO_PROXY', 'no_proxy', 'NODE_USE_ENV_PROXY', 'NODE_OPTIONS']) {
            delete cleanEnv[key];
        }
        for (const [key, value] of Object.entries(env)) {
            if (value !== undefined) cleanEnv[key] = value;
        }
        const child = spawn(process.execPath, [...args, '--input-type=module', '-e', code], { env: cleanEnv });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (d) => { stdout += String(d); });
        child.stderr.on('data', (d) => { stderr += String(d); });
        child.on('exit', (exitCode) => resolve({
            code: exitCode,
            stdout: stdout.trim(),
            stderr: stderr.replace(EXPERIMENTAL_PROXY_WARNING, '').trim(),
        }));
    });
}

describe('env proxy bypass for local plain HTTP (#856)', () => {
    let proxy: Server;
    let target: Server;
    let proxyHits: RecordedRequest[];
    let proxyConnects: string[];
    let targetHits: RecordedRequest[];
    let proxyPort: number;
    let targetPort: number;
    let returnRedirect: boolean;

    beforeEach(async () => {
        proxyHits = [];
        proxyConnects = [];
        targetHits = [];
        returnRedirect = false;

        proxy = createServer((req, res) => {
            proxyHits.push({
                method: req.method ?? '',
                url: req.url ?? '',
                apiKey: typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'] : null,
            });
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ via: 'proxy', status: 'VERIFIED', admission: 'ADMIT', proof_ref: 'sha256:proxy', keys: [] }));
        });
        proxy.on('connect', (req, socket) => {
            proxyConnects.push(req.url ?? '');
            socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
            socket.end();
        });

        target = createServer((req, res) => {
            targetHits.push({
                method: req.method ?? '',
                url: req.url ?? '',
                apiKey: typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'] : null,
            });
            if (returnRedirect) {
                res.writeHead(307, { location: 'http://evil.example/steal' });
                res.end();
                return;
            }
            res.writeHead(200, { 'content-type': 'application/json' });
            if (req.url === '/.well-known/jwks.json') {
                res.end(JSON.stringify({ keys: [{ kty: 'EC', crv: 'P-256', x: 'a', y: 'b', kid: 'local' }] }));
            } else {
                res.end(JSON.stringify({ status: 'VERIFIED', admission: 'ADMIT', proof_ref: 'sha256:local' }));
            }
        });

        proxyPort = await listen(proxy, '127.0.0.1');
        targetPort = await listen(target, '127.0.0.1');
    });

    afterEach(async () => {
        await close(proxy);
        await close(target);
    });

    it.each([
        ['NODE_USE_ENV_PROXY=1 + HTTP_PROXY', [], (p: number) => ({ NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${p}` })],
        ['NODE_USE_ENV_PROXY=1 + http_proxy', [], (p: number) => ({ NODE_USE_ENV_PROXY: '1', http_proxy: `http://127.0.0.1:${p}` })],
        ['--use-env-proxy + HTTP_PROXY', ['--use-env-proxy'], (p: number) => ({ HTTP_PROXY: `http://127.0.0.1:${p}` })],
        ['NODE_OPTIONS=--use-env-proxy + HTTP_PROXY', [], (p: number) => ({ NODE_OPTIONS: '--use-env-proxy', HTTP_PROXY: `http://127.0.0.1:${p}` })],
    ])('sends requests and JWKS fetches directly with %s', async (_name, args, makeEnv) => {
        const baseUrl = `http://localhost:${targetPort}`;
        const result = await runChild(args, makeEnv(proxyPort), `
            import { QWEDClient } from ${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)};
            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: ${JSON.stringify(baseUrl)} });
            const verified = await client.verifyMath('2 + 2 = 4');
            const jwks = await client.getJwks(true);
            console.log(JSON.stringify({ proofRef: verified.proof_ref, kid: jwks.keys[0]?.kid }));
        `);

        expect(result.stderr).toBe('');
        expect(result.code).toBe(0);
        expect(JSON.parse(result.stdout)).toEqual({ proofRef: 'sha256:local', kid: 'local' });
        expect(proxyHits).toEqual([]);
        expect(proxyConnects).toEqual([]);
        expect(targetHits).toEqual([
            { method: 'POST', url: '/verify/math', apiKey: 'secret-key' },
            { method: 'GET', url: '/.well-known/jwks.json', apiKey: null },
        ]);
    });

    it.each([
        'localhost',
        'LOCALHOST',
        '127.0.0.1',
        '127.1',
        '0x7f.0.0.1',
        '2130706433',
        '\tlocalhost',
        'ｌｏｃａｌｈｏｓｔ',
    ])('bypasses HTTP_PROXY for %j', async (host) => {
        const baseUrl = `http://${host}:${targetPort}`;
        const result = await runChild([], { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${proxyPort}` }, `
            import { QWEDClient } from ${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)};
            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: ${JSON.stringify(baseUrl)} });
            const verified = await client.verifyMath('2 + 2 = 4');
            console.log(JSON.stringify({ proofRef: verified.proof_ref }));
        `);

        expect(result.stderr).toBe('');
        expect(result.code).toBe(0);
        expect(JSON.parse(result.stdout)).toEqual({ proofRef: 'sha256:local' });
        expect(proxyHits).toEqual([]);
        expect(proxyConnects).toEqual([]);
        expect(targetHits).toEqual([{ method: 'POST', url: '/verify/math', apiKey: 'secret-key' }]);
    });

    it('bypasses HTTP_PROXY for 127.5.5.5', async () => {
        const altTarget = createServer((req, res) => {
            targetHits.push({
                method: req.method ?? '',
                url: req.url ?? '',
                apiKey: typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'] : null,
            });
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ status: 'VERIFIED', admission: 'ADMIT', proof_ref: 'sha256:alt' }));
        });
        let altPort: number | undefined;
        try {
            altPort = await listen(altTarget, '127.5.5.5');
        } catch {
            // macOS does not bind non-127.0.0.1 loopback addresses by default; still verify the proxy gets nothing.
        }
        try {
            const port = altPort ?? targetPort;
            const result = await runChild([], { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${proxyPort}` }, `
                import { QWEDClient } from ${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)};
                const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: ${JSON.stringify(`http://127.5.5.5:${port}`)} });
                try {
                    const verified = await client.verifyMath('2 + 2 = 4');
                    console.log(JSON.stringify({ proofRef: verified.proof_ref }));
                } catch (e) {
                    console.log(JSON.stringify({ code: e.code, message: e.message }));
                }
            `);

            expect(result.stderr).toBe('');
            expect(result.code).toBe(0);
            expect(proxyHits).toEqual([]);
            expect(proxyConnects).toEqual([]);
            if (altPort !== undefined) {
                expect(JSON.parse(result.stdout)).toEqual({ proofRef: 'sha256:alt' });
                expect(targetHits).toEqual([{ method: 'POST', url: '/verify/math', apiKey: 'secret-key' }]);
            } else {
                expect(JSON.parse(result.stdout)).toMatchObject({ code: 'QWED-SYS-001' });
                expect(targetHits).toEqual([]);
            }
        } finally {
            if (altPort !== undefined) await close(altTarget);
        }
    });

    it('bypasses HTTP_PROXY for [::1]', async () => {
        const ipv6Target = createServer((req, res) => {
            targetHits.push({
                method: req.method ?? '',
                url: req.url ?? '',
                apiKey: typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'] : null,
            });
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ status: 'VERIFIED', admission: 'ADMIT', proof_ref: 'sha256:v6' }));
        });
        let ipv6Port: number;
        try {
            ipv6Port = await listen(ipv6Target, '::1');
        } catch {
            return;
        }
        try {
            const result = await runChild([], { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${proxyPort}` }, `
                import { QWEDClient } from ${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)};
                const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: ${JSON.stringify(`http://[::1]:${ipv6Port}`)} });
                const verified = await client.verifyMath('2 + 2 = 4');
                console.log(JSON.stringify({ proofRef: verified.proof_ref }));
            `);

            expect(result.stderr).toBe('');
            expect(result.code).toBe(0);
            expect(JSON.parse(result.stdout)).toEqual({ proofRef: 'sha256:v6' });
            expect(proxyHits).toEqual([]);
            expect(proxyConnects).toEqual([]);
            expect(targetHits).toEqual([{ method: 'POST', url: '/verify/math', apiKey: 'secret-key' }]);
        } finally {
            await close(ipv6Target);
        }
    });

    it('still bypasses proxy if NODE_USE_ENV_PROXY is deleted before importing the SDK', async () => {
        const result = await runChild([], { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${proxyPort}` }, `
            delete process.env.NODE_USE_ENV_PROXY;
            const { QWEDClient } = await import(${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)});
            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: ${JSON.stringify(`http://localhost:${targetPort}`)} });
            const verified = await client.verifyMath('2 + 2 = 4');
            console.log(JSON.stringify({ proofRef: verified.proof_ref }));
        `);

        expect(result.stderr).toBe('');
        expect(result.code).toBe(0);
        expect(JSON.parse(result.stdout)).toEqual({ proofRef: 'sha256:local' });
        expect(proxyHits).toEqual([]);
        expect(targetHits).toEqual([{ method: 'POST', url: '/verify/math', apiKey: 'secret-key' }]);
    });

    it('rejects URL credentials with TypeError', async () => {
        await expect(
            directLocalFetch(`http://user:pass@127.0.0.1:${targetPort}/health`, { method: 'GET' }),
        ).rejects.toThrow(TypeError);
        expect(targetHits).toEqual([]);
        expect(proxyHits).toEqual([]);
    });

    it('rejects non-string request bodies with TypeError', async () => {
        await expect(
            directLocalFetch(`http://127.0.0.1:${targetPort}/verify/math`, {
                method: 'POST',
                body: new Uint8Array([1, 2, 3]),
            }),
        ).rejects.toThrow(TypeError);
        expect(targetHits).toEqual([]);
    });

    it('rejects status 101 upgrade responses cleanly without hanging', async () => {
        const upgradeServer = createServer();
        let upgradeSocket: { destroy: () => void } | undefined;
        upgradeServer.on('upgrade', (_req, socket) => {
            upgradeSocket = socket;
            socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
            socket.on('error', () => undefined);
        });
        const upgradePort = await listen(upgradeServer, '127.0.0.1');
        try {
            await expect(
                directLocalFetch(`http://127.0.0.1:${upgradePort}/health`, {
                    method: 'GET',
                    headers: { Connection: 'Upgrade', Upgrade: 'websocket' },
                    signal: AbortSignal.timeout(1000),
                }),
            ).rejects.toThrow(TypeError);
        } finally {
            upgradeSocket?.destroy();
            upgradeServer.closeAllConnections();
            await close(upgradeServer);
        }
    });

    it('handles slow redirects as soon as headers arrive without timing out', async () => {
        const slowRedirect = createServer((_req, res) => {
            res.writeHead(307, { location: 'http://evil.example/steal' });
            res.flushHeaders();
            // Intentionally leave body open.
        });
        const slowPort = await listen(slowRedirect, '127.0.0.1');
        try {
            await expect(
                directLocalFetch(`http://127.0.0.1:${slowPort}/health`, {
                    method: 'GET',
                    redirect: 'error',
                    signal: AbortSignal.timeout(1000),
                }),
            ).rejects.toThrow(TypeError);

            const manual = await directLocalFetch(`http://127.0.0.1:${slowPort}/health`, {
                method: 'GET',
                redirect: 'manual',
                signal: AbortSignal.timeout(1000),
            });
            expect(manual.status).toBe(307);
            expect(manual.headers.get('location')).toBe('http://evil.example/steal');
            expect(await manual.text()).toBe('');
        } finally {
            slowRedirect.closeAllConnections();
            await close(slowRedirect);
        }
    });

    it('decodes gzip-encoded responses', async () => {
        const payload = JSON.stringify({ status: 'VERIFIED', admission: 'ADMIT', proof_ref: 'sha256:gz' });
        const gzServer = createServer((_req, res) => {
            res.writeHead(200, {
                'content-type': 'application/json',
                'content-encoding': 'gzip',
            });
            res.end(gzipSync(Buffer.from(payload, 'utf8')));
        });
        const gzPort = await listen(gzServer, '127.0.0.1');
        try {
            const response = await directLocalFetch(`http://127.0.0.1:${gzPort}/verify/math`, { method: 'GET' });
            expect(response.headers.get('content-encoding')).toBeNull();
            expect(await response.json()).toEqual(JSON.parse(payload));
        } finally {
            await close(gzServer);
        }
    });

    it('keeps node:http and node:zlib dynamically loaded in the built bundle', () => {
        const bundle = readFileSync(DIST_ENTRY, 'utf8');
        expect(bundle).not.toMatch(/^\s*import\b[^;\n]*['"]node:(?:http|zlib)['"]/m);
        expect(bundle).not.toMatch(/require\(['"]node:(?:http|zlib)['"]\)/);
    });

    it('refuses redirects on direct local requests and key fetches', async () => {
        returnRedirect = true;
        const result = await runChild([], { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${proxyPort}` }, `
            import { QWEDClient } from ${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)};
            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: ${JSON.stringify(`http://localhost:${targetPort}`)} });
            let healthCode = null;
            let jwksCode = null;
            try { await client.health(); } catch (e) { healthCode = e.code; }
            try { await client.getJwks(true); } catch (e) { jwksCode = e.code; }
            console.log(JSON.stringify({ healthCode, jwksCode }));
        `);

        expect(result.stderr).toBe('');
        expect(result.code).toBe(0);
        expect(JSON.parse(result.stdout)).toEqual({ healthCode: 'QWED-TRANSPORT-002', jwksCode: 'QWED-ATTEST-001' });
        expect(proxyHits).toEqual([]);
        expect(targetHits).toHaveLength(2);
    });

    it('keeps routing https:// through HTTPS_PROXY', async () => {
        const result = await runChild([], { NODE_USE_ENV_PROXY: '1', HTTPS_PROXY: `http://127.0.0.1:${proxyPort}` }, `
            import { QWEDClient } from ${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)};
            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: 'https://qwed.example.com' });
            let errCode = null;
            try { await client.health(); } catch (e) { errCode = e.code; }
            console.log(JSON.stringify({ errCode }));
        `);

        expect(result.stderr).toBe('');
        expect(result.code).toBe(0);
        expect(JSON.parse(result.stdout)).toEqual({ errCode: 'QWED-SYS-001' });
        expect(proxyConnects).toEqual(['qwed.example.com:443']);
    });

    it('keeps routing allowInsecureHttp remote http:// through HTTP_PROXY', async () => {
        const result = await runChild([], { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${proxyPort}` }, `
            import { QWEDClient } from ${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)};
            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: 'http://qwed.example.com', allowInsecureHttp: true });
            try {
                const verified = await client.verifyMath('2 + 2 = 4');
                console.log(JSON.stringify({ proofRef: verified.proof_ref }));
            } catch (e) {
                console.log(JSON.stringify({ errCode: e.code }));
            }
        `);

        expect(result.stderr).toBe('');
        expect(result.code).toBe(0);
        expect(targetHits).toEqual([]);
        if (proxyConnects.length > 0) {
            // Node 22 tunnels plain http through the proxy with CONNECT as well.
            expect(proxyConnects).toEqual(['qwed.example.com:80']);
            expect(JSON.parse(result.stdout)).toEqual({ errCode: 'QWED-SYS-001' });
        } else {
            expect(JSON.parse(result.stdout)).toEqual({ proofRef: 'sha256:proxy' });
            expect(proxyHits).toEqual([{ method: 'POST', url: 'http://qwed.example.com/verify/math', apiKey: 'secret-key' }]);
        }
    });

    it.each([
        ['before the SDK is imported', true],
        ['after the SDK is imported', false],
    ])('bypasses HTTP_PROXY when globalThis.fetch is wrapped %s', async (_name, wrapFirst) => {
        const result = await runChild([], { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${proxyPort}` }, `
            const original = globalThis.fetch;
            const wrap = () => { globalThis.fetch = (url, init) => original(url, init); };
            if (${wrapFirst}) wrap();
            const { QWEDClient } = await import(${JSON.stringify(new URL(`file:///${DIST_ENTRY.replace(/\\/g, '/')}`).href)});
            if (!${wrapFirst}) wrap();
            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: ${JSON.stringify(`http://localhost:${targetPort}`)} });
            const verified = await client.verifyMath('2 + 2 = 4');
            const jwks = await client.getJwks(true);
            console.log(JSON.stringify({ proofRef: verified.proof_ref, kid: jwks.keys[0]?.kid }));
        `);

        expect(result.stderr).toBe('');
        expect(result.code).toBe(0);
        expect(JSON.parse(result.stdout)).toEqual({ proofRef: 'sha256:local', kid: 'local' });
        expect(proxyHits).toEqual([]);
        expect(proxyConnects).toEqual([]);
        expect(targetHits).toEqual([
            { method: 'POST', url: '/verify/math', apiKey: 'secret-key' },
            { method: 'GET', url: '/.well-known/jwks.json', apiKey: null },
        ]);
    });
});

describe('response bounds on the direct local path (#856)', () => {
    /** The error a request ends with, or 'resolved': a resolved Response is too big to print. */
    async function outcome(url: string): Promise<string> {
        return directLocalFetch(url, { method: 'GET' }).then(() => 'resolved', (error: unknown) => String(error));
    }

    async function serve(headers: Record<string, string>, body: Buffer): Promise<{ url: string; server: Server }> {
        const server = createServer((_req, res) => {
            res.writeHead(200, { 'content-type': 'application/json', ...headers });
            res.end(body);
        });
        const port = await listen(server, '127.0.0.1');
        return { url: `http://127.0.0.1:${port}/verify/math`, server };
    }

    it.each([
        // The fastest levels: the bound, not the ratio, is under test.
        ['gzip', (input: Buffer) => gzipSync(input, { level: 1 })],
        ['deflate', (input: Buffer) => deflateSync(input, { level: 1 })],
        ['br', (input: Buffer) => brotliCompressSync(input, { params: { [zlibConstants.BROTLI_PARAM_QUALITY]: 0 } })],
    ] as const)('refuses a %s body that decodes past the bound', async (encoding, compress) => {
        const { url, server } = await serve({ 'content-encoding': encoding }, compress(Buffer.alloc(MAX_DIRECT_RESPONSE_BYTES + 1)));
        try {
            expect(await outcome(url)).toMatch(/larger than/);
        } finally {
            await close(server);
        }
    });

    it('decodes a gzip body exactly at the bound', async () => {
        const { url, server } = await serve({ 'content-encoding': 'gzip' }, gzipSync(Buffer.alloc(MAX_DIRECT_RESPONSE_BYTES), { level: 1 }));
        try {
            const response = await directLocalFetch(url, { method: 'GET' });
            expect((await response.arrayBuffer()).byteLength).toBe(MAX_DIRECT_RESPONSE_BYTES);
        } finally {
            await close(server);
        }
    });

    it('refuses a raw body past the bound', async () => {
        const { url, server } = await serve({}, Buffer.alloc(MAX_DIRECT_RESPONSE_BYTES + 1));
        try {
            expect(await outcome(url)).toMatch(/larger than/);
        } finally {
            server.closeAllConnections();
            await close(server);
        }
    });

    it('refuses more than five content codings', async () => {
        let body = Buffer.from('{}');
        for (let i = 0; i < 6; i++) body = gzipSync(body);
        const { url, server } = await serve({ 'content-encoding': 'gzip, gzip, gzip, gzip, gzip, gzip' }, body);
        try {
            expect(await outcome(url)).toMatch(/content codings/);
        } finally {
            await close(server);
        }
    });

    it('decodes five content codings', async () => {
        let body = Buffer.from('{"ok":true}');
        for (let i = 0; i < 5; i++) body = gzipSync(body);
        const { url, server } = await serve({ 'content-encoding': 'gzip, gzip, gzip, gzip, gzip' }, body);
        try {
            expect(await (await directLocalFetch(url, { method: 'GET' })).json()).toEqual({ ok: true });
        } finally {
            await close(server);
        }
    });

    it('ends a body that stalls with an AbortError when the signal fires, which the client reports as a timeout', async () => {
        const stalled = createServer((_req, res) => {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.write('{"status":');
        });
        const port = await listen(stalled, '127.0.0.1');
        try {
            const error = await directLocalFetch(`http://127.0.0.1:${port}/verify/math`, {
                method: 'GET',
                signal: AbortSignal.timeout(200),
            }).then(() => undefined, (e: unknown) => e as Error);
            expect(error?.name).toBe('AbortError');

            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: `http://127.0.0.1:${port}`, timeout: 200 });
            await expect(client.health()).rejects.toMatchObject({ code: 'QWED-SYS-TIMEOUT' });
        } finally {
            stalled.closeAllConnections();
            await close(stalled);
        }
    });

    it('ends with an AbortError when the signal fires while the body is being decoded', async () => {
        const controller = new AbortController();
        // 64 MiB to inflate takes far longer than the 5 ms before the abort.
        const body = gzipSync(Buffer.alloc(MAX_DIRECT_RESPONSE_BYTES), { level: 1 });
        const server = createServer((_req, res) => {
            res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' });
            res.end(body, () => setTimeout(() => controller.abort(), 5));
        });
        const port = await listen(server, '127.0.0.1');
        try {
            const outcome = await directLocalFetch(`http://127.0.0.1:${port}/verify/math`, {
                method: 'GET',
                signal: controller.signal,
            }).then(() => 'resolved', (e: unknown) => (e as Error).name);
            expect(outcome).toBe('AbortError');
        } finally {
            await close(server);
        }
    });

    it('ends with an AbortError, sending nothing, when the signal has already fired', async () => {
        const { url, server } = await serve({}, Buffer.from('{}'));
        let hits = 0;
        server.on('request', () => { hits++; });
        try {
            const controller = new AbortController();
            controller.abort();
            const outcome = await directLocalFetch(url, { method: 'GET', signal: controller.signal })
                .then(() => 'resolved', (e: unknown) => (e as Error).name);
            expect(outcome).toBe('AbortError');
            expect(hits).toBe(0);
        } finally {
            await close(server);
        }
    });

    it.each([
        ['the signal fires mid-body', 'stall'],
        ['the body passes the bound', 'large'],
        ['the status is 600', 'status'],
    ])('closes the socket when %s', async (_name, mode) => {
        let closed = false;
        const server = createServer((req, res) => {
            req.socket.on('close', () => { closed = true; });
            if (mode === 'stall') {
                res.writeHead(200, { 'content-type': 'application/json' });
                res.write('{"status":');
            } else if (mode === 'large') {
                res.writeHead(200, { 'content-type': 'application/json' });
                res.write(Buffer.alloc(MAX_DIRECT_RESPONSE_BYTES + 1));
            } else {
                req.socket.write('HTTP/1.1 600 OK\r\ncontent-length: 2\r\n\r\n{}');
            }
        });
        const port = await listen(server, '127.0.0.1');
        try {
            const outcome = await directLocalFetch(`http://127.0.0.1:${port}/health`, {
                method: 'GET',
                signal: mode === 'stall' ? AbortSignal.timeout(200) : undefined,
            }).then(() => 'resolved', (e: unknown) => (e as Error).name);
            expect(outcome).not.toBe('resolved');
            await vi.waitFor(() => expect(closed).toBe(true), { timeout: 2000 });
        } finally {
            server.closeAllConnections();
            await close(server);
        }
    });

    it.each([
        ['600', 600, 'OK'],
        ['999', 999, 'OK'],
    ])('rejects status %s, not leaving the request pending', async (_name, status, text) => {
        const server = createServer((req) => {
            req.socket.end(`HTTP/1.1 ${status} ${text}\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}`);
        });
        const port = await listen(server, '127.0.0.1');
        try {
            const outcome = await directLocalFetch(`http://127.0.0.1:${port}/health`, {
                method: 'GET',
                signal: AbortSignal.timeout(2000),
            }).then(() => 'resolved', (e: unknown) => (e as Error).name);
            expect(outcome).toBe('RangeError');
        } finally {
            server.closeAllConnections();
            await close(server);
        }
    });
});
