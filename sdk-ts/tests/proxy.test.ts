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
import { gzipSync } from 'node:zlib';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { directLocalFetch } from '../src/client';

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
        child.on('exit', (exitCode) => resolve({ code: exitCode, stdout: stdout.trim(), stderr: stderr.trim() }));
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
    ])('bypasses HTTP_PROXY for %s', async (host) => {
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
            const verified = await client.verifyMath('2 + 2 = 4');
            console.log(JSON.stringify({ proofRef: verified.proof_ref }));
        `);

        expect(result.stderr).toBe('');
        expect(result.code).toBe(0);
        expect(JSON.parse(result.stdout)).toEqual({ proofRef: 'sha256:proxy' });
        expect(proxyHits).toEqual([{ method: 'POST', url: 'http://qwed.example.com/verify/math', apiKey: 'secret-key' }]);
    });
});
