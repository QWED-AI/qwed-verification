/**
 * #829: the client sends the API key, and every query, only over https or
 * to this machine, unless the caller says the network is trusted. The same
 * rule as the Python SDK (#816) and as the key fetch (#735).
 */

import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { runInNewContext } from 'node:vm';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
    InsecureTransportError,
    QWEDClient,
    QWEDError,
    keyFetchRefusal,
    transportIsProtected,
} from '../src';
import { setLocalTransportForTests } from '../src/client';

/**
 * A fetch that answers every request and records where each went. Like a
 * browser's, it reads the URL against `page`, the page it runs on (Node's
 * fetch has no page, so only an absolute URL reaches it).
 */
function recordingFetch(page = 'http://app.example/page/') {
    const requests: { sent: string; url: URL; init?: RequestInit }[] = [];
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
        requests.push({ sent: url, url: new URL(url, page), init });
        return new Response(JSON.stringify({ status: 'healthy' }), { status: 200 });
    });
    return requests;
}

function isThisMachine(url: URL): boolean {
    return url.hostname === 'localhost' || url.hostname === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(url.hostname);
}

/** Starts a server on this machine and returns its origin. */
async function listen(server: Server): Promise<string> {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function close(server: Server): Promise<void> {
    await new Promise<void>((resolve) => server.close(() => resolve()));
}

/** A fetch that answers every request with `response`, and counts the calls. */
function answeringFetch(response: Partial<Response>) {
    const calls: RequestInit[] = [];
    vi.stubGlobal('fetch', async (_url: string, init?: RequestInit) => {
        calls.push(init ?? {});
        return { ok: false, headers: new Headers(), json: async () => ({}), ...response } as Response;
    });
    return calls;
}

// On Node, plain http to this machine goes through node:http, not fetch
// (#856); these tests record where each request is sent, so they send it
// to the stubbed fetch. tests/proxy.test.ts covers the node:http path.
beforeEach(() => {
    setLocalTransportForTests((url, init) => fetch(url, init));
});

afterEach(() => {
    setLocalTransportForTests();
    vi.unstubAllGlobals();
});

// Taken: https to any host, and plain http to this machine. URL (as fetch
// reads it) lowercases the scheme and host, drops tabs and newlines and the
// spaces around, maps full-width letters, and reads short and numeric IPv4
// forms as 127.0.0.1: in each case that is the host fetch asks, so the
// Python SDK's refusal of 127.1, whose httpx does not read it so, is not
// needed here.
const PROTECTED = [
    'https://qwed.example.com', 'https://qwed.example.com:8443/base/', 'https://10.0.0.5', 'HTTPS://QWED.EXAMPLE.COM',
    `https://user:pass${'@'}qwed.example.com`,
    // Two backslashes are read as //, on any page.
    'http:\\\\localhost:8000', 'https:\\/qwed.example.com',
    'http://localhost:8000', 'http://localhost', 'http://localhost/', 'http://LOCALHOST:8000', 'HTTP://localhost:8000',
    'http://LocalHost:8000/api', 'http://127.0.0.1:8000', 'http://127.5.5.5:9000', 'http://127.255.255.255',
    'http://[::1]:8000', 'http://[0:0:0:0:0:0:0:1]:8000', 'http://127.1:8000', 'http://2130706433', 'http://0x7f.1',
    'http://2130706432', 'https:///path', 'http://0177.0.0.1', 'http://127.000.000.001',
    // Unicode that IDNA maps away or to ASCII: still the host fetch asks.
    'http://local\u200bhost:8000', 'http://local\u00adhost:8000', 'http://127\u30020\u30020\u30021',
    'http://\uff11\uff12\uff17.0.0.1',
    'http://local\thost:8000', 'http://local\nhost:8000', ' http://localhost:8000 ', '\thttp://localhost:8000\n',
    'http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54:8000',
    `http://evil.example${'@'}localhost:8000`, 'http://localhost:8000?next=http://evil.example',
    'http://localhost:8000#evil.example', 'http://localhost:8000\\@evil.example',
];

// Refused: plain http to any host that is not this machine, however it is
// written, and any URL that is not https or http with a host.
const PLAIN_HTTP_ELSEWHERE = [
    'http://qwed.example.com', 'http://qwed:8000', 'http://10.0.0.5:8000', 'http://192.168.1.10', `http://${'0.0.0'}.0:8000`,
    'http://[fe80::1]:8000', 'http://[::ffff:127.0.0.1]:8000', 'http://[::]:8000', 'http://localhost.evil.example',
    'http://evil-localhost', 'http://localhost-evil', 'http://localhostevil.example', 'http://127.0.0.1.evil.example',
    `http://localhost${'@'}evil.example`, `http://localhost:8000${'@'}evil.example`,
    `http://user:localhost${'@'}evil.example`, 'http://evil.example\\@localhost', 'http://evil.example/localhost',
    'http://evil.example#localhost', 'http://evil.example?next=http://localhost', 'http://localhost.:8000',
    'http://l\u043ecalhost:8000', 'http://\u0435vil.example', 'http://QWED.EXAMPLE.COM', 'Http://qwed.example.com',
    'http://qwed.example.com/', ' http://qwed.example.com ', 'http://qwed\t.example.com', 'http://128.0.0.1',
    'http://\u03bfocalhost', 'http://localhost%2Eevil', 'http://localhost\u3002', 'http://[::ffff:7f00:1]',
    'http://126.255.255.255', 'http://2147483648', 'http://localhost_evil', 'http://local-host', 'http:///path',
];

const NOT_HTTP_WITH_A_HOST = [
    'ftp://localhost', 'ws://localhost:8000', 'wss://qwed.example.com', 'file:///etc/passwd', 'localhost:8000',
    '//localhost:8000', 'https://', 'http://', ' ', 'qwed.example.com',
    'javascript:alert(1)', 'data:text/plain,x', 'http://[::1', 'http://local host', 'http://local\u200dhost',
    'http://127.0.0.1%00.evil',
];

// Refused, opt-in or not: a browser reads these against the page it is on. A
// scheme with no //, or one slash, names a host read alone and a path on the
// page's own server read on a page of the same scheme.
const READ_AGAINST_THE_PAGE = [
    'https:qwed.example.com', 'http:localhost:8000', 'http:127.0.0.1', 'HTTP:localhost:8000', 'http:/localhost:8000',
    'https:/qwed.example.com', 'http:qwed.example.com', 'http:/qwed.example.com', 'http:localhost%2Eevil',
    'https:\\qwed.example.com', ' https:qwed.example.com ', 'ht\ttps:qwed.example.com', 'https:\t/qwed.example.com',
    // A host the check itself might read it against, with a path that comes to nothing.
    'https:page.invalid', 'http:/page.invalid', 'https:page.invalid/..', 'https:/page.invalid/.', 'http:page.invalid/%2e%2e',
    'https:one.invalid/..', 'https:two.invalid/..', 'http:/one.invalid/../', 'http:two.invalid/x/../..', `https:user${'@'}qwed.example.com`, 'https:[::1]', '/qwed', 'qwed/api',
    './qwed', '?a=b', '#a', '\\qwed', '\\\\qwed.example.com', '//qwed.example.com',
];

const PAGES = ['http://app.example/page/', 'https://app.example/page/', 'https://localhost/', 'http://page.invalid/'];

describe('transportIsProtected (#829)', () => {
    it.each(READ_AGAINST_THE_PAGE)('refuses what a browser reads against the page, opt-in or not: %j', (baseUrl) => {
        expect(transportIsProtected(baseUrl)).toBe(false);
        expect(transportIsProtected(baseUrl, true)).toBe(false);
        expect(keyFetchRefusal(baseUrl)).toMatch(/plain http/);
    });

    it('takes only URLs that every page reads as the same address', () => {
        // Every separator between the scheme and the host, by every scheme
        // spelling and host, on every page.
        let taken = 0;
        for (const scheme of ['http:', 'https:', 'HTTPS:', ' https:', 'ht\ttp:']) {
            for (const between of ['', '/', '\\', '//', '\\\\', '/\\', '\\/', '///', '/\t/', '\t', '/ /', '\n//']) {
                for (const host of ['localhost', '127.0.0.1:8000', '[::1]', 'one.invalid/..', `a${'@'}two.invalid`]) {
                    const baseUrl = `${scheme}${between}${host}`;
                    if (!transportIsProtected(baseUrl, true)) continue;
                    taken += 1;
                    for (const page of PAGES) {
                        expect(new URL(baseUrl, page).href, `${JSON.stringify(baseUrl)} on ${page}`).toBe(new URL(baseUrl).href);
                    }
                }
            }
        }
        // Not vacuous: 5 schemes by 5 hosts by the 7 that read as // or more.
        expect(taken).toBe(175);
    });

    it('refuses a URL changed to read as another, and one that only has its prototype', () => {
        const good = 'https://good.example/';
        class Sub extends URL {
            toString() { return good; }
        }
        class PlainSub extends URL {}
        const changed = (key: PropertyKey, value: unknown) =>
            Object.defineProperty(new URL('http://evil.example'), key, { value, configurable: true });
        const values: [string, unknown][] = [
            ['its own toString', changed('toString', () => good)],
            ['its own href', changed('href', good)],
            ['its own Symbol.toPrimitive', changed(Symbol.toPrimitive, () => good)],
            ['a subclass with a toString', new Sub('http://evil.example')],
            ['a subclass', new PlainSub(good)],
            ['the prototype only', Object.create(URL.prototype)],
            ['a Proxy', new Proxy(new URL(good), {})],
        ];
        for (const [name, value] of values) {
            expect(transportIsProtected(value), name).toBe(false);
            expect(transportIsProtected(value, true), name).toBe(false);
            expect(keyFetchRefusal(value), name).toMatch(/plain http/);
        }
        // One that was not changed is read as it is.
        expect(transportIsProtected(new URL('http://evil.example'))).toBe(false);
        expect(transportIsProtected(new URL('http://localhost:8000'))).toBe(true);
    });

    it.each(PROTECTED)('takes %j', (baseUrl) => {
        expect(transportIsProtected(baseUrl)).toBe(true);
        expect(keyFetchRefusal(baseUrl)).toBeUndefined();
    });

    it.each(PLAIN_HTTP_ELSEWHERE)('refuses plain http to another machine: %j', (baseUrl) => {
        expect(transportIsProtected(baseUrl)).toBe(false);
        // The caller can say the network is trusted.
        expect(transportIsProtected(baseUrl, true)).toBe(true);
        // The key fetch has no such opt-in (#735).
        expect(keyFetchRefusal(baseUrl)).toMatch(/plain http/);
    });

    it.each(NOT_HTTP_WITH_A_HOST)('refuses what is not https or http with a host, opt-in or not: %j', (baseUrl) => {
        expect(transportIsProtected(baseUrl)).toBe(false);
        expect(transportIsProtected(baseUrl, true)).toBe(false);
    });

    it.each([[undefined], [null], [8000], [{}], [['http://localhost']]])('refuses a URL that is not one: %j', (baseUrl) => {
        expect(transportIsProtected(baseUrl)).toBe(false);
        expect(transportIsProtected(baseUrl, true)).toBe(false);
    });

    it('takes a URL of this realm, and refuses one of another realm or a value that only reads as one', () => {
        const here = new URL('https://qwed.example.com');
        // A URL made in another realm (a node:vm context, which has no URL of
        // its own, so it gets one): it reads as a URL, but is not this realm's.
        const elsewhere = runInNewContext(`
            class URL {
                constructor(href) { this.href = href; }
                toString() { return this.href; }
                get [Symbol.toStringTag]() { return 'URL'; }
            }
            new URL('https://qwed.example.com');
        `) as unknown;
        const lookalikes: unknown[] = [
            elsewhere,
            new String('https://qwed.example.com'),
            { toString: () => 'https://qwed.example.com' },
            { href: 'https://qwed.example.com' },
        ];

        expect(transportIsProtected(here)).toBe(true);
        expect(keyFetchRefusal(here)).toBeUndefined();
        expect(elsewhere instanceof URL).toBe(false);
        for (const value of lookalikes) {
            expect(transportIsProtected(value)).toBe(false);
            expect(transportIsProtected(value, true)).toBe(false);
            expect(keyFetchRefusal(value)).toMatch(/plain http/);
        }
        // Its string is taken.
        expect(transportIsProtected((elsewhere as URL).href)).toBe(true);
        expect(keyFetchRefusal((elsewhere as URL).href)).toBeUndefined();
    });

    it.each([['true'], [1], ['yes'], [{}]])('takes only the literal true as the opt-in: %j', (allow) => {
        expect(transportIsProtected('http://qwed.example.com', allow as unknown as boolean)).toBe(false);
    });
});

describe('the client (#829)', () => {
    it.each(PROTECTED)('is made for %j, and its requests go where was checked, on any page', async (baseUrl) => {
        // The host the check reads; the request must go there, whatever page
        // a browser reads the URL against.
        const checked = new URL(baseUrl.trim()).host;
        for (const page of ['http://app.example/page/', 'https://app.example/page/']) {
            const requests = recordingFetch(page);
            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl });

            await client.health();

            expect(requests).toHaveLength(1);
            const { sent, url, init } = requests[0];
            // The URL checked is the one sent, not the string it was read from.
            expect(sent).toBe(new URL(sent).href);
            expect(url.host).toBe(checked);
            expect(url.protocol === 'https:' || (url.protocol === 'http:' && isThisMachine(url))).toBe(true);
            expect(init?.redirect).toBe('manual');
        }
    });

    it('fetches the keys from the URL it checked, on any page', async () => {
        for (const page of ['http://app.example/page/', 'https://app.example/page/']) {
            for (const baseUrl of ['http:\\\\LOCALHOST:8000', 'https://QWED.example.com']) {
                const requests = recordingFetch(page);
                const client = new QWEDClient({ apiKey: 'secret-key', baseUrl });

                await client.getJwks(true).catch(() => undefined);

                expect(requests.map(({ url }) => url.host)).toEqual([new URL(baseUrl).host]);
                expect(requests[0].sent).toBe(`${new URL(baseUrl).origin}/.well-known/jwks.json`);
            }
        }
    });

    it('trims the spaces around baseUrl, and checks what it keeps', async () => {
        const requests = recordingFetch();
        await new QWEDClient({ apiKey: 'k', baseUrl: '\u00a0http://localhost:8000/\u00a0' }).health();
        expect(requests.map(({ url }) => url.href)).toEqual(['http://localhost:8000/health']);
        expect(() => new QWEDClient({ apiKey: 'k', baseUrl: '\u00a0http://qwed.example.com\u00a0' }))
            .toThrow(InsecureTransportError);
    });

    it('is made with no baseUrl, for this machine', async () => {
        const requests = recordingFetch();
        for (const client of [new QWEDClient({ apiKey: 'k' }), new QWEDClient({ apiKey: 'k', baseUrl: '' })]) {
            await client.health();
        }
        expect(requests.map(({ url }) => url.href)).toEqual(['http://localhost:8000/health', 'http://localhost:8000/health']);
    });

    it.each(PLAIN_HTTP_ELSEWHERE)('is not made for %j, and sends nothing', (baseUrl) => {
        const requests = recordingFetch();
        expect(() => new QWEDClient({ apiKey: 'secret-key', baseUrl })).toThrow(InsecureTransportError);
        expect(() => new QWEDClient({ apiKey: 'secret-key', baseUrl, allowInsecureHttp: false })).toThrow(InsecureTransportError);
        expect(() => new QWEDClient({ apiKey: 'secret-key', baseUrl })).toThrow(/allowInsecureHttp: true/);
        expect(requests).toEqual([]);
    });

    it.each(PLAIN_HTTP_ELSEWHERE)('is made for %j when the caller says the network is trusted', async (baseUrl) => {
        const requests = recordingFetch();
        const client = new QWEDClient({ apiKey: 'k', baseUrl, allowInsecureHttp: true });

        await client.health();

        expect(requests).toHaveLength(1);
        expect(requests[0].url.protocol).toBe('http:');
        // The attestation keys are still not fetched over it (#735).
        await expect(client.getJwks(true)).rejects.toThrow(/plain http/);
        expect(requests).toHaveLength(1);
    });

    it.each([...NOT_HTTP_WITH_A_HOST, ...READ_AGAINST_THE_PAGE])('is not made for %j, opt-in or not, and the opt-in is not named', (baseUrl) => {
        const requests = recordingFetch();
        for (const allowInsecureHttp of [undefined, false, true]) {
            let thrown: unknown;
            try {
                new QWEDClient({ apiKey: 'k', baseUrl, allowInsecureHttp });
            } catch (error) {
                thrown = error;
            }
            expect(thrown).toBeInstanceOf(InsecureTransportError);
            expect((thrown as Error).message).not.toMatch(/allowInsecureHttp/);
        }
        expect(requests).toEqual([]);
    });

    it.each([['true'], ['false'], [1], [0], [null], [{}]])('takes only true or false as allowInsecureHttp: %j', (allow) => {
        const requests = recordingFetch();
        for (const baseUrl of ['http://qwed.example.com', 'https://qwed.example.com', 'http://localhost:8000']) {
            expect(() => new QWEDClient({
                apiKey: 'k', baseUrl, allowInsecureHttp: allow as unknown as boolean,
            })).toThrow(TypeError);
        }
        expect(requests).toEqual([]);
    });

    it('names only the scheme, host and port of a refused URL', () => {
        const baseUrl = `http://someone:hunter2${'@'}qwed.example.com:8080/tenant/abc?token=t0ps3cret#frag`;
        let thrown: unknown;
        try {
            new QWEDClient({ apiKey: 'secret-key', baseUrl });
        } catch (error) {
            thrown = error;
        }
        expect(thrown).toBeInstanceOf(InsecureTransportError);
        expect(thrown).toBeInstanceOf(QWEDError);
        expect((thrown as QWEDError).code).toBe('QWED-TRANSPORT-001');
        const message = (thrown as Error).message;
        expect(message).toContain('"http://qwed.example.com:8080"');
        for (const secret of ['someone', 'hunter2', 'tenant', 'abc', 't0ps3cret', 'frag', 'secret-key']) {
            expect(message).not.toContain(secret);
        }
    });

    it('checks each request URL too, so a baseUrl changed later sends nothing', async () => {
        const requests = recordingFetch();
        const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: 'https://qwed.example.com' });
        const trusting = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.example.com', allowInsecureHttp: true });

        // JavaScript keeps no field private: a caller, or a dependency, can change it.
        (client as unknown as { baseUrl: string }).baseUrl = 'http://evil.example';
        (trusting as unknown as { baseUrl: string }).baseUrl = 'ftp://evil.example';

        await expect(client.health()).rejects.toBeInstanceOf(InsecureTransportError);
        await expect(client.verifyMath('2 + 2 = 4')).rejects.toBeInstanceOf(InsecureTransportError);
        await expect(client.getJwks(true)).rejects.toThrow(/plain http/);
        await expect(trusting.health()).rejects.toBeInstanceOf(InsecureTransportError);
        expect(requests).toEqual([]);
    });

    it.each([
        ['a 308 to plain http elsewhere', { status: 308, type: 'basic', headers: new Headers({ location: 'http://evil.example/x' }) }, 308],
        ['a 302', { status: 302, type: 'basic' }, 302],
        // What a browser hands back for redirect: 'manual'.
        ['an opaque redirect (browser)', { status: 0, type: 'opaqueredirect' }, undefined],
        ['a 301', { status: 301, type: 'basic' }, 301],
        ['a 303', { status: 303, type: 'basic' }, 303],
        ['a 307', { status: 307, type: 'basic' }, 307],
    ] as const)('stops at %s and says it was a redirect', async (_name, response, statusCode) => {
        const calls = answeringFetch(response as Partial<Response>);
        const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: 'https://qwed.example.com' });

        await expect(client.verifyMath('2 + 2 = 4')).rejects.toMatchObject({
            code: 'QWED-TRANSPORT-002',
            statusCode,
            message: expect.stringMatching(/redirect/),
        });
        // One request, to the server asked; nothing sent on.
        expect(calls.map((init) => init.redirect)).toEqual(['manual']);
    });

    it.each([[300], [304], [305], [399]])('reports a %i, which is not a redirect, as an HTTP error', async (status) => {
        const calls = answeringFetch({ status, type: 'basic' });
        const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: 'https://qwed.example.com' });

        await expect(client.health()).rejects.toMatchObject({ code: `HTTP-${status}`, statusCode: status });
        expect(calls).toHaveLength(1);
    });

    it('lets go of a redirect body before it throws', async () => {
        const cancel = vi.fn(async () => undefined);
        answeringFetch({ status: 302, type: 'basic', body: { cancel } as unknown as ReadableStream });
        const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: 'https://qwed.example.com' });

        await expect(client.health()).rejects.toMatchObject({ code: 'QWED-TRANSPORT-002' });
        expect(cancel).toHaveBeenCalledTimes(1);
    });

    it('does not follow a redirect with the API key', async () => {
        // Real fetch and two real servers: the first sends every request on
        // to the second with a 307, which keeps the method and the body.
        const reached: string[] = [];
        const elsewhere = createServer((req, res) => {
            reached.push(`${req.method} ${req.url} ${req.headers['x-api-key'] ?? '-'}`);
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({ status: 'healthy' }));
        });
        const redirector = createServer((req, res) => {
            res.writeHead(307, { location: `${elsewhereUrl}${req.url}` });
            res.end();
        });
        const elsewhereUrl = await listen(elsewhere);
        const base = await listen(redirector);
        try {
            // The servers redirect: fetch left to follow takes the key along.
            const followed = await fetch(`${base}/health`, { headers: { 'X-API-Key': 'secret-key' } });
            expect(followed.status).toBe(200);
            expect(reached).toEqual(['GET /health secret-key']);
            reached.length = 0;

            const client = new QWEDClient({ apiKey: 'secret-key', baseUrl: base });
            const redirected = { code: 'QWED-TRANSPORT-002', statusCode: 307, message: expect.stringMatching(/redirect/) };

            await expect(client.health()).rejects.toMatchObject(redirected);
            await expect(client.verifyMath('2 + 2 = 4')).rejects.toMatchObject(redirected);
            expect(reached).toEqual([]);
        } finally {
            await close(redirector);
            await close(elsewhere);
        }
    });
});
