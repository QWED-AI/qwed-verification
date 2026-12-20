/**
 * #319: the TypeScript SDK reads and verifies attestations.
 *
 * Tokens are signed at test time with a key generated here, shaped as the
 * server issues them (ES256, typ qwed-attestation+jwt, kid naming the key);
 * none is stored in the repository.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';

import {
    Admission,
    AttestationError,
    KeyMismatchError,
    QWEDClient,
    QWEDError,
    UnknownKeyError,
    checkAdmission,
    keyFetchRefusal,
    parseVerificationResponse,
    statementHash,
    verifyAttestation,
} from '../src';
import type { AttestationClaims, Jwks } from '../src';

const PROOF = 'sha256:' + 'e'.repeat(64);
const QUERY = '2+2=4';
const KID = 'did:qwed:node:local#test-key';
const subtle = globalThis.crypto.subtle;

function b64url(bytes: Uint8Array | string): string {
    const raw = typeof bytes === 'string' ? new TextEncoder().encode(bytes) : bytes;
    return btoa(String.fromCharCode(...raw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function keyPair() {
    const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const jwk = await subtle.exportKey('jwk', pair.publicKey);
    const jwks: Jwks = { keys: [{ kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, kid: KID, alg: 'ES256', use: 'sig' }] };
    return { privateKey: pair.privateKey, jwks };
}

type PrivateKey = Awaited<ReturnType<typeof keyPair>>['privateKey'];

async function sign(
    privateKey: PrivateKey,
    claims: Record<string, unknown>,
    header: Record<string, unknown> = { alg: 'ES256', typ: 'qwed-attestation+jwt', kid: KID },
): Promise<string> {
    const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
    const signature = new Uint8Array(await subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' }, privateKey, new TextEncoder().encode(signingInput),
    ));
    return `${signingInput}.${b64url(signature)}`;
}

async function claims(overrides: Record<string, unknown> = {}) {
    const now = Math.floor(Date.now() / 1000);
    return {
        iss: 'did:qwed:node:local',
        sub: await statementHash(QUERY),
        iat: now,
        exp: now + 3600,
        jti: 'att_test',
        qwed: {
            version: '1.0',
            result: { status: 'VERIFIED', verified: true, engine: 'math', confidence: 1 },
            query_hash: await statementHash(QUERY),
            proof_hash: PROOF,
        },
        ...overrides,
    };
}

describe('verifyAttestation', () => {
    it('verifies a genuine attestation', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());

        const verified = await verifyAttestation(token, jwks, { proofRef: PROOF, query: QUERY });

        expect(verified.qwed.proof_hash).toBe(PROOF);
    });

    it("refuses another answer's token", async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());

        await expect(verifyAttestation(token, jwks, { proofRef: 'sha256:' + 'f'.repeat(64) }))
            .rejects.toThrow(/another answer/);
    });

    it('refuses a token for another statement', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, query: '2+2=5' }))
            .rejects.toThrow(/another statement/);
    });

    it('refuses a token that does not attest VERIFIED', async () => {
        const { privateKey, jwks } = await keyPair();
        const base = await claims();
        const token = await sign(privateKey, { ...base, qwed: { ...base.qwed, result: { status: 'BLOCKED' } } });

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).rejects.toThrow(/VERIFIED/);
    });

    it('refuses an expired token, within the leeway it is still accepted', async () => {
        const { privateKey, jwks } = await keyPair();
        const now = Math.floor(Date.now() / 1000);
        const token = await sign(privateKey, await claims({ exp: now - 30 }));

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).rejects.toThrow(/expired/);
        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, leewaySeconds: 60 })).resolves.toBeTruthy();
    });

    it('treats a token as expired from the second its exp names, as PyJWT does', async () => {
        const { privateKey, jwks } = await keyPair();
        const exp = Math.floor(Date.now() / 1000) + 100;
        const token = await sign(privateKey, await claims({ exp }));

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, now: exp - 1 })).resolves.toBeTruthy();
        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, now: exp })).rejects.toThrow(/expired/);
    });

    it('refuses a token before its nbf, within the leeway it is accepted', async () => {
        const { privateKey, jwks } = await keyPair();
        const now = Math.floor(Date.now() / 1000);
        const token = await sign(privateKey, await claims({ nbf: now + 30 }));

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, now })).rejects.toThrow(/not yet valid/);
        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, now, leewaySeconds: 60 })).resolves.toBeTruthy();
    });

    it('refuses a token whose nbf is not a number', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims({ nbf: 'soon' }));

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).rejects.toThrow(/not yet valid/);
    });

    it('refuses another issuer', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims({ iss: 'did:example:other' }));

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).rejects.toThrow(AttestationError);
    });

    it('refuses a token signed by another key under the right kid', async () => {
        const { jwks } = await keyPair();
        const forger = await keyPair();
        const token = await sign(forger.privateKey, await claims());

        const refused = verifyAttestation(token, jwks, { proofRef: PROOF });
        await expect(refused).rejects.toThrow(/signature/);
        await expect(refused).rejects.toBeInstanceOf(KeyMismatchError);
    });

    it('refuses a token whose payload was changed after signing', async () => {
        const { privateKey, jwks } = await keyPair();
        const [header, , signature] = (await sign(privateKey, await claims())).split('.');
        const tampered = `${header}.${b64url(JSON.stringify(await claims({ jti: 'att_other' })))}.${signature}`;

        await expect(verifyAttestation(tampered, jwks, { proofRef: PROOF })).rejects.toThrow(/signature/);
    });

    it.each(['none', 'HS256'])('refuses a token naming %s before any key is used', async alg => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims(), { alg, typ: 'qwed-attestation+jwt', kid: KID });

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).rejects.toThrow(/ES256/);
    });

    it('refuses a token whose kid the JWKS does not hold, as UnknownKeyError', async () => {
        const { privateKey } = await keyPair();
        const token = await sign(privateKey, await claims());

        await expect(verifyAttestation(token, { keys: [] }, { proofRef: PROOF })).rejects.toBeInstanceOf(UnknownKeyError);
    });

    it('refuses a JWKS key that is not ES256 P-256', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());
        const bad: Jwks = { keys: [{ ...jwks.keys[0], crv: 'P-384' }] };

        await expect(verifyAttestation(token, bad, { proofRef: PROOF })).rejects.toThrow(/ES256 P-256/);
    });

    it.each(['', 'not.a.jwt', 'a.b', '%%.%%.%%'])('refuses a malformed token %j', async token => {
        const { jwks } = await keyPair();

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).rejects.toBeInstanceOf(AttestationError);
    });

    it.each(['%%%', 'A', 'AAAAA'])('reports a malformed signature %j as such, not as an unusable key', async bad => {
        // 'A' and 'AAAAA' pass the alphabet check but are no base64: atob
        // throws, and that is an AttestationError too (#512 review).
        const { privateKey, jwks } = await keyPair();
        const [header, payload] = (await sign(privateKey, await claims())).split('.');

        const refused = verifyAttestation(`${header}.${payload}.${bad}`, jwks, { proofRef: PROOF });
        await expect(refused).rejects.toBeInstanceOf(AttestationError);
        await expect(refused).rejects.toThrow(/not a JWT/);
    });

    it('verifies through node:crypto where there is no global crypto (Node 18)', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());
        vi.stubGlobal('crypto', undefined);
        try {
            expect(globalThis.crypto).toBeUndefined();

            const verified = await verifyAttestation(token, jwks, { proofRef: PROOF, query: QUERY });

            expect(verified.qwed.proof_hash).toBe(PROOF);
        } finally {
            vi.unstubAllGlobals();
        }
    });
});

describe('the response and the client', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
        vi.restoreAllMocks();
    });

    it('keeps a string attestation and drops any other', () => {
        expect(parseVerificationResponse({ status: 'VERIFIED', attestation: 't' }).attestation).toBe('t');
        expect(parseVerificationResponse({ status: 'VERIFIED', attestation: 1 })).not.toHaveProperty('attestation');
        expect(parseVerificationResponse({ status: 'VERIFIED', attestation: '' })).not.toHaveProperty('attestation');
    });

    it('fetches the JWKS again for an unknown kid, but not within 30 s of the last fetch', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());
        const fetched: string[] = [];
        vi.stubGlobal('fetch', async (url: string) => {
            fetched.push(url);
            // The first fetch is stale (an old key); the next has the new one.
            const body = fetched.length === 1 ? { keys: [] } : jwks;
            return new Response(JSON.stringify(body), { status: 200 });
        });
        let now = Date.now();
        vi.spyOn(Date, 'now').mockImplementation(() => now);
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
        const answer = { attestation: token, proof_ref: PROOF };

        // Just fetched: an unknown kid is refused without another request, so
        // a stream of made-up kids cannot bypass the cache (#512 review).
        await expect(client.verifyAttestation(answer, QUERY)).rejects.toBeInstanceOf(UnknownKeyError);
        await expect(client.verifyAttestation(answer, QUERY)).rejects.toBeInstanceOf(UnknownKeyError);
        expect(fetched).toHaveLength(1);

        // A minute later (still within the five-minute cache): one more fetch.
        now += 60_000;
        const verified = await client.verifyAttestation(answer, QUERY);

        expect(verified.qwed.proof_hash).toBe(PROOF);
        expect(fetched).toEqual(['https://qwed.test/.well-known/jwks.json', 'https://qwed.test/.well-known/jwks.json']);
    });

    it('fetches the JWKS again when the kid now names another key, but not within 30 s', async () => {
        // A server restarted with a new ephemeral key under the same kid
        // (#512 review): the cached key no longer verifies its tokens.
        const { privateKey, jwks } = await keyPair();
        const before = await keyPair();
        const token = await sign(privateKey, await claims());
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            return new Response(JSON.stringify(fetches === 1 ? before.jwks : jwks), { status: 200 });
        });
        let now = Date.now();
        vi.spyOn(Date, 'now').mockImplementation(() => now);
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
        const answer = { attestation: token, proof_ref: PROOF };

        await expect(client.verifyAttestation(answer)).rejects.toBeInstanceOf(KeyMismatchError);
        expect(fetches).toBe(1);

        now += 60_000;
        const verified = await client.verifyAttestation(answer);

        expect(verified.qwed.proof_hash).toBe(PROOF);
        expect(fetches).toBe(2);
    });

    it('tries keys another caller fetched meanwhile, without fetching', async () => {
        // One call checks the old keys while another refreshes them (#512
        // review): it retries with the new keys although they were just fetched.
        const { privateKey, jwks } = await keyPair();
        const before = await keyPair();
        const token = await sign(privateKey, await claims());
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            return new Response(JSON.stringify(jwks), { status: 200 });
        });
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
        await client.getJwks();
        vi.spyOn(client, 'getJwks').mockResolvedValueOnce(before.jwks);

        const verified = await client.verifyAttestation({ attestation: token, proof_ref: PROOF });

        expect(verified.qwed.proof_hash).toBe(PROOF);
        expect(fetches).toBe(1);
    });

    it('waits 30 s after a failed refresh too', async () => {
        // An unreachable key endpoint is not asked again for every token the
        // cached keys do not verify (#512 review).
        const { privateKey } = await keyPair();
        const before = await keyPair();
        const token = await sign(privateKey, await claims());
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            return fetches === 1
                ? new Response(JSON.stringify(before.jwks), { status: 200 })
                : new Response('', { status: 503 });
        });
        let now = Date.now();
        vi.spyOn(Date, 'now').mockImplementation(() => now);
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
        await client.getJwks();
        now += 60_000;
        const answer = { attestation: token, proof_ref: PROOF };

        await expect(client.verifyAttestation(answer)).rejects.toThrow(/keys unavailable/);
        // Within the next 30 s, the refresh's failure, not a missing key
        // (#513 review), and no request.
        await expect(client.verifyAttestation(answer)).rejects.toThrow(/keys unavailable/);
        expect(fetches).toBe(2);
    });

    it('shares a slow failure for the full 30 s', async () => {
        // #513 review: the 30 s counted from the start of a fetch, so one that
        // took 30 s to fail was already past them. Now they count from its end.
        const { privateKey } = await keyPair();
        const token = await sign(privateKey, await claims());
        let now = Date.now();
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            now += 40_000; // the fetch takes 40 s to fail
            return new Response('', { status: 503 });
        });
        vi.spyOn(Date, 'now').mockImplementation(() => now);
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
        const answer = { attestation: token, proof_ref: PROOF };

        await expect(client.verifyAttestation(answer)).rejects.toThrow(/keys unavailable/);
        await expect(client.verifyAttestation(answer)).rejects.toThrow(/keys unavailable/);
        expect(fetches).toBe(1);
    });

    it.each([
        [{ proof_ref: PROOF }, /no attestation/],
        [{ attestation: 't' }, /no proof_ref/],
    ])('checks the answer before fetching keys (%j)', async (answer, message) => {
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            return new Response('', { status: 503 });
        });
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });

        await expect(client.verifyAttestation(answer)).rejects.toThrow(message);
        expect(fetches).toBe(0);
    });

    it('shares one JWKS fetch among concurrent callers', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            await new Promise(resolve => setTimeout(resolve, 10));
            return new Response(JSON.stringify(jwks), { status: 200 });
        });
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
        const answer = { attestation: token, proof_ref: PROOF };

        const verified = await Promise.all([1, 2, 3].map(() => client.verifyAttestation(answer)));

        expect(verified).toHaveLength(3);
        expect(fetches).toBe(1);
    });

    it.each([
        ['a network failure', async () => { throw new TypeError('fetch failed'); }, 'QWED-ATTEST-001', /fetch failed/],
        ['a body that is not JSON', async () => new Response('not json', { status: 200 }), 'QWED-ATTEST-001', /unavailable/],
        ['an HTTP error', async () => new Response('', { status: 503 }), 'QWED-ATTEST-001', /unavailable/],
    ])('reports %s fetching the keys as a QWEDError, and again for 30 s', async (_case, respond, code, message) => {
        // As request() does, and as Python's KeysUnavailableError (#512 review).
        const { privateKey } = await keyPair();
        const token = await sign(privateKey, await claims());
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            return respond();
        });
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
        const answer = { attestation: token, proof_ref: PROOF };

        for (let call = 0; call < 2; call++) {
            const failed = client.verifyAttestation(answer);
            await expect(failed).rejects.toBeInstanceOf(QWEDError);
            await expect(failed).rejects.toMatchObject({ code });
            await expect(failed).rejects.toThrow(message);
        }
        expect(fetches).toBe(1);
    });

    it('reports a key fetch that times out as QWED-SYS-TIMEOUT', async () => {
        const { privateKey } = await keyPair();
        const token = await sign(privateKey, await claims());
        vi.stubGlobal('fetch', (_url: string, init: { signal: AbortSignal }) => new Promise((_resolve, reject) => {
            init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
        }));
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test', timeout: 10 });

        const failed = client.verifyAttestation({ attestation: token, proof_ref: PROOF });

        await expect(failed).rejects.toBeInstanceOf(QWEDError);
        await expect(failed).rejects.toMatchObject({ code: 'QWED-SYS-TIMEOUT', statusCode: 504 });
    });

    it('gives a failed fetch to every caller for 30 s, then fetches again', async () => {
        // An unreachable key endpoint is not asked for every token (#512
        // review); concurrent callers share the failing fetch.
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            return fetches === 1
                ? new Response('', { status: 503 })
                : new Response(JSON.stringify(jwks), { status: 200 });
        });
        let now = Date.now();
        vi.spyOn(Date, 'now').mockImplementation(() => now);
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
        const answer = { attestation: token, proof_ref: PROOF };

        const first = await Promise.allSettled([1, 2, 3].map(() => client.verifyAttestation(answer)));
        await expect(client.verifyAttestation(answer)).rejects.toThrow(/keys unavailable/);
        expect(first.every(outcome => outcome.status === 'rejected')).toBe(true);
        expect(fetches).toBe(1);

        now += 31_000;
        await expect(client.verifyAttestation(answer)).resolves.toBeTruthy();
        expect(fetches).toBe(2);
    });

    it('reuses the JWKS within its lifetime', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());
        let fetches = 0;
        vi.stubGlobal('fetch', async () => {
            fetches += 1;
            return new Response(JSON.stringify(jwks), { status: 200 });
        });
        const client = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });

        await client.verifyAttestation({ attestation: token, proof_ref: PROOF });
        await client.verifyAttestation({ attestation: token, proof_ref: PROOF });

        expect(fetches).toBe(1);
    });
});

describe('the attested admission (#321)', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
        vi.restoreAllMocks();
    });

    /** A token whose qwed claims sign `admission` (none when undefined). */
    async function signed(privateKey: PrivateKey, admission?: string) {
        const base = await claims();
        const qwed = admission === undefined ? base.qwed : { ...base.qwed, admission };
        return sign(privateKey, { ...base, qwed });
    }

    function serving(jwks: Jwks): QWEDClient {
        vi.stubGlobal('fetch', async () => new Response(JSON.stringify(jwks), { status: 200 }));
        return new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
    }

    it.each([Admission.Admit, Admission.Blocked, undefined])(
        'verifies an answer whose admission (%s) the token signs',
        async admission => {
            const { privateKey, jwks } = await keyPair();
            const token = await signed(privateKey, admission);

            const verified = await serving(jwks).verifyAttestation({ attestation: token, proof_ref: PROOF, admission });

            expect(verified.qwed.admission).toBe(admission);
        },
    );

    it.each([
        ['an answer edited to say ADMIT', Admission.Blocked, Admission.Admit],
        ['a token that signs no admission', undefined, Admission.Admit],
        ['an answer that dropped its admission', Admission.Admit, undefined],
        ['an admission this SDK does not know', Admission.Admit, Admission.Unknown],
    ])('refuses %s', async (_case, signedAdmission, carried) => {
        const { privateKey, jwks } = await keyPair();
        const token = await signed(privateKey, signedAdmission);

        await expect(serving(jwks).verifyAttestation({ attestation: token, proof_ref: PROOF, admission: carried }))
            .rejects.toThrow(/another admission/);
    });

    it.each([
        ['a later version', '2.0'], ['the version after its last', '1.2'], ['without its minor part', '1'],
        ['with a zero more', '1.00'], ['with a v', 'v1.0'], ['with a trailing space', '1.0 '], ['empty', ''],
        ['a number', 1.0], ['a list', ['1.0']], ['null', null], ['none', undefined],
    ])('refuses a token of another format though its signature is good: version %s', async (_name, version) => {
        const { privateKey, jwks } = await keyPair();
        const base = await claims();
        const qwed: Record<string, unknown> = { ...base.qwed, version };
        if (version === undefined) {
            delete qwed.version;
        }

        await expect(verifyAttestation(await sign(privateKey, base), jwks, { proofRef: PROOF })).resolves.toBeTruthy();
        await expect(verifyAttestation(await sign(privateKey, { ...base, qwed }), jwks, { proofRef: PROOF }))
            .rejects.toThrow(/format this client does not know/);
    });

    it('checks a token kept with a record at that time, after it has expired (#578)', async () => {
        const { privateKey, jwks } = await keyPair();
        const issued = Math.floor(Date.now() / 1000) - 3 * 86400;
        const token = await sign(privateKey, await claims({ iat: issued, exp: issued + 86400 }));
        const at = (seconds: number | Date) => verifyAttestation(token, jwks, { proofRef: PROOF, at: seconds });

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).rejects.toThrow(/has expired/);
        expect((await at(issued + 60)).qwed.proof_hash).toBe(PROOF);
        expect((await at(new Date((issued + 60) * 1000))).qwed.proof_hash).toBe(PROOF);
        await at(issued);
        await at(issued + 86399);
        await expect(at(issued - 1)).rejects.toThrow(/issued after that time/);
        await expect(at(issued + 86400)).rejects.toThrow(/had expired at that time/);
        await expect(at(Math.floor(Date.now() / 1000) + 3600)).rejects.toThrow(/in the future/);
        await expect(at(Number.NaN)).rejects.toThrow(/time to verify at/);
        await expect(at(new Date(Number.NaN))).rejects.toThrow(/time to verify at/);
        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, at: issued - 5, leewaySeconds: 5 }))
            .resolves.toBeDefined();
        const now = Math.floor(Date.now() / 1000);
        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, at: now + 0.5, now }))
            .rejects.toThrow(/in the future/);
        // A NaN now would make every comparison false, so pass (CodeAnt).
        for (const badNow of [Number.NaN, Number.POSITIVE_INFINITY]) {
            await expect(verifyAttestation(token, jwks, { proofRef: PROOF, at: issued + 60, now: badNow }))
                .rejects.toThrow(/now must be/);
            await expect(verifyAttestation(token, jwks, { proofRef: PROOF, now: badNow })).rejects.toThrow(/now must be/);
        }
        // The current instant, a fraction into its second, is not the future (Gitar).
        const fresh = await sign(privateKey, await claims({ iat: now - 1 }));
        await expect(verifyAttestation(fresh, jwks, { proofRef: PROOF, at: new Date() })).resolves.toBeDefined();
        for (const leewaySeconds of [Number.NaN, Number.POSITIVE_INFINITY, -1]) {
            await expect(verifyAttestation(token, jwks, { proofRef: PROOF, at: issued + 60, leewaySeconds }))
                .rejects.toThrow(/leewaySeconds/);
            await expect(verifyAttestation(token, jwks, { proofRef: PROOF, leewaySeconds }))
                .rejects.toThrow(/leewaySeconds/);
        }
        const notBefore = await sign(privateKey, await claims({ iat: issued, nbf: issued + 100, exp: issued + 86400 }));
        await expect(verifyAttestation(notBefore, jwks, { proofRef: PROOF, at: issued + 50 }))
            .rejects.toThrow(/not yet valid at that time/);
    });

    it('reads the proof encoding a token names', async () => {
        // #578: how qwed.proof_hash was computed; absent in earlier tokens.
        const { privateKey, jwks } = await keyPair();
        const base = await claims();
        const named = await sign(privateKey, { ...base, qwed: { ...base.qwed, proof_encoding: 'canonical-json-1' } });

        expect((await verifyAttestation(named, jwks, { proofRef: PROOF })).qwed.proof_encoding).toBe('canonical-json-1');
        expect((await verifyAttestation(await sign(privateKey, base), jwks, { proofRef: PROOF })).qwed.proof_encoding)
            .toBeUndefined();
    });

    /** A 1.1 token's claims, signing `version` as the verifier's (none when undefined). */
    async function withVerifierVersion(version?: unknown) {
        const base = await claims();
        const qwed: Record<string, unknown> = { ...base.qwed, version: '1.1' };
        if (version !== undefined) {
            qwed.verifier_version = version;
        }
        return { ...base, qwed };
    }

    it('reads the verifier version a 1.1 token signs', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await withVerifierVersion('14.1.0'));

        const verified = await verifyAttestation(token, jwks, { proofRef: PROOF });
        expect(verified.qwed.verifier_version).toBe('14.1.0');
    });

    it.each([
        ['two parts', '14.1'], ['four parts', '14.1.0.0'], ['a v', 'v14.1.0'], ['a trailing space', '14.1.0 '],
        ['a leading space', ' 14.1.0'], ['a newline', '14.1.0\n'], ['a release candidate', '14.1.0rc1'],
        ['a pre-release', '14.1.0-rc.1'], ['a leading zero', '014.1.0'], ['a sign', '+14.1.0'],
        ['an empty part', '14..0'], ['seven digits', '1000000.0.0'], ['fullwidth digits', '\uff11\uff14.1.0'],
        ['a zero-width space', '14.1.0\u200b'], ['empty', ''], ['a number', 14.1], ['a list', ['14.1.0']],
        ['null', null], ['none', undefined],
    ])('refuses a 1.1 token without a well-formed verifier version: %s', async (_name, version) => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await withVerifierVersion(version));

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF }))
            .rejects.toThrow(/does not say which QWED version/);
    });

    it.each([
        ['14.1.0', '14.1.0', true], ['14.1.1', '14.1.0', true], ['15.0.0', '14.9.9', true],
        ['14.0.10', '14.0.9', true], ['14.0.9', '14.0.10', false], ['9.0.0', '14.0.0', false],
        ['14.0.0', '9.0.0', true], ['13.9.9', '14.0.0', false], ['14.0.0', '14.0.1', false],
    ])('a token decided by %s with minimum %s: accepted %s', async (signed, minimum, accepted) => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await withVerifierVersion(signed));
        const verifying = verifyAttestation(token, jwks, { proofRef: PROOF, minVerifierVersion: minimum as string });

        if (accepted) {
            await expect(verifying).resolves.toBeTruthy();
        } else {
            await expect(verifying).rejects.toThrow(/below the minimum/);
        }
    });

    it('refuses a 1.0 token, which signs no version, wherever a minimum is asked', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await claims());

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).resolves.toBeTruthy();
        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, minVerifierVersion: '0.0.0' }))
            .rejects.toThrow(/does not say which QWED version/);
    });

    it.each(['14', '14.0', 'v14.0.0', '14.0.0 ', 'latest', ''])(
        'a minimum that is not a version refuses every token: %j', async (minimum) => {
            const { privateKey, jwks } = await keyPair();
            const token = await sign(privateKey, await withVerifierVersion('999999.0.0'));

            await expect(verifyAttestation(token, jwks, { proofRef: PROOF, minVerifierVersion: minimum }))
                .rejects.toThrow(/not of the form X\.Y\.Z/);
        },
    );

    /** A 1.1 token's claims that name `audience` (none when undefined). */
    async function withAudience(audience?: unknown) {
        const base = await withVerifierVersion('14.1.0');
        return audience === undefined ? base : { ...base, qwed: { ...base.qwed, audience } };
    }

    it('accepts a token issued for the audience asked, and one with no audience where none is asked', async () => {
        const { privateKey, jwks } = await keyPair();
        const mine = await sign(privateKey, await withAudience('org:7'));
        const anyones = await sign(privateKey, await withAudience());

        const verified = await verifyAttestation(mine, jwks, { proofRef: PROOF, audience: 'org:7' });
        expect(verified.qwed.audience).toBe('org:7');
        await expect(verifyAttestation(mine, jwks, { proofRef: PROOF })).resolves.toBeTruthy();
        await expect(verifyAttestation(anyones, jwks, { proofRef: PROOF })).resolves.toBeTruthy();
    });

    it.each([
        ['another organisation', 'org:8', 'org:7'], ['a longer number', 'org:70', 'org:7'],
        ['a shorter number', 'org:7', 'org:70'], ['a leading zero', 'org:07', 'org:7'],
        ['upper case', 'ORG:7', 'org:7'], ['a trailing space', 'org:7 ', 'org:7'],
        ['a newline', 'org:7\n', 'org:7'], ['a zero-width space', 'org:7\u200b', 'org:7'],
        ['a fullwidth digit', 'org:\uff17', 'org:7'], ['the number alone', '7', 'org:7'],
        ['a number', 7, 'org:7'], ['a list', ['org:7'], 'org:7'], ['null', null, 'org:7'],
        ['no audience', undefined, 'org:7'], ['an empty audience asked', 'org:7', ''],
        ['an empty audience signed and asked', '', ''],
    ])('refuses a token issued for another audience: %s', async (_name, signed, asked) => {
        const { privateKey, jwks } = await keyPair();
        const token = await sign(privateKey, await withAudience(signed));

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, audience: asked as string }))
            .rejects.toThrow(/another audience/);
    });

    it.each([['a number', 7], ['a list', ['org:7']], ['an object', { org: 7 }], ['true', true]])(
        'refuses a token whose audience is not text, asked for or not: %s', async (_name, audience) => {
            const { privateKey, jwks } = await keyPair();
            const token = await sign(privateKey, await withAudience(audience));

            await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).rejects.toThrow(/audience that is not text/);
        },
    );

    // #735: keys from the connection are the connection's.
    describe('pinned keys and plain http', () => {
        /** A fetch that serves `jwks` and counts the requests made. */
        function countingFetch(jwks: Jwks) {
            const requests: string[] = [];
            vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
                requests.push(String(url));
                // Keys are never fetched through a redirect.
                expect(init?.redirect).toBe('error');
                return new Response(JSON.stringify(jwks), { status: 200 });
            });
            return requests;
        }

        async function answerOf(privateKey: PrivateKey) {
            return { attestation: await sign(privateKey, await claims()), proof_ref: PROOF };
        }

        it('refuses a forged answer with pinned keys, and fetches none', async () => {
            const genuine = await keyPair();
            const attacker = await keyPair();
            const requests = countingFetch(attacker.jwks);
            const forged = await answerOf(attacker.privateKey);

            // Without pinned keys the connection says whose keys to trust.
            const fetching = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test' });
            await expect(fetching.verifyAttestation(forged)).resolves.toBeTruthy();
            expect(requests).toEqual(['https://qwed.test/.well-known/jwks.json']);

            const pinned = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test', jwks: genuine.jwks });
            await expect(pinned.verifyAttestation(await answerOf(genuine.privateKey))).resolves.toBeTruthy();
            for (let i = 0; i < 3; i += 1) {
                await expect(pinned.verifyAttestation(forged)).rejects.toBeInstanceOf(AttestationError);
            }
            expect(await pinned.getJwks(true)).toEqual(genuine.jwks);
            expect(requests).toHaveLength(1);

            // What a caller does with the keys it is shown does not change the pins.
            const shown = await pinned.getJwks();
            shown.keys.splice(0, shown.keys.length, ...attacker.jwks.keys);
            await expect(pinned.verifyAttestation(forged)).rejects.toBeInstanceOf(AttestationError);
            await expect(pinned.verifyAttestation(await answerOf(genuine.privateKey))).resolves.toBeTruthy();
        });

        it('keeps a copy of the pinned keys', async () => {
            const genuine = await keyPair();
            const attacker = await keyPair();
            const held: Jwks = { keys: [...genuine.jwks.keys] };
            const pinned = new QWEDClient({ apiKey: 'k', baseUrl: 'https://qwed.test', jwks: held });

            held.keys.splice(0, held.keys.length, ...attacker.jwks.keys);

            await expect(pinned.verifyAttestation(await answerOf(genuine.privateKey))).resolves.toBeTruthy();
            await expect(pinned.verifyAttestation(await answerOf(attacker.privateKey))).rejects.toBeInstanceOf(AttestationError);
        });

        it.each([
            [{}], [{ keys: [] }], [{ keys: 'x' }], [null], ['jwks'], [7],
            [{ keys: [{ kty: 'RSA', n: 'x', e: 'AQAB', kid: 'k' }] }],
            [{ keys: [{ kty: 'EC', crv: 'P-384', x: 'x', y: 'y', kid: 'k' }] }],
            [{ keys: [{ kty: 'EC', crv: 'P-256', x: 'x', y: 'y', kid: 'k', alg: 'ES384' }] }],
            [{ keys: [{ kty: 'EC', crv: 'P-256', x: 'x', y: 'y' }] }],
            [{ keys: [{ kty: 'EC', crv: 'P-256', x: 'x', y: 'y', kid: '' }] }],
            [{ keys: [{ kty: 'EC', crv: 'P-256', x: 'x', kid: 'k' }] }],
            [{ keys: ['key'] }],
        ])('cannot be pinned to no usable key: %j', (jwks) => {
            expect(() => new QWEDClient({ apiKey: 'k', jwks: jwks as unknown as Jwks })).toThrow(/no usable ES256/);
        });

        it.each(['http://qwed.example.com', 'http://qwed:8000', 'http://10.0.0.5:8000'])(
            'makes no request for keys in the clear from another machine: %s', async (baseUrl) => {
                const genuine = await keyPair();
                const requests = countingFetch(genuine.jwks);
                const answer = await answerOf(genuine.privateKey);

                // Even with plain http allowed for its requests (#829).
                const client = new QWEDClient({ apiKey: 'k', baseUrl, allowInsecureHttp: true });
                await expect(client.verifyAttestation(answer)).rejects.toThrow(/plain http/);
                await expect(client.getJwks(true)).rejects.toThrow(/plain http/);
                expect(requests).toEqual([]);

                // With pinned keys nothing is fetched, so the same client verifies.
                const pinned = new QWEDClient({ apiKey: 'k', baseUrl, jwks: genuine.jwks, allowInsecureHttp: true });
                await expect(pinned.verifyAttestation(answer)).resolves.toBeTruthy();
                expect(requests).toEqual([]);
            },
        );

        it.each([
            'https://qwed.example.com', 'https://qwed.example.com:8443/base/', 'https://10.0.0.5', 'HTTPS://QWED.EXAMPLE.COM',
            'http://localhost:8000', 'http://localhost', 'http://LOCALHOST:8000', 'HTTP://localhost:8000',
            'http://127.0.0.1:8000', 'http://127.5.5.5:9000', 'http://[::1]:8000',
            // URL reads these as 127.0.0.1, and that is where fetch goes.
            'http://127.1:8000', 'http://2130706433',
        ])('fetches keys over https and from this machine: %s', (baseUrl) => {
            expect(keyFetchRefusal(baseUrl)).toBeUndefined();
        });

        it.each([
            'http://qwed.example.com', 'http://qwed:8000', 'http://10.0.0.5:8000', 'http://192.168.1.10',
            `http://${'0.0.0'}.0:8000`, 'http://[fe80::1]:8000', 'http://localhost.evil.example', 'http://evil-localhost',
            'http://127.0.0.1.evil.example', `http://localhost${'@'}evil.example`, `http://localhost:8000${'@'}evil.example`,
            'http://evil.example/localhost', 'http://evil.example#localhost', 'http://evil.example?next=http://localhost',
            'http://localhost.:8000', 'http://l\u043ecalhost:8000', 'ftp://localhost', 'ws://localhost:8000',
            'file:///etc/passwd', 'localhost:8000', '//localhost:8000', 'https://', 'http://', '', ' ', null, undefined, 8000,
        ])('does not fetch keys in the clear from anywhere else: %s', (baseUrl) => {
            expect(keyFetchRefusal(baseUrl)).toMatch(/plain http/);
        });
    });

    it('checks an admission given to verifyAttestation', async () => {
        const { privateKey, jwks } = await keyPair();
        const token = await signed(privateKey, 'BLOCKED');

        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, admission: 'BLOCKED' })).resolves.toBeTruthy();
        await expect(verifyAttestation(token, jwks, { proofRef: PROOF })).resolves.toBeTruthy();
        await expect(verifyAttestation(token, jwks, { proofRef: PROOF, admission: 'ADMIT' }))
            .rejects.toBeInstanceOf(AttestationError);
    });

    it('checks an admission given as undefined too', async () => {
        // #514 review: `{ admission: answer.admission }` for an answer that
        // carries none must not skip the check.
        const { privateKey, jwks } = await keyPair();
        const signedBlocked = await signed(privateKey, 'BLOCKED');
        const unsigned = await signed(privateKey);
        const none: { admission?: string } = {};

        await expect(verifyAttestation(unsigned, jwks, { proofRef: PROOF, admission: none.admission }))
            .resolves.toBeTruthy();
        await expect(verifyAttestation(signedBlocked, jwks, { proofRef: PROOF, admission: none.admission }))
            .rejects.toThrow(/another admission/);
    });

    it('checkAdmission reads only the qwed claims', async () => {
        const base = (await claims()) as unknown as AttestationClaims;
        const signedAdmit = { ...base, qwed: { ...base.qwed, admission: 'ADMIT' } };
        const outsideQwed = { ...base, admission: 'ADMIT' } as AttestationClaims;

        expect(() => checkAdmission(signedAdmit, 'ADMIT')).not.toThrow();
        expect(() => checkAdmission(base, undefined)).not.toThrow();
        expect(() => checkAdmission(outsideQwed, 'ADMIT')).toThrow(AttestationError);
    });
});
