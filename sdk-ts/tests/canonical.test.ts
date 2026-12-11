/**
 * #773: the canonical JSON encoding, against the vectors the server's tests
 * read too (sdk-fixtures/encoding/canonical-json.json). Their expected outputs are
 * written by hand from spec v1.0 section 3.3 and RFC 8785, not produced by
 * an encoder, so agreeing with them is agreeing with the spec.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import {
    CanonicalJsonError,
    PROOF_ENCODING,
    canonicalJson,
    canonicalJsonOfText,
    computeProofRef,
    proofRefOfJsonText,
} from '../src';

interface Built { json?: string; json_parts?: [string, number][] }
interface Encodes extends Built { name: string; canonical: string; proof_ref: string; canonical_reads_back: boolean }
interface Refuses extends Built { name: string; why: string }

/** The vector's JSON text: `json`, or `json_parts` joined. */
function textOf(vector: Built): string {
    return vector.json ?? (vector.json_parts ?? []).map(([part, times]) => part.repeat(times)).join('');
}

const VECTORS = JSON.parse(
    readFileSync(new URL('../../sdk-fixtures/encoding/canonical-json.json', import.meta.url), 'utf-8'),
) as { encoding: string; encodes: Encodes[]; refuses: Refuses[] };

function refusal(work: () => unknown): string {
    try {
        work();
    } catch (error) {
        expect(error).toBeInstanceOf(CanonicalJsonError);
        return (error as CanonicalJsonError).reason;
    }
    throw new Error('not refused');
}

describe('the shared vectors', () => {
    it('name the encoding a token names', () => {
        expect(VECTORS.encoding).toBe(PROOF_ENCODING);
        expect(VECTORS.encodes.length).toBeGreaterThanOrEqual(50);
        expect(VECTORS.refuses.length).toBeGreaterThanOrEqual(20);
    });

    it.each(VECTORS.encodes.map(v => [v.name, v] as const))('encodes %s', async (_name, vector) => {
        expect(canonicalJsonOfText(textOf(vector))).toBe(vector.canonical);
        expect(await proofRefOfJsonText(textOf(vector))).toBe(vector.proof_ref);
        const sha = 'sha256:' + createHash('sha256').update(vector.canonical, 'utf8').digest('hex');
        expect(sha).toBe(vector.proof_ref);
        if (vector.canonical_reads_back) {
            expect(canonicalJsonOfText(vector.canonical)).toBe(vector.canonical);
        }
    });

    it.each(VECTORS.refuses.map(v => [v.name, v] as const))('refuses %s', (_name, vector) => {
        expect(refusal(() => canonicalJsonOfText(textOf(vector)))).toBe(vector.why);
    });
});

describe('canonicalJson on JavaScript values', () => {
    it('encodes what JSON.parse gives for text it reads exactly', async () => {
        const value = { b: [1, { d: true, c: null }], a: 'x', e: '\u00e9', n: 1e-7 };
        expect(canonicalJson(value)).toBe('{"a":"x","b":[1,{"c":null,"d":true}],"e":"\u00e9","n":1e-7}');
        expect(await computeProofRef(value)).toBe(await proofRefOfJsonText(JSON.stringify(value)));
    });

    it('writes -0 as 0 and takes a bigint a double holds exactly', () => {
        expect(canonicalJson(-0)).toBe('0');
        expect(canonicalJson(2n ** 53n)).toBe('9007199254740992');
        expect(canonicalJson(2n ** 64n)).toBe('18446744073709552000');
    });

    it.each([
        ['NaN', NaN, 'non_finite'],
        ['Infinity', Infinity, 'non_finite'],
        ['-Infinity', -Infinity, 'non_finite'],
        ['2^53+1 as a bigint', 2n ** 53n + 1n, 'inexact_integer'],
        ['10^400 as a bigint', 10n ** 400n, 'inexact_integer'],
        ['a lone surrogate', '\ud800', 'lone_surrogate'],
        ['a lone surrogate key', { '\udc00': 1 }, 'lone_surrogate'],
        ['undefined', undefined, 'unsupported_value'],
        ['a key with no value', { a: undefined }, 'unsupported_value'],
        ['a function', () => 1, 'unsupported_value'],
        ['a symbol', Symbol('s'), 'unsupported_value'],
        ['a symbol key', { [Symbol('s')]: 1 }, 'unsupported_value'],
        ['a Date', new Date(0), 'unsupported_value'],
        ['a Map', new Map([['a', 1]]), 'unsupported_value'],
        ['a typed array', new Uint8Array([1]), 'unsupported_value'],
        ['an array with a hole', new Array(3), 'unsupported_value'],
        ['an array whose element its prototype supplies', Object.setPrototypeOf(new Array(1), { 0: 7 }), 'unsupported_value'],
    ] as const)('refuses %s', (_name, value, why) => {
        expect(refusal(() => canonicalJson(value))).toBe(why);
    });

    it('refuses a cycle, and nesting too deep for the stack, with its own error', () => {
        const cycle: Record<string, unknown> = {};
        cycle.self = cycle;
        expect(refusal(() => canonicalJson(cycle))).toBe('unsupported_value');
        let deep: unknown = 1;
        for (let i = 0; i < 200_000; i++) deep = [deep];
        expect(refusal(() => canonicalJson(deep))).toBe('unsupported_value');
        expect(refusal(() => canonicalJsonOfText('['.repeat(200_000) + ']'.repeat(200_000)))).toBe('unsupported_value');
    });

    it('takes an object with no prototype, and keys named after object internals', () => {
        const bare = Object.create(null) as Record<string, unknown>;
        bare['constructor'] = 2;
        expect(canonicalJson(bare)).toBe('{"constructor":2}');
        // JSON.parse makes "__proto__" an own key, not a prototype: what a
        // caller who parsed evidence with it holds.
        const parsed: unknown = JSON.parse('{"toString":3,"__proto__":{"a":1},"constructor":2}');
        expect(canonicalJson(parsed)).toBe('{"__proto__":{"a":1},"constructor":2,"toString":3}');
    });

    it('refuses an integer beyond every double, and takes an ordinary array', () => {
        expect(refusal(() => canonicalJsonOfText('1' + '0'.repeat(400)))).toBe('inexact_integer');
        expect(refusal(() => canonicalJsonOfText('-' + '9'.repeat(5000)))).toBe('inexact_integer');
        expect(canonicalJson([7])).toBe('[7]');
    });

    it('refuses text that is not a string', () => {
        expect(refusal(() => canonicalJsonOfText(1 as unknown as string))).toBe('not_json');
    });
});
