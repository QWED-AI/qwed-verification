/**
 * #781: resolving a Verification Context document, against the vectors the
 * server's tests read too (sdk-fixtures/documents/verification-context.json).
 * Their canonical texts are written by hand from spec v1.0 section 3.3 and
 * v1.1 section 3, not produced by an encoder.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
    DocumentError,
    PROOF_ENCODING,
    canonicalJsonOfText,
    computeDocumentHash,
    computeDocumentProofRef,
    resolveDocumentProofRef,
} from '../src';

type Expected = { canonical: string; value: string } | { refused: string };
interface Vector {
    name: string;
    json: string;
    proof_ref: Expected;
    document_hash: Expected;
    resolves: boolean;
    schema_valid?: boolean;
}

const FIXTURE = JSON.parse(
    readFileSync(new URL('../../sdk-fixtures/documents/verification-context.json', import.meta.url), 'utf-8'),
) as { encoding: string; refusals: Record<string, string>; documents: Vector[] };
const DOCUMENTS = FIXTURE.documents;
const BY_NAME = new Map(DOCUMENTS.map(v => [v.name, v] as const));

const sha256 = (text: string) => 'sha256:' + createHash('sha256').update(text, 'utf8').digest('hex');
const named = (vectors: Vector[]) => vectors.map(v => [v.name, v] as const);
const computed = (field: 'proof_ref' | 'document_hash') => DOCUMENTS.filter(v => 'value' in v[field]);
const refused = (field: 'proof_ref' | 'document_hash') => DOCUMENTS.filter(v => 'refused' in v[field]);

async function refusal(work: () => Promise<unknown>): Promise<string> {
    try {
        await work();
    } catch (error) {
        expect(error).toBeInstanceOf(DocumentError);
        return (error as DocumentError).reason;
    }
    throw new Error('not refused');
}

function vector(name: string): Vector {
    const found = BY_NAME.get(name);
    if (found === undefined) throw new Error(`no vector named ${name}`);
    return found;
}

describe('the shared document vectors', () => {
    it('are the ones the server reads', () => {
        expect(FIXTURE.encoding).toBe(PROOF_ENCODING);
        expect(computed('proof_ref').length).toBeGreaterThanOrEqual(40);
        expect(computed('document_hash').length).toBeGreaterThanOrEqual(55);
        expect(refused('proof_ref').length).toBeGreaterThanOrEqual(25);
        expect(DOCUMENTS.filter(v => v.resolves).length).toBeGreaterThanOrEqual(5);
    });

    it.each(named(computed('proof_ref')))('proof_ref of %s', async (_name, v) => {
        const expected = v.proof_ref as { canonical: string; value: string };
        expect(await computeDocumentProofRef(v.json)).toBe(expected.value);
        expect(sha256(expected.canonical)).toBe(expected.value);
    });

    it.each(named(computed('document_hash')))('document_hash of %s', async (_name, v) => {
        const expected = v.document_hash as { canonical: string; value: string };
        expect(await computeDocumentHash(v.json)).toBe(expected.value);
        expect(sha256(expected.canonical)).toBe(expected.value);
    });

    it.each(named(refused('proof_ref')))('no proof_ref for %s', async (_name, v) => {
        expect(await refusal(() => computeDocumentProofRef(v.json))).toBe((v.proof_ref as { refused: string }).refused);
    });

    it.each(named(refused('document_hash')))('no document_hash for %s', async (_name, v) => {
        expect(await refusal(() => computeDocumentHash(v.json))).toBe(
            (v.document_hash as { refused: string }).refused,
        );
    });

    it.each(named(DOCUMENTS))('resolves, or not: %s', async (_name, v) => {
        expect(await resolveDocumentProofRef(v.json)).toBe(v.resolves);
    });

    it('names every reason the fixture lists', async () => {
        const seen = new Set<string>();
        for (const v of refused('proof_ref')) {
            seen.add(await refusal(() => computeDocumentProofRef(v.json)));
        }
        expect([...seen].sort()).toEqual(Object.keys(FIXTURE.refusals).sort());
    });
});

describe('what the two commitments cover', () => {
    const values = async (name: string) => {
        const v = vector(name);
        return [await computeDocumentProofRef(v.json), await computeDocumentHash(v.json)] as const;
    };

    it('neither changes with key order, whitespace or escapes', async () => {
        expect(await values('the same document, keys in another order and with whitespace')).toEqual(
            await values('a verified document'),
        );
        expect(await values('escapes in the text are the characters they name')).toEqual(
            await values('text outside ASCII, and keys in the order of their UTF-16 code units'),
        );
    });

    it('the verdict, the spec version and the stored proof_ref are in the document hash only', async () => {
        const [first, firstHash] = await values('a verified document');
        for (const name of [
            'a verdict that is not VERIFIED over the same context',
            'a v1.1 document with its attestation',
            "the stored proof_ref is another document's",
        ]) {
            const [proofRef, documentHash] = await values(name);
            expect(proofRef, name).toBe(first);
            expect(documentHash, name).not.toBe(firstHash);
        }
    });

    it('the attestation at the top is in neither, and no other is left out', async () => {
        const withOne = await values('a v1.1 document with its attestation');
        expect(await values('the same v1.1 document with another attestation')).toEqual(withOne);
        expect(await values('the same v1.1 document with no attestation')).toEqual(withOne);

        const [smallest, smallestHash] = await values('the smallest document both can be computed for');
        expect(await values('an attestation at the top that is not text is left out all the same')).toEqual([
            smallest, smallestHash,
        ]);
        expect((await values('an attestation inside the context is not the one left out'))[0]).not.toBe(smallest);
        expect((await values('an attestation inside the object is in the document_hash'))[1]).not.toBe(smallestHash);
        expect((await values('a key that differs from attestation in case is kept'))[1]).not.toBe(smallestHash);
    });

    it('only evidence.proof_ref is left out of the proof_ref, by its exact name and place', async () => {
        const [smallest] = await values('the smallest document both can be computed for');
        for (const name of [
            'only evidence.proof_ref is left out: one deeper is bound',
            'only evidence.proof_ref is left out: one beside the evidence is bound',
            'a key that differs from proof_ref in case is bound',
            'a key that looks like proof_ref, with a Cyrillic letter, is bound',
            'a key of proof_ref with a space after it is bound',
        ]) {
            expect((await values(name))[0], name).not.toBe(smallest);
        }
    });
});

describe('reading the text', () => {
    const SMALL = '{"object":{"formal_statement":"s"},"context":{"evidence":{}}}';

    it('is by the canonical reader, not JSON.parse (GHSA-w56v-wqrj-8rxc)', async () => {
        // JSON.parse keeps the last value of a repeated key; another reader
        // keeps the first. The text is refused, so neither is trusted.
        const twice = '{"object":{"formal_statement":"s"},"context":{"evidence":{}},"verdict":"BLOCKED","verdict":"VERIFIED"}';
        expect(JSON.parse(twice).verdict).toBe('VERIFIED');
        expect(await refusal(() => computeDocumentProofRef(twice))).toBe('duplicate_key');
        expect(await refusal(() => computeDocumentHash(twice))).toBe('duplicate_key');
        expect(await resolveDocumentProofRef(twice)).toBe(false);
    });

    it('refuses what the reader refuses wherever it is', async () => {
        const outside = '{"object":{"formal_statement":"s","formalization":{"n":"\\ud800"}},"context":{"evidence":{}}}';
        expect(await refusal(() => computeDocumentProofRef(outside))).toBe('lone_surrogate');
        expect(await refusal(() => computeDocumentHash(outside))).toBe('lone_surrogate');
    });

    it.each([
        ['undefined', undefined], ['null', null], ['a number', 7], ['an object', JSON.parse(SMALL)], ['a list', [SMALL]],
    ])('takes text only: %s', async (_name, input) => {
        const text = input as unknown as string;
        expect(await refusal(() => computeDocumentProofRef(text))).toBe('not_json');
        expect(await refusal(() => computeDocumentHash(text))).toBe('not_json');
        expect(await resolveDocumentProofRef(text)).toBe(false);
    });

    it('reads keys such as __proto__ and constructor as keys', async () => {
        const text = '{"object":{"formal_statement":"s"},"context":{"evidence":{"__proto__":{"proof_ref":"x"},"constructor":1}}}';
        const bound = '{"context":{"evidence":{"__proto__":{"proof_ref":"x"},"constructor":1}},"formal_statement":"s"}';
        expect(canonicalJsonOfText(bound)).toBe(bound);
        expect(await computeDocumentProofRef(text)).toBe(sha256(bound));
        expect(({} as Record<string, unknown>).proof_ref).toBeUndefined();
    });

    it('does not take a member from the prototype', async () => {
        // "object", "context" and "evidence" must be the document's own.
        for (const text of [
            '{"context":{"evidence":{}}}',
            '{"object":{"formal_statement":"s"}}',
            '{"object":{"formal_statement":"s"},"context":{}}',
            '{"object":{"toString":1},"context":{"evidence":{}}}',
        ]) {
            expect(await refusal(() => computeDocumentProofRef(text)), text).toBe('missing_bound_field');
        }
    });

    it('does not resolve a document nested too deeply to read', async () => {
        const depth = 200000;
        const deep = '{"object":{"formal_statement":"s"},"context":{"evidence":{"e":' + '['.repeat(depth) + ']'.repeat(depth) + '}}}';
        expect(await resolveDocumentProofRef(deep)).toBe(false);
        expect(await refusal(() => computeDocumentHash(deep))).toBe('unsupported_value');
    });
});

describe('a runtime that cannot hash', () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it('is an error, not a document that does not resolve', async () => {
        const verified = vector('a verified document').json;
        expect(await resolveDocumentProofRef(verified)).toBe(true);

        vi.spyOn(globalThis.crypto.subtle, 'digest').mockRejectedValue(new Error('no SHA-256 here'));

        await expect(resolveDocumentProofRef(verified)).rejects.toThrow('no SHA-256 here');
        await expect(computeDocumentProofRef(verified)).rejects.toThrow('no SHA-256 here');
        await expect(computeDocumentHash(verified)).rejects.toThrow('no SHA-256 here');
    });

    it('still answers false, without hashing, for text that cannot resolve', async () => {
        const digest = vi.spyOn(globalThis.crypto.subtle, 'digest').mockRejectedValue(new Error('no SHA-256 here'));

        expect(await resolveDocumentProofRef('not json')).toBe(false);
        expect(await resolveDocumentProofRef(vector('a verdict that is not VERIFIED over the same context').json)).toBe(false);
        expect(await resolveDocumentProofRef(vector('no context').json)).toBe(false);
        expect(digest).not.toHaveBeenCalled();
    });
});
