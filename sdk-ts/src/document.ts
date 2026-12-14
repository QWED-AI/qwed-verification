/**
 * Resolving a QWED Verification Context document (#781): spec v1.0 section
 * 3.3 and v1.1 section 3.
 *
 * A document carries two commitments:
 *
 * - `context.evidence.proof_ref`: SHA-256 of the canonical encoding of
 *   `{"formal_statement": object.formal_statement, "context": context}`,
 *   with `context.evidence.proof_ref` itself left out. Anyone can compute
 *   it, so it shows that the document is whole, not who wrote it.
 * - the document hash (v1.1): SHA-256 of the canonical encoding of the
 *   whole document with the top-level `attestation` left out. The server's
 *   attestation signs it; it means something only under that signature.
 *
 * Each function takes the document as JSON text and reads it with this
 * package's canonical reader, never `JSON.parse`, which keeps the last
 * value of a key named twice and rounds a large integer: it would hash text
 * that says something else. The shared vectors in
 * sdk-fixtures/documents/verification-context.json are the test.
 */

import { statementHash } from './attestation';
import { CanonicalJsonError, canonicalJson, readJsonText } from './canonical';
import type { CanonicalJsonRefusal } from './canonical';

/** Why a document's `proof_ref` or hash was not computed. */
export type DocumentRefusal = CanonicalJsonRefusal | 'not_an_object' | 'missing_bound_field';

export class DocumentError extends Error {
    readonly reason: DocumentRefusal;

    constructor(reason: DocumentRefusal, message: string) {
        super(message);
        this.name = 'DocumentError';
        this.reason = reason;
    }
}

type Members = Record<string, unknown>;

/** A JSON object as the reader returns it: not null, not an array. */
function isObject(value: unknown): value is Members {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function has(value: Members, key: string): boolean {
    return Object.prototype.hasOwnProperty.call(value, key);
}

/** `value` without its own member `key`. Never by a name that only looks
 * the same, and never deeper than this one object. */
function without(value: Members, key: string): Members {
    // No prototype, as the reader's objects: "__proto__" is a key like any other.
    const rest: Members = Object.create(null);
    for (const name of Object.keys(value)) {
        if (name !== key) {
            rest[name] = value[name];
        }
    }
    return rest;
}

/** The document `text` holds. The whole text is read and checked before
 * anything is computed, so what is refused does not depend on which member
 * holds it. */
function read(text: string): Members {
    let document: unknown;
    try {
        document = readJsonText(text);
        // Encoding the whole value applies the rest of the reader's rules
        // (a lone surrogate anywhere in it).
        canonicalJson(document);
    } catch (error) {
        if (error instanceof CanonicalJsonError) {
            throw new DocumentError(error.reason, error.message);
        }
        throw error;
    }
    if (!isObject(document)) {
        throw new DocumentError('not_an_object', 'a Verification Context document is a JSON object');
    }
    return document;
}

function boundPayload(document: Members): Members {
    const object = document.object;
    const context = document.context;
    if (!has(document, 'object') || !isObject(object) || !has(object, 'formal_statement')) {
        throw new DocumentError('missing_bound_field', 'the document has no object.formal_statement');
    }
    if (!has(document, 'context') || !isObject(context)) {
        throw new DocumentError('missing_bound_field', 'the document has no context');
    }
    const evidence = context.evidence;
    if (!has(context, 'evidence') || !isObject(evidence)) {
        throw new DocumentError('missing_bound_field', 'the document has no context.evidence');
    }
    const boundContext = without(context, 'evidence');
    boundContext.evidence = without(evidence, 'proof_ref');
    const bound: Members = Object.create(null);
    bound.formal_statement = object.formal_statement;
    bound.context = boundContext;
    return bound;
}

async function proofRefOf(document: Members): Promise<string> {
    return statementHash(canonicalJson(boundPayload(document)));
}

/**
 * The `proof_ref` of the Verification Context document `text` holds:
 * `sha256:<hex>` of the canonical encoding of its formal statement and its
 * context, without the stored `context.evidence.proof_ref`.
 *
 * It does not read the stored `proof_ref`, the verdict, the spec version or
 * the attestation: none of them is in it. Throws DocumentError for text
 * that is not a document or that the encoding cannot hold.
 */
export async function computeDocumentProofRef(text: string): Promise<string> {
    return proofRefOf(read(text));
}

/**
 * The hash a v1.1 attestation signs for the document `text` holds:
 * `sha256:<hex>` of the canonical encoding of the whole document without
 * its top-level `attestation`.
 *
 * Anyone can compute this. It shows the server issued the document only
 * when it equals the `document_hash` of an attestation whose signature has
 * been verified against the server's keys. Throws DocumentError.
 *
 * Like every function here that hashes, it needs Web Crypto, and rejects
 * with the runtime's own error where there is none.
 */
export async function computeDocumentHash(text: string): Promise<string> {
    return statementHash(canonicalJson(without(read(text), 'attestation')));
}

/**
 * Whether the stored `proof_ref` of the document `text` holds resolves: its
 * verdict is `VERIFIED`, and its `context.evidence.proof_ref` is the one
 * `computeDocumentProofRef` gives, character for character.
 *
 * Nothing about the text makes this throw: text that cannot be read, or
 * has no bound payload, does not resolve.
 *
 * It rejects only when the runtime cannot compute SHA-256: Web Crypto is
 * missing, as in a browser page that is not a secure context (plain
 * `http://` other than localhost). That is not an answer about the
 * document, so it is not reported as `false`.
 *
 * What this does not check:
 *
 * - **Who issued the document.** A `proof_ref` is a commitment anyone can
 *   compute, an attacker included. Only the attestation shows the server
 *   issued it.
 * - **The spec's JSON Schema.** The server's resolve also validates the
 *   document against it; this does not, so a document the schema refuses
 *   can resolve here.
 */
export async function resolveDocumentProofRef(text: string): Promise<boolean> {
    try {
        const document = read(text);
        if (document.verdict !== 'VERIFIED') {
            return false;
        }
        const computed = await proofRefOf(document);
        const stored = (document.context as Members).evidence as Members;
        return typeof stored.proof_ref === 'string' && stored.proof_ref === computed;
    } catch (error) {
        if (error instanceof DocumentError || error instanceof CanonicalJsonError) {
            return false;
        }
        throw error;
    }
}
