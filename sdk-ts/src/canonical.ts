/**
 * QWED's canonical JSON encoding (#773): spec v1.0 section 3.3, RFC 8785.
 *
 * An engine's `proof_ref` whose token names `qwed.proof_encoding`
 * "canonical-json-1" is SHA-256 of its evidence in this encoding; so is a
 * Verification Context document's bound payload. With these a consumer can
 * rebuild one from the evidence instead of trusting it.
 *
 * Every value is refused (CanonicalJsonError) that the encoding cannot hold
 * as the server reads it: a number that is not finite, an integer no
 * IEEE-754 double holds exactly, a lone UTF-16 surrogate, a key named twice
 * in one object, or a value JSON has not. Nothing is ever encoded another
 * way. The shared vectors in sdk-fixtures/encoding/canonical-json.json are the test.
 */

import { statementHash } from './attestation';

/** The `qwed.proof_encoding` of a `proof_ref` in this encoding. */
export const PROOF_ENCODING = 'canonical-json-1';

/** Why a value or a text was refused. */
export type CanonicalJsonRefusal =
    | 'not_json'
    | 'non_finite'
    | 'inexact_integer'
    | 'lone_surrogate'
    | 'duplicate_key'
    | 'unsupported_value';

export class CanonicalJsonError extends Error {
    readonly reason: CanonicalJsonRefusal;

    constructor(reason: CanonicalJsonRefusal, message: string) {
        super(message);
        this.name = 'CanonicalJsonError';
        this.reason = reason;
    }
}

/**
 * `value` in the canonical encoding: no whitespace, object keys sorted by
 * UTF-16 code units, non-ASCII kept as it is (no Unicode normalization),
 * numbers as RFC 8785 writes them (`1.0` is `1`, `-0` is `0`).
 *
 * Takes null, booleans, finite numbers, bigints a double holds exactly,
 * strings, arrays without holes and plain objects. Anything else, a cycle
 * included, is refused.
 */
export function canonicalJson(value: unknown): string {
    return withinStack(() => encode(value, new Set()));
}

/**
 * The canonical encoding of the JSON value `text` holds, read as the server
 * reads it (`canonical_json_of_json_text`).
 *
 * Use this, not `JSON.parse`, for JSON text: `JSON.parse` keeps the last
 * value of a key named twice, and reads `9007199254740993` as
 * `9007199254740992`, so it would encode text that says something else.
 * A number written without a fraction or exponent is an integer and must be
 * exact; one with either is rounded to the nearest double, as in every
 * language.
 *
 * Canonical text is not always valid input: the canonical encoding of 2^64
 * is `18446744073709552000`, an integer no double holds exactly. Hash
 * stored canonical text as it is; do not read it back.
 */
export function canonicalJsonOfText(text: string): string {
    if (typeof text !== 'string') {
        throw new CanonicalJsonError('not_json', 'JSON text must be a string');
    }
    return withinStack(() => encode(new Reader(text).document(), new Set()));
}

/**
 * The JSON value `text` holds, read as `canonicalJsonOfText` reads it:
 * objects have no prototype, a key named twice is refused, and an integer
 * no double holds is refused. For this package's own use (document.ts);
 * not part of its public interface.
 */
export function readJsonText(text: string): unknown {
    if (typeof text !== 'string') {
        throw new CanonicalJsonError('not_json', 'JSON text must be a string');
    }
    return withinStack(() => new Reader(text).document());
}

/** `sha256:<hex>` of `canonicalJson(evidence)`. */
export async function computeProofRef(evidence: unknown): Promise<string> {
    return statementHash(canonicalJson(evidence));
}

/** `sha256:<hex>` of `canonicalJsonOfText(text)`. */
export async function proofRefOfJsonText(text: string): Promise<string> {
    return statementHash(canonicalJsonOfText(text));
}

function withinStack<T>(work: () => T): T {
    try {
        return work();
    } catch (error) {
        if (error instanceof RangeError) {
            throw new CanonicalJsonError('unsupported_value', 'value is nested too deeply');
        }
        throw error;
    }
}

// ---------------------------------------------------------------- encoding

function encode(value: unknown, path: Set<object>): string {
    if (value === null) {
        return 'null';
    }
    switch (typeof value) {
        case 'boolean':
            return value ? 'true' : 'false';
        case 'number':
            return encodeNumber(value);
        case 'bigint':
            return encodeBigInt(value);
        case 'string':
            return encodeString(value);
        case 'object':
            return encodeContainer(value as object, path);
        default:
            throw new CanonicalJsonError('unsupported_value', `a ${typeof value} has no JSON encoding`);
    }
}

function encodeNumber(value: number): string {
    if (!Number.isFinite(value)) {
        throw new CanonicalJsonError('non_finite', 'a number that is not finite has no canonical encoding');
    }
    // Number::toString is RFC 8785's number form; -0 is written "0".
    return Object.is(value, -0) ? '0' : String(value);
}

function encodeBigInt(value: bigint): string {
    const asDouble = Number(value);
    if (!Number.isFinite(asDouble) || BigInt(asDouble) !== value) {
        throw new CanonicalJsonError('inexact_integer', 'an integer no IEEE-754 double holds exactly');
    }
    return encodeNumber(asDouble);
}

function encodeString(value: string): string {
    for (let i = 0; i < value.length; i++) {
        const unit = value.charCodeAt(i);
        if (unit >= 0xd800 && unit <= 0xdbff) {
            const next = value.charCodeAt(i + 1);
            if (!(next >= 0xdc00 && next <= 0xdfff)) {
                throw new CanonicalJsonError('lone_surrogate', 'a lone UTF-16 surrogate has no UTF-8 encoding');
            }
            i++;
        } else if (unit >= 0xdc00 && unit <= 0xdfff) {
            throw new CanonicalJsonError('lone_surrogate', 'a lone UTF-16 surrogate has no UTF-8 encoding');
        }
    }
    // For a well-formed string JSON.stringify writes what RFC 8785 asks:
    // " and \ escaped, \b \f \n \r \t, other characters below U+0020 as
    // lowercase \u00xx, everything else as it is.
    return JSON.stringify(value);
}

function encodeContainer(value: object, path: Set<object>): string {
    if (path.has(value)) {
        throw new CanonicalJsonError('unsupported_value', 'a value that contains itself has no JSON encoding');
    }
    path.add(value);
    try {
        if (Array.isArray(value)) {
            return encodeArray(value, path);
        }
        const prototype = Object.getPrototypeOf(value);
        if ((prototype !== Object.prototype && prototype !== null) || Object.getOwnPropertySymbols(value).length > 0) {
            throw new CanonicalJsonError('unsupported_value', 'only plain objects have a JSON encoding');
        }
        return encodeObject(value as Record<string, unknown>, path);
    } finally {
        path.delete(value);
    }
}

function encodeArray(value: unknown[], path: Set<object>): string {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
        // Own elements only: an index the prototype supplies is a hole.
        if (!Object.prototype.hasOwnProperty.call(value, i)) {
            throw new CanonicalJsonError('unsupported_value', 'an array with a hole has no JSON encoding');
        }
        items.push(encode(value[i], path));
    }
    return '[' + items.join(',') + ']';
}

function encodeObject(value: Record<string, unknown>, path: Set<object>): string {
    // The default sort compares UTF-16 code units, the order RFC 8785 asks.
    const keys = Object.keys(value).sort();
    const members: string[] = [];
    for (const key of keys) {
        const member = value[key];
        if (member === undefined) {
            throw new CanonicalJsonError('unsupported_value', `key ${JSON.stringify(key)} has no value`);
        }
        members.push(encodeString(key) + ':' + encode(member, path));
    }
    return '{' + members.join(',') + '}';
}

// ---------------------------------------------------------------- reading

// RFC 8259's number grammar, matched at one position.
const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const HEX4 = /^[0-9a-fA-F]{4}$/;
const ESCAPES: Record<string, string> = {
    '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t',
};

class Reader {
    private at = 0;

    constructor(private readonly text: string) {}

    document(): unknown {
        this.space();
        const value = this.value();
        this.space();
        if (this.at !== this.text.length) {
            this.fail('text after the JSON value');
        }
        return value;
    }

    private value(): unknown {
        const char = this.text[this.at];
        if (char === '{') return this.object();
        if (char === '[') return this.array();
        if (char === '"') return this.string();
        if (this.word('true')) return true;
        if (this.word('false')) return false;
        if (this.word('null')) return null;
        return this.number();
    }

    private object(): Record<string, unknown> {
        this.at++;
        // No prototype: a key such as "__proto__" is a key like any other.
        const value: Record<string, unknown> = Object.create(null);
        this.space();
        if (this.text[this.at] === '}') {
            this.at++;
            return value;
        }
        for (;;) {
            this.space();
            if (this.text[this.at] !== '"') this.fail('an object key must be a string');
            const key = this.string();
            if (Object.prototype.hasOwnProperty.call(value, key)) {
                throw new CanonicalJsonError('duplicate_key', `key ${JSON.stringify(key)} is named twice in one object`);
            }
            this.space();
            this.expect(':');
            this.space();
            value[key] = this.value();
            this.space();
            if (this.text[this.at] === ',') {
                this.at++;
                continue;
            }
            this.expect('}');
            return value;
        }
    }

    private array(): unknown[] {
        this.at++;
        const items: unknown[] = [];
        this.space();
        if (this.text[this.at] === ']') {
            this.at++;
            return items;
        }
        for (;;) {
            this.space();
            items.push(this.value());
            this.space();
            if (this.text[this.at] === ',') {
                this.at++;
                continue;
            }
            this.expect(']');
            return items;
        }
    }

    private string(): string {
        this.at++;
        let out = '';
        for (;;) {
            if (this.at >= this.text.length) this.fail('a string is not closed');
            const char = this.text[this.at];
            if (char === '"') {
                this.at++;
                return out;
            }
            if (char.charCodeAt(0) < 0x20) this.fail('a control character must be escaped');
            if (char !== '\\') {
                out += char;
                this.at++;
                continue;
            }
            const escape = this.text[this.at + 1];
            if (escape === 'u') {
                const hex = this.text.slice(this.at + 2, this.at + 6);
                if (!HEX4.test(hex)) this.fail('\\u takes four hex digits');
                out += String.fromCharCode(parseInt(hex, 16));
                this.at += 6;
            } else if (escape !== undefined && Object.prototype.hasOwnProperty.call(ESCAPES, escape)) {
                out += ESCAPES[escape];
                this.at += 2;
            } else {
                this.fail('an unknown escape');
            }
        }
    }

    private number(): number {
        NUMBER.lastIndex = this.at;
        const match = NUMBER.exec(this.text);
        if (match === null || match[0] === '') this.fail('not a JSON value');
        const literal = match[0];
        this.at += literal.length;
        const value = Number(literal);
        if (/[.eE]/.test(literal)) {
            // A fraction or an exponent: the nearest double, as everywhere.
            if (!Number.isFinite(value)) {
                throw new CanonicalJsonError('non_finite', `${literal} is beyond any double`);
            }
            return value;
        }
        // An integer: exactly, or not at all. Checked as a double first, so a
        // huge literal is refused before it is read as a bigint.
        if (!Number.isFinite(value) || BigInt(value) !== BigInt(literal)) {
            throw new CanonicalJsonError('inexact_integer', `${literal} is an integer no IEEE-754 double holds exactly`);
        }
        return value;
    }

    private word(word: string): boolean {
        if (this.text.startsWith(word, this.at)) {
            this.at += word.length;
            return true;
        }
        return false;
    }

    private expect(char: string): void {
        if (this.text[this.at] !== char) this.fail(`expected ${char}`);
        this.at++;
    }

    private space(): void {
        while (this.at < this.text.length) {
            const char = this.text[this.at];
            if (char !== ' ' && char !== '\t' && char !== '\n' && char !== '\r') return;
            this.at++;
        }
    }

    private fail(why: string): never {
        throw new CanonicalJsonError('not_json', `not JSON at position ${this.at}: ${why}`);
    }
}
