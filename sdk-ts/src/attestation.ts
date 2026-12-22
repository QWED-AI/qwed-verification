/**
 * Verify a QWED attestation (#319).
 *
 * A VERIFIED answer from a QWED server carries `attestation`: an ES256 JWT
 * the server signed after checking the verdict. Verifying it shows that
 * server issued a VERIFIED verdict for this answer's `proof_ref` (and, when
 * you pass it, for this statement). It covers only what the token signs:
 * the status, `proof_ref`, statement hash and, on a route that decides one,
 * the admission; not other fields of the response such as `agent_message`.
 * What is checked:
 *
 * - the signature, with the key the token header's `kid` names in the
 *   server's JWKS (`GET /.well-known/jwks.json`);
 * - the issuer, and that the token has not expired (nor is used before any
 *   `nbf` it carries);
 * - that it attests a VERIFIED result;
 * - that its `proof_hash` is the answer's `proof_ref`, so it is this
 *   answer's token;
 * - optionally, that its `query_hash` is the SHA-256 of the statement the
 *   verdict covers.
 *
 * A token says the server reached the verdict; whether to act on it is
 * still the answer's admission (`isAdmitted`). Uses WebCrypto (browsers,
 * Node 18+), with no dependency.
 */

import type { AttestationClaims } from './types';

/** The issuer a QWED server signs as. */
export const DEFAULT_ISSUER = 'did:qwed:node:local';
export const JWKS_PATH = '/.well-known/jwks.json';
const TOKEN_TYPE = 'qwed-attestation+jwt';
// A token's format is named by its typ and its qwed.version, and names its
// one algorithm, ES256, which is checked before any key is used (#736).
// A 1.1 token also signs the QWED version that decided the result (#734);
// servers before that issue 1.0.
const TOKEN_VERSIONS = ['1.0', '1.1'];
const SIGNS_VERIFIER_VERSION = '1.1';
// A QWED version as a token signs it: X.Y.Z in ASCII digits, no part with a
// leading zero or more than six digits, and nothing else.
const VERIFIER_VERSION = /^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/;

/** `value` as [major, minor, patch], or undefined if it is not written exactly as X.Y.Z. */
function versionParts(value: unknown): [number, number, number] | undefined {
    const found = typeof value === 'string' ? VERIFIER_VERSION.exec(value) : null;
    return found ? [Number(found[1]), Number(found[2]), Number(found[3])] : undefined;
}

/**
 * Throw AttestationError unless the verified `claims` name `audience` as who
 * the token was issued for (`qwed.audience`, #734). The two are compared as
 * written; a token that names no audience is refused.
 */
export function checkAudience(claims: AttestationClaims | undefined, audience: string): void {
    requireAudience(claims?.qwed?.audience, audience);
}

function requireAudience(signed: unknown, audience: unknown): void {
    if (typeof audience !== 'string' || audience.length === 0 || typeof signed !== 'string' || signed !== audience) {
        throw new AttestationError('attestation was issued for another audience (audience differs)');
    }
}

/**
 * Throw AttestationError unless the verified `claims` sign a QWED version of
 * at least `minimum` ("X.Y.Z", #734). A token that signs no version is
 * refused, and so is a `minimum` that is not a version, so that a mistyped
 * one refuses every token.
 */
export function checkVerifierVersion(claims: AttestationClaims | undefined, minimum: string): void {
    requireVersionAtLeast(claims?.qwed?.verifier_version, minimum);
}

/** Throw unless `signedVersion`, a token's `qwed.verifier_version`, is a version of at least `minimum`. */
function requireVersionAtLeast(signedVersion: unknown, minimum: string): void {
    const least = versionParts(minimum);
    if (!least) {
        throw new AttestationError('the minimum verifier version is not of the form X.Y.Z');
    }
    const signed = versionParts(signedVersion);
    if (!signed) {
        throw new AttestationError('attestation does not say which QWED version decided it');
    }
    for (let i = 0; i < 3; i += 1) {
        if (signed[i] !== least[i]) {
            if (signed[i] < least[i]) {
                throw new AttestationError('attestation was decided by a QWED version below the minimum');
            }
            return;
        }
    }
}

/**
 * Why attestation keys are not fetched from `baseUrl`, or undefined if they
 * may be (#735). Keys fetched from a server are as good as the connection to
 * it: over https that is the server's certificate; over plain http it is
 * nothing, unless the server is this machine ("localhost" or a loopback
 * address). The URL is read as `fetch` reads it, so the host checked is the
 * host asked. A URL that cannot be read, or of another scheme, is refused.
 * It takes what transportIsProtected takes: a string, or a URL of this realm.
 */
export function keyFetchRefusal(baseUrl: unknown): string | undefined {
    // Plain http to another machine is never allowed here, whatever the
    // client's allowInsecureHttp says: such a client must pin its keys (jwks).
    return transportIsProtected(baseUrl)
        ? undefined
        : 'attestation keys are not fetched over plain http from a host that is not this machine: whoever controls the connection could serve their own. Pin the keys, or use https';
}

/** The hosts of two pages transportIsProtected reads a URL against; they only need to differ. */
const PAGE_HOSTS = ['one.invalid', 'two.invalid'];

/**
 * Whether what is sent to `baseUrl` cannot be read or changed on the way:
 * https to a host, or plain http to this machine ("localhost" or a loopback
 * address). The rule of the client's requests (#829) and of its key fetch
 * (#735). The URL is read as `fetch` reads it (WHATWG URL), so the host
 * checked is the host asked, whatever userinfo, case, tabs or numeric form
 * the URL has. A URL that cannot be read, or of any other scheme, is not.
 * `allowPlainHttp` (the literal `true` only) also takes plain http to any
 * host: the caller says the network between is trusted.
 *
 * `baseUrl` is a string, or a `URL` made with this realm's `URL`. Any other
 * value is refused, not turned into text: a `String` object, an object with
 * its own `toString` (a `URL` given one, or of a subclass, included), and a
 * `URL` made in another realm (a `node:vm` context, an iframe) too. Pass such
 * a URL's string (`url.href`).
 *
 * A string that a browser would read differently on some page is refused as
 * well: with a scheme and no `//`, `https:host` is the server `host` read
 * alone, but a path on the page's own server read on an https page.
 */
export function transportIsProtected(baseUrl: unknown, allowPlainHttp = false): boolean {
    let url: URL;
    try {
        const text = typeof baseUrl === 'string' ? baseUrl : hrefOf(baseUrl);
        if (text === undefined) {
            return false;
        }
        url = new URL(text);
        // Read on pages of its own scheme, the only kind that changes it. Read
        // against a page it keeps that page's host, and one text cannot name
        // both hosts: with one page alone, "https:page.invalid/.." would pass.
        if (PAGE_HOSTS.some((host) => new URL(text, `${url.protocol}//${host}/`).href !== url.href)) {
            return false;
        }
    } catch {
        return false;
    }
    if (url.hostname === '') {
        return false;
    }
    if (url.protocol === 'https:') {
        return true;
    }
    return url.protocol === 'http:' && (allowPlainHttp === true || isThisMachine(url.hostname));
}

/**
 * What a `URL` of this realm holds, read by the platform's own getter, or
 * undefined for any other value. One whose `href` or text can say something
 * else (a subclass, a property of its own) is not taken: the check would read
 * one address and the caller's request another.
 */
function hrefOf(value: unknown): string | undefined {
    if (!(value instanceof URL) || Object.getPrototypeOf(value) !== URL.prototype) {
        return undefined;
    }
    if (['href', 'toString', Symbol.toPrimitive].some((key) => Object.getOwnPropertyDescriptor(value, key))) {
        return undefined;
    }
    // Throws for an object that only has URL's prototype, and for a Proxy.
    return Object.getOwnPropertyDescriptor(URL.prototype, 'href')?.get?.call(value) as string | undefined;
}

/**
 * The scheme, host and port of `baseUrl`, to name it in an error: never its
 * userinfo, path or query, which may carry a credential and are likely to
 * be logged. Undefined if it cannot be read.
 */
export function originOf(baseUrl: unknown): string | undefined {
    try {
        const url = new URL(String(baseUrl));
        return `${url.protocol}//${url.host}`;
    } catch {
        return undefined;
    }
}

/**
 * Whether `hostname`, as URL gives it, is "localhost" or a loopback address
 * (127.0.0.0/8, ::1). The IPv4-mapped form ([::ffff:127.0.0.1]) and
 * "localhost." with a trailing dot are refused on purpose: they add nothing a
 * caller cannot write as "localhost", and are left out so the list stays short.
 */
function isThisMachine(hostname: string): boolean {
    return hostname === 'localhost' || hostname === '[::1]' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname);
}

/** The attestation does not verify, or does not attest this answer. */
export class AttestationError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'AttestationError';
    }
}

/**
 * The JWKS held may not have the key that signed the token, so fetching it
 * again may help: the signature does not verify with the key the kid names,
 * which also happens when a server restarted with a new ephemeral key under
 * the same kid.
 */
export class KeyMismatchError extends AttestationError {
    constructor(message: string) {
        super(message);
        this.name = 'KeyMismatchError';
    }
}

/** No key in the JWKS has the token's kid: it may have rotated since the JWKS was fetched. */
export class UnknownKeyError extends KeyMismatchError {
    constructor(message: string) {
        super(message);
        this.name = 'UnknownKeyError';
    }
}

export interface Jwk {
    kty?: string;
    crv?: string;
    x?: string;
    y?: string;
    kid?: string;
    alg?: string;
    use?: string;
    [member: string]: unknown;
}

export interface Jwks {
    keys: Jwk[];
}

export interface VerifyAttestationOptions {
    /** The answer's `proof_ref`: the token must be this answer's. */
    proofRef: string;
    /** When given, the statement the verdict covers must hash to the token's `query_hash`. */
    query?: string;
    /**
     * When given, the admission the token must sign: the answer's
     * `admission` (#321). Given as `undefined` (an answer that carries none,
     * passed as `{ admission: answer.admission }`), the token must sign none.
     * See `checkAdmission`.
     */
    admission?: string;
    /**
     * When given ("X.Y.Z"), the oldest QWED version whose verdict is
     * accepted (#734): the token must sign that version or a later one. A
     * token that signs no version is refused.
     */
    minVerifierVersion?: string;
    /**
     * When given ("org:" and the organisation's number), who the token must
     * have been issued for (`qwed.audience`, #734). A token that names no
     * audience is refused.
     */
    audience?: string;
    issuer?: string;
    /** Clock skew allowed on expiry, in seconds. */
    leewaySeconds?: number;
    /** The current time in seconds (tests). */
    now?: number;
    /**
     * When given (Unix seconds, or a Date), not after now: check the token as
     * it stood then instead of now, issued by then and not yet expired then
     * (#578). For a token kept with a record, at the record's time, once it
     * has expired; the key that signed it must still be in the JWKS given.
     */
    at?: number | Date;
}

/** `at` as Unix seconds, as precise as given, or an AttestationError for anything else. */
function archiveTime(at: unknown): number {
    const seconds = at instanceof Date ? at.getTime() / 1000 : at;
    if (typeof seconds !== 'number' || !Number.isFinite(seconds)) {
        throw new AttestationError('the time to verify at must be Unix seconds or a Date');
    }
    return seconds;
}

/**
 * As the Python SDK's check_times_at (#578): the claims were valid at `at`,
 * a time not after now: issued by then, valid by then (nbf, where there is
 * one), and not yet expired then. `leeway` widens each bound.
 */
function checkTimesAt(claims: Record<string, unknown>, at: number, leeway: number, now: number): void {
    // The leeway widens the token's bounds, not this one.
    if (at > now) {
        throw new AttestationError('the time to verify at is in the future');
    }
    const { iat, exp, nbf } = claims;
    if (!isSeconds(iat) || !isSeconds(exp) || (nbf !== undefined && !isSeconds(nbf))) {
        throw new AttestationError('attestation signature or claims do not verify');
    }
    if (iat > at + leeway) {
        throw new AttestationError('attestation was issued after that time');
    }
    if (nbf !== undefined && (nbf as number) > at + leeway) {
        throw new AttestationError('attestation was not yet valid at that time (nbf)');
    }
    if (at >= exp + leeway) {
        throw new AttestationError('attestation had expired at that time');
    }
}

function isSeconds(value: unknown): value is number {
    return typeof value === 'number' && Number.isFinite(value);
}

type Subtle = typeof globalThis.crypto.subtle;

async function subtleCrypto(): Promise<Subtle> {
    // Global in browsers and Node 19+; Node 18 has it on node:crypto. Looked
    // up on use, so importing the SDK needs neither.
    const global = (globalThis as { crypto?: { subtle?: Subtle } }).crypto;
    if (global?.subtle) {
        return global.subtle;
    }
    const nodeCrypto = await import('node:crypto');
    return nodeCrypto.webcrypto.subtle as unknown as Subtle;
}

function base64UrlBytes(segment: string): Uint8Array<ArrayBuffer> {
    if (!/^[A-Za-z0-9_-]*$/.test(segment)) {
        throw new AttestationError('attestation is not a JWT');
    }
    const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (segment.length % 4)) % 4);
    let binary: string;
    try {
        binary = atob(padded);
    } catch {
        // A length that is 1 more than a multiple of 4 is no base64.
        throw new AttestationError('attestation is not a JWT');
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

function jsonSegment(segment: string): Record<string, unknown> {
    let value: unknown;
    try {
        value = JSON.parse(new TextDecoder().decode(base64UrlBytes(segment)));
    } catch (error) {
        if (error instanceof AttestationError) throw error;
        throw new AttestationError('attestation is not a JWT');
    }
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        throw new AttestationError('attestation is not a JWT');
    }
    return value as Record<string, unknown>;
}

function keyFor(kid: unknown, jwks: Jwks): Jwk {
    if (typeof kid !== 'string' || kid.length === 0) {
        throw new AttestationError('token header names no key (kid)');
    }
    if (!jwks || !Array.isArray(jwks.keys)) {
        throw new AttestationError('JWKS has no keys');
    }
    const jwk = jwks.keys.find(key => key && key.kid === kid);
    if (!jwk) {
        throw new UnknownKeyError("no JWKS key matches the token's kid");
    }
    if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || (jwk.alg ?? 'ES256') !== 'ES256'
        || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
        throw new AttestationError('JWKS key is not an ES256 P-256 key');
    }
    return jwk;
}

/**
 * Throw AttestationError unless there is a token and a proof_ref to bind it
 * to; checked before any key is fetched.
 */
export function requireAnswer(token: unknown, proofRef: unknown): void {
    if (typeof token !== 'string' || token.length === 0) {
        throw new AttestationError('no attestation');
    }
    if (typeof proofRef !== 'string' || proofRef.length === 0) {
        throw new AttestationError('no proof_ref to bind the attestation to');
    }
}

/** The `query_hash` a token carries for `statement`. */
export async function statementHash(statement: string): Promise<string> {
    const subtle = await subtleCrypto();
    const digest = new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(statement)));
    return 'sha256:' + Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Verify `token` as the attestation of the answer whose `proof_ref` is
 * `options.proofRef`, and return its claims; throw AttestationError otherwise.
 */
export async function verifyAttestation(
    token: string,
    jwks: Jwks,
    options: VerifyAttestationOptions,
): Promise<AttestationClaims> {
    requireAnswer(token, options?.proofRef);
    const parts = token.split('.');
    if (parts.length !== 3 || parts.some(part => part.length === 0)) {
        throw new AttestationError('attestation is not a JWT');
    }
    const [headerSegment, payloadSegment, signatureSegment] = parts;
    const header = jsonSegment(headerSegment);
    // Only ES256: a token that names another algorithm, including "none" or
    // an HMAC one, is refused before any key is used.
    if (header.alg !== 'ES256') {
        throw new AttestationError('attestation is not signed with ES256');
    }
    if (header.typ !== TOKEN_TYPE) {
        throw new AttestationError('token is not a QWED attestation');
    }
    const jwk = keyFor(header.kid, jwks);

    // Decoded before the key is imported, so a malformed signature is
    // reported as such, not as an unusable key.
    const signature = base64UrlBytes(signatureSegment);
    const subtle = await subtleCrypto();
    let valid: boolean;
    try {
        const key = await subtle.importKey(
            'jwk',
            { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, ext: true },
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['verify'],
        );
        // JWS ES256 is the raw r || s pair, 64 bytes, as WebCrypto expects.
        valid = signature.length === 64 && await subtle.verify(
            { name: 'ECDSA', hash: 'SHA-256' },
            key,
            signature,
            new TextEncoder().encode(`${headerSegment}.${payloadSegment}`),
        );
    } catch {
        throw new AttestationError('JWKS key is unusable');
    }
    if (!valid) {
        throw new KeyMismatchError('attestation signature does not verify');
    }

    const claims = jsonSegment(payloadSegment);
    for (const name of ['iss', 'sub', 'iat', 'exp', 'jti']) {
        if (claims[name] === undefined) {
            throw new AttestationError('attestation signature or claims do not verify');
        }
    }
    if (claims.iss !== (options.issuer ?? DEFAULT_ISSUER)) {
        throw new AttestationError('attestation signature or claims do not verify');
    }
    const now = options.now ?? Math.floor(Date.now() / 1000);
    const leeway = options.leewaySeconds ?? 0;
    // A NaN now would make every time comparison false, so pass (CodeAnt).
    if (options.now !== undefined && (typeof options.now !== 'number' || !Number.isFinite(options.now))) {
        throw new AttestationError('now must be a finite number of seconds');
    }
    // A NaN or infinite leeway would make every time check pass.
    if (typeof leeway !== 'number' || !Number.isFinite(leeway) || leeway < 0) {
        throw new AttestationError('leewaySeconds must be a finite number of seconds, not negative');
    }
    if (options.at !== undefined) {
        // Not floored: `at` keeps its fraction, so the time it is compared
        // with must too (Gitar).
        checkTimesAt(claims, archiveTime(options.at), leeway, options.now ?? Date.now() / 1000);
    } else {
        // As RFC 7519 and PyJWT: expired once now reaches exp, and not valid
        // while now is before an nbf the token carries.
        if (typeof claims.exp !== 'number' || now >= claims.exp + leeway) {
            throw new AttestationError('attestation has expired');
        }
        if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || now + leeway < claims.nbf)) {
            throw new AttestationError('attestation is not yet valid (nbf)');
        }
    }

    const qwed = claims.qwed as
        {
            version?: unknown; verifier_version?: unknown; audience?: unknown; result?: { status?: unknown };
            proof_hash?: unknown; query_hash?: unknown;
        } | undefined;
    // A format this client does not know is refused (#736).
    if (!qwed || typeof qwed !== 'object' || typeof qwed.version !== 'string' || !TOKEN_VERSIONS.includes(qwed.version)) {
        throw new AttestationError('attestation is of a format this client does not know');
    }
    // A 1.1 token says which QWED version decided it (#734).
    if (qwed.version === SIGNS_VERIFIER_VERSION && !versionParts(qwed.verifier_version)) {
        throw new AttestationError('attestation does not say which QWED version decided it');
    }
    if (options.minVerifierVersion !== undefined) {
        requireVersionAtLeast(qwed.verifier_version, options.minVerifierVersion);
    }
    if (options.audience !== undefined) {
        requireAudience(qwed.audience, options.audience);
    }
    // An audience is text (#734). The Go and Rust SDKs cannot read any other
    // kind, and no server issues one: refused here too, asked for or not.
    if (qwed.audience !== undefined && qwed.audience !== null && typeof qwed.audience !== 'string') {
        throw new AttestationError('attestation names an audience that is not text');
    }
    if (qwed.result?.status !== 'VERIFIED') {
        throw new AttestationError('attestation does not attest a VERIFIED result');
    }
    if (qwed.proof_hash !== options.proofRef) {
        throw new AttestationError('attestation is for another answer (proof_ref differs)');
    }
    if (options.query !== undefined && qwed.query_hash !== await statementHash(options.query)) {
        throw new AttestationError('attestation is for another statement (query differs)');
    }
    // Given at all, even as undefined, it is checked (#514 review).
    if ('admission' in options) {
        checkAdmission(claims as unknown as AttestationClaims, options.admission);
    }
    return claims as unknown as AttestationClaims;
}

/**
 * Throw AttestationError unless the verified `claims` sign `admission`: the
 * answer's `admission` (#321), or undefined for an answer that carries none,
 * whose token must then sign none.
 */
export function checkAdmission(claims: AttestationClaims, admission: string | undefined): void {
    if (claims?.qwed?.admission !== admission) {
        throw new AttestationError('attestation is for another admission (admission differs)');
    }
}
