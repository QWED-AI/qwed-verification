/**
 * QWED TypeScript SDK Client
 * Version: 1.0.0
 */

import {
    Admission,
    QWEDClientOptions,
    VerificationRequest,
    VerificationResponse,
    VerificationStatus,
    VerificationType,
    BatchItemResult,
    BatchRequest,
    BatchResponse,
    AgentRegistration,
    AgentVerificationRequest,
    AgentVerificationResponse,
    AttestationClaims,
} from './types';
import {
    DEFAULT_ISSUER,
    JWKS_PATH,
    keyFetchRefusal,
    originOf,
    transportIsProtected,
    Jwks,
    KeyMismatchError,
    checkAdmission,
    requireAnswer,
    verifyAttestation,
} from './attestation';

// How long a fetched JWKS is reused, as the server's Cache-Control says.
const JWKS_MAX_AGE_MS = 300_000;
// The least time since the last fetch ended before another (counted from the
// end, so a fetch that is slow to fail is still shared for all of it, #513):
// after a token whose key it lacks (an unknown kid, or a signature that does
// not verify with the kid's key; a key rotation or a restart with a new
// ephemeral key is picked up within this, but a stream of made-up or forged
// tokens cannot turn each one into a request), and after a failed fetch,
// whose failure every caller gets meanwhile instead of a request each (#512).
const JWKS_MIN_REFRESH_MS = 30_000;

// ============================================================================
// Errors
// ============================================================================

/** Whether a pinned key can verify a token: an ES256 P-256 key with the kid a token names. */
function isUsablePin(key: unknown): boolean {
    if (!key || typeof key !== 'object') return false;
    const jwk = key as Record<string, unknown>;
    return jwk.kty === 'EC' && jwk.crv === 'P-256'
        && typeof jwk.x === 'string' && jwk.x !== '' && typeof jwk.y === 'string' && jwk.y !== ''
        && typeof jwk.kid === 'string' && jwk.kid !== ''
        && (jwk.alg === undefined || jwk.alg === 'ES256');
}

export class QWEDError extends Error {
    constructor(
        message: string,
        public code: string,
        public statusCode?: number,
        public details?: Record<string, unknown>
    ) {
        super(message);
        this.name = 'QWEDError';
    }
}

export class QWEDAuthError extends QWEDError {
    constructor(message: string) {
        super(message, 'QWED-AUTH-001', 401);
        this.name = 'QWEDAuthError';
    }
}

export class QWEDRateLimitError extends QWEDError {
    constructor(message: string, public retryAfter?: number) {
        super(message, 'QWED-AUTH-004', 429);
        this.name = 'QWEDRateLimitError';
    }
}

/**
 * `baseUrl` would carry the API key, and every query, in clear text to
 * another machine: plain http to a host that is not this one (#829). Thrown
 * when the client is made, before any request. Use https, or pass
 * `allowInsecureHttp: true` where the network between is trusted.
 */
export class InsecureTransportError extends QWEDError {
    constructor(message: string) {
        super(message, 'QWED-TRANSPORT-001');
        this.name = 'InsecureTransportError';
    }
}

/** The statuses fetch follows as a redirect (Fetch standard, "redirect status"). */
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
/** Statuses whose HTTP response carries no body (Fetch spec, "null body status"). */
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

function isNodeRuntime(): boolean {
    return typeof process !== 'undefined' && Boolean(process.versions?.node);
}

/** The most bytes the direct local path reads from a response, before and after decoding. */
export const MAX_DIRECT_RESPONSE_BYTES = 64 * 1024 * 1024;
/** The most content codings the direct local path undoes on one response. */
const MAX_CONTENT_CODINGS = 5;

/**
 * On Node, plain http:// requests to this machine always bypass `fetch`,
 * whatever `globalThis.fetch` is: with env proxy settings
 * (`NODE_USE_ENV_PROXY=1` or `--use-env-proxy`, even if removed after
 * startup) Node's `fetch` sends the API key, the query and the JWKS fetch to
 * `HTTP_PROXY`, and so does a wrapper an application puts around it (#856).
 */
function shouldBypassProxy(url: string): boolean {
    if (!isNodeRuntime() || !transportIsProtected(url, false)) {
        return false;
    }
    return new URL(url).protocol === 'http:';
}

type Transport = (url: string, init: RequestInit) => Promise<Response>;

let localTransport: Transport = directLocalFetch;

/**
 * For tests only: replace what sends plain http to this machine, or restore
 * `directLocalFetch` when called without one. Not re-exported by index.ts.
 */
export function setLocalTransportForTests(transport?: Transport): void {
    localTransport = transport ?? directLocalFetch;
}

function tooLarge(): TypeError {
    return new TypeError(`response body is larger than ${MAX_DIRECT_RESPONSE_BYTES} bytes`);
}

function inflateWith(
    decode: (input: Uint8Array, options: { maxOutputLength: number }, done: (error: Error | null, output: Uint8Array) => void) => void,
    input: Uint8Array,
): Promise<Uint8Array> {
    return new Promise((resolve, reject) => {
        decode(input, { maxOutputLength: MAX_DIRECT_RESPONSE_BYTES }, (error, output) => {
            if (error) {
                reject((error as NodeJS.ErrnoException).code === 'ERR_BUFFER_TOO_LARGE' ? tooLarge() : error);
            } else {
                resolve(output);
            }
        });
    });
}

async function decodeResponseBody(
    body: Uint8Array,
    responseHeaders: Headers,
): Promise<Uint8Array> {
    const rawEncoding = responseHeaders.get('content-encoding');
    if (!rawEncoding || body.byteLength === 0) {
        return body;
    }
    const encodings = rawEncoding
        .split(',')
        .map((part) => part.trim().toLowerCase())
        .filter((part) => part !== '' && part !== 'identity');
    if (encodings.length === 0) {
        return body;
    }
    if (encodings.length > MAX_CONTENT_CODINGS) {
        throw new TypeError(`more than ${MAX_CONTENT_CODINGS} content codings`);
    }
    // Keep the specifier non-literal so browser bundlers do not try to resolve node:zlib.
    const nodeZlibModule = 'node:zlib';
    const zlib = await import(nodeZlibModule) as typeof import('node:zlib');
    let decoded: Uint8Array = body;
    // Asynchronous and bounded, so a small compressed body cannot block the
    // event loop or expand without limit.
    for (const encoding of encodings.reverse()) {
        if (encoding === 'gzip' || encoding === 'x-gzip') {
            decoded = await inflateWith(zlib.gunzip, decoded);
        } else if (encoding === 'deflate') {
            decoded = await inflateWith(zlib.inflate, decoded);
        } else if (encoding === 'br') {
            decoded = await inflateWith(zlib.brotliDecompress, decoded);
        } else {
            throw new TypeError(`unsupported content-encoding: ${encoding}`);
        }
    }
    responseHeaders.delete('content-encoding');
    responseHeaders.delete('content-length');
    return decoded;
}

/**
 * Send a plain http:// request to this machine directly via `node:http` with
 * an explicit no-proxy Agent, so NODE_USE_ENV_PROXY / --use-env-proxy cannot
 * send the API key, query, or JWKS fetch to HTTP_PROXY (#856).
 *
 * Exported from client.ts for unit tests; not re-exported by index.ts.
 */
export async function directLocalFetch(url: string, init: RequestInit): Promise<Response> {
    const target = new URL(url);
    if (target.username || target.password) {
        throw new TypeError('Request cannot be constructed from a URL that includes credentials');
    }
    if (init.body !== undefined && init.body !== null && typeof init.body !== 'string') {
        throw new TypeError('directLocalFetch only supports string request bodies');
    }
    // Keep the specifier non-literal so browser bundlers do not try to resolve node:http.
    const nodeHttpModule = 'node:http';
    const nodeHttp = await import(nodeHttpModule) as typeof import('node:http');
    const headers: Record<string, string> = {};
    if (init.headers) {
        new Headers(init.headers).forEach((value, key) => {
            headers[key] = value;
        });
    }
    const payload = typeof init.body === 'string' ? new TextEncoder().encode(init.body) : undefined;
    if (payload !== undefined && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-length')) {
        headers['content-length'] = String(payload.byteLength);
    }

    const signal = init.signal ?? undefined;
    return new Promise<Response>((resolvePromise, rejectPromise) => {
        // Settles once. The signal is watched until then, decoding included,
        // so an answer cannot arrive after the caller's timeout.
        let settled = false;
        // Set once the request exists: a refused request closes its socket
        // itself, whatever Node does with the signal.
        let destroyRequest = (): void => undefined;
        function reject(error: unknown): void {
            if (settled) return;
            settled = true;
            signal?.removeEventListener('abort', onAbort);
            destroyRequest();
            rejectPromise(error);
        }
        function onAbort(): void {
            reject(new DOMException('This operation was aborted', 'AbortError'));
        }
        // `new Response` throws on a status outside 200-599 or a bad status
        // text, which a local server can send.
        function resolve(make: () => Response): void {
            if (settled) return;
            let response: Response;
            try {
                response = make();
            } catch (error) {
                reject(error);
                return;
            }
            settled = true;
            signal?.removeEventListener('abort', onAbort);
            resolvePromise(response);
        }
        if (signal?.aborted) {
            onAbort();
            return;
        }
        signal?.addEventListener('abort', onAbort, { once: true });
        // Explicit agent with empty proxyEnv bypasses NODE_USE_ENV_PROXY on Node 24+ as well as globalAgent.
        const agent = new nodeHttp.Agent({ keepAlive: false, proxyEnv: {} });
        const req = nodeHttp.request(
            target,
            {
                method: init.method ?? 'GET',
                headers,
                signal,
                agent,
            },
            (res) => {
                // Attach error handler before inspecting status or destroying the stream.
                res.on('error', reject);
                const status = res.statusCode ?? 500;
                const responseHeaders = new Headers();
                try {
                    for (const [key, value] of Object.entries(res.headers)) {
                        if (value === undefined) continue;
                        if (Array.isArray(value)) {
                            for (const item of value) responseHeaders.append(key, item);
                        } else {
                            responseHeaders.append(key, value);
                        }
                    }
                } catch (error) {
                    res.destroy();
                    reject(error);
                    return;
                }
                if (REDIRECT_STATUSES.has(status)) {
                    if (init.redirect === 'error') {
                        res.destroy();
                        reject(new TypeError('unexpected redirect'));
                        return;
                    }
                    if (init.redirect === 'manual') {
                        res.destroy();
                        resolve(() => new Response(null, {
                            status,
                            statusText: res.statusMessage ?? '',
                            headers: responseHeaders,
                        }));
                        return;
                    }
                }
                const chunks: Uint8Array[] = [];
                let total = 0;
                res.on('data', (chunk: Uint8Array | string) => {
                    if (settled) return;
                    const bytes = typeof chunk === 'string' ? new TextEncoder().encode(chunk) : chunk;
                    total += bytes.byteLength;
                    if (total > MAX_DIRECT_RESPONSE_BYTES) {
                        res.destroy();
                        reject(tooLarge());
                        return;
                    }
                    chunks.push(bytes);
                });
                res.on('end', () => {
                    if (settled) return;
                    if (NULL_BODY_STATUSES.has(status)) {
                        resolve(() => new Response(null, {
                            status,
                            statusText: res.statusMessage ?? '',
                            headers: responseHeaders,
                        }));
                        return;
                    }
                    const rawBody = new Uint8Array(total);
                    let offset = 0;
                    for (const chunk of chunks) {
                        rawBody.set(chunk, offset);
                        offset += chunk.byteLength;
                    }
                    decodeResponseBody(rawBody, responseHeaders).then(
                        (body) => resolve(() => new Response(body, {
                            status,
                            statusText: res.statusMessage ?? '',
                            headers: responseHeaders,
                        })),
                        reject,
                    );
                });
            },
        );
        destroyRequest = () => {
            req.destroy();
        };
        req.on('upgrade', (_res, socket) => {
            socket.destroy();
            reject(new TypeError('unexpected 101 Switching Protocols response'));
        });
        req.on('error', reject);
        if (payload !== undefined) {
            req.write(payload);
        }
        req.end();
    });
}

function sendRequest(url: string, init: RequestInit): Promise<Response> {
    return shouldBypassProxy(url) ? localTransport(url, init) : fetch(url, init);
}

/**
 * `baseUrl` written out in full (`URL.href`), the URL to send; throw unless
 * what the client sends to it is protected on the way (#829). A URL that a
 * browser's fetch can read against the page (`https:host`, `/path`) is
 * refused, and the URL checked is the one sent.
 */
function protectedHref(baseUrl: string, allowInsecureHttp: unknown): string {
    if (allowInsecureHttp !== undefined && typeof allowInsecureHttp !== 'boolean') {
        // A truthy "false" must not turn the check off.
        throw new TypeError(`allowInsecureHttp must be true or false, not ${typeof allowInsecureHttp}`);
    }
    if (transportIsProtected(baseUrl, allowInsecureHttp === true)) {
        return new URL(baseUrl).href;
    }
    const origin = originOf(baseUrl);
    if (!transportIsProtected(baseUrl, true) || origin === undefined) {
        // Not plain http either: the opt-in would not help, so it is not named.
        throw new InsecureTransportError(
            'baseUrl must be an https:// URL, or http:// to this machine, written in full with // and a host; '
            + 'got one that is not',
        );
    }
    throw new InsecureTransportError(
        `baseUrl ${JSON.stringify(origin)} would send the API key and every query in clear text: `
        + 'plain http is used only to this machine (localhost, a loopback address). Use https, or '
        + 'pass allowInsecureHttp: true if the network to the server is trusted',
    );
}

// ============================================================================
// Client Implementation
// ============================================================================

export class QWEDClient {
    private baseUrl: string;
    private apiKey: string;
    private timeout: number;
    private headers: Record<string, string>;
    private jwks?: Jwks;
    private jwksFetchedAt = 0;
    private jwksAttemptedAt = 0;
    private jwksError?: unknown;
    private jwksFetch?: Promise<Jwks>;
    /** Keys the caller pinned (#735): used in place of fetched ones, always. */
    private pinnedJwks?: Jwks;
    /** The caller's word that plain http to the server is safe (#829). */
    private allowInsecureHttp: boolean;

    constructor(options: QWEDClientOptions) {
        if (options.jwks !== undefined) {
            const keys: unknown = options.jwks?.keys;
            if (!Array.isArray(keys) || !keys.some(isUsablePin)) {
                // A client pinned to no key that can verify a token would
                // refuse every one: better said when it is made.
                throw new QWEDError('The pinned jwks holds no usable ES256 P-256 key', 'QWED-ATTEST-003');
            }
            // A copy: changing the caller's object does not change the keys trusted.
            this.pinnedJwks = JSON.parse(JSON.stringify(options.jwks)) as Jwks;
        }
        this.apiKey = options.apiKey;
        this.baseUrl = (options.baseUrl || 'http://localhost:8000').trim().replace(/\/$/, '');
        // The URL every request is made from (#829): checked as it is kept,
        // before any request, and each request's URL again (request()).
        protectedHref(this.baseUrl, options.allowInsecureHttp);
        this.allowInsecureHttp = options.allowInsecureHttp === true;
        this.timeout = options.timeout || 30000;
        this.headers = {
            'Content-Type': 'application/json',
            'X-API-Key': this.apiKey,
            ...options.headers,
        };
    }

    // --------------------------------------------------------------------------
    // Attestations (#319)
    // --------------------------------------------------------------------------

    /**
     * The server's attestation keys (`GET /.well-known/jwks.json`, public),
     * reused for five minutes as the server's Cache-Control says. If they
     * cannot be fetched, that failure is thrown again for 30 seconds,
     * without a request, unless `refresh`.
     */
    async getJwks(refresh = false): Promise<Jwks> {
        // Pinned keys are the keys: never fetched, refresh or not (#735).
        if (this.pinnedJwks) {
            // A copy: what the caller does with it does not change the pins.
            return JSON.parse(JSON.stringify(this.pinnedJwks)) as Jwks;
        }
        const stale = Date.now() - this.jwksFetchedAt > JWKS_MAX_AGE_MS;
        if (this.jwks && !refresh && !stale) {
            return this.jwks;
        }
        // Callers that need keys while a fetch is in flight share it, a
        // refresh included: it began after the keys they found wanting.
        if (this.jwksFetch) {
            return this.jwksFetch;
        }
        // After a failed fetch its failure, for JWKS_MIN_REFRESH_MS. Keys
        // past their age are not used instead: a key the server has since
        // withdrawn would still verify.
        if (!refresh && this.jwksError !== undefined && Date.now() - this.jwksAttemptedAt < JWKS_MIN_REFRESH_MS) {
            throw this.jwksError;
        }
        const fetching = this.fetchJwks();
        const done = () => {
            if (this.jwksFetch === fetching) this.jwksFetch = undefined;
        };
        this.jwksFetch = fetching;
        fetching.then(done, done);
        return fetching;
    }

    private async fetchJwks(): Promise<Jwks> {
        // Not over plain http from another machine (#735): no request is
        // made, and no option turns this off. Such a client must pin its keys (jwks).
        const jwksUrl = `${this.baseUrl}${JWKS_PATH}`;
        const refusal = keyFetchRefusal(jwksUrl);
        if (refusal !== undefined) {
            throw new QWEDError(refusal, 'QWED-ATTEST-002');
        }
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), this.timeout);
        try {
            // No redirects: one from an allowed server could lead to plain
            // http on another machine.
            // The URL checked, written out in full, as request() sends it.
            const response = await sendRequest(new URL(jwksUrl).href, { signal: controller.signal, redirect: 'error' });
            if (!response.ok) {
                throw new QWEDError('Attestation keys unavailable', 'QWED-ATTEST-001', response.status);
            }
            const jwks = await response.json() as Jwks;
            this.jwks = jwks;
            this.jwksError = undefined;
            this.jwksFetchedAt = this.jwksAttemptedAt = Date.now();
            return jwks;
        } catch (error) {
            // As request() does: a QWEDError whatever failed (a network
            // error, a timeout, a body that is not JSON), as Python's
            // KeysUnavailableError is.
            const wrapped = error instanceof QWEDError
                ? error
                : error instanceof Error && error.name === 'AbortError'
                    ? new QWEDError('Attestation keys unavailable: request timeout', 'QWED-SYS-TIMEOUT', 504)
                    : new QWEDError(
                        `Attestation keys unavailable: ${error instanceof Error ? error.message : 'unknown error'}`,
                        'QWED-ATTEST-001',
                    );
            this.jwksError = wrapped;
            this.jwksAttemptedAt = Date.now();
            throw wrapped;
        } finally {
            clearTimeout(timeoutId);
        }
    }

    /**
     * Verify an answer's attestation against this server's keys and return
     * its claims; throws AttestationError if it does not verify or is not
     * this answer's: its `proof_ref`, and the `admission` it carries, which
     * the token must sign (none if it carries none, #321). `query`, when
     * given, must be the statement the verdict
     * covers. `options.at` checks the token as it stood at that time (#578);
     * see `verifyAttestation`. To verify against keys you pinned, call
     * `verifyAttestation` with your JWKS.
     */
    async verifyAttestation(
        result: Pick<VerificationResponse, 'attestation' | 'proof_ref' | 'admission'>,
        query?: string,
        options: {
            issuer?: string; leewaySeconds?: number; minVerifierVersion?: string; audience?: string; at?: number | Date;
        } = {},
    ): Promise<AttestationClaims> {
        // A missing token or proof_ref is an AttestationError, not a network
        // error from the key fetch.
        requireAnswer(result?.attestation, result?.proof_ref);
        const verify = async (jwks: Jwks) => verifyAttestation(result.attestation as string, jwks, {
            proofRef: result.proof_ref as string,
            query,
            issuer: options.issuer ?? DEFAULT_ISSUER,
            leewaySeconds: options.leewaySeconds,
            minVerifierVersion: options.minVerifierVersion,
            ...(options.audience !== undefined ? { audience: options.audience } : {}),
            ...(options.at !== undefined ? { at: options.at } : {}),
        });
        const jwks = await this.getJwks();
        let claims: AttestationClaims;
        try {
            claims = await verify(jwks);
        } catch (error) {
            if (!(error instanceof KeyMismatchError)) throw error;
            // The key may have rotated, or the server restarted with a new
            // key under the same kid, since the JWKS was cached: try the
            // keys once more (see jwksAfterMismatch).
            const newer = await this.jwksAfterMismatch(jwks);
            if (!newer) throw error;
            claims = await verify(newer);
        }
        // The token signs the server's admission where the route decides one
        // (#321): the answer's admission must be that one.
        checkAdmission(claims, result.admission);
        return claims;
    }

    /**
     * Keys to try once more after none in `used` verified a token: those
     * another caller fetched, or is fetching, meanwhile; else a fresh fetch
     * if the last one ended at least JWKS_MIN_REFRESH_MS ago. Within that,
     * the last fetch's failure if it failed (not a missing key, #513), else
     * none.
     */
    private async jwksAfterMismatch(used: Jwks): Promise<Jwks | undefined> {
        // With pinned keys there are no others to try.
        if (this.pinnedJwks) return undefined;
        if (this.jwksFetch) return this.jwksFetch;
        if (this.jwks && this.jwks !== used) return this.jwks;
        if (Date.now() - this.jwksAttemptedAt < JWKS_MIN_REFRESH_MS) {
            if (this.jwksError !== undefined) throw this.jwksError;
            return undefined;
        }
        return this.getJwks(true);
    }

    // --------------------------------------------------------------------------
    // HTTP Methods
    // --------------------------------------------------------------------------

    private formatAgentId(agentId: number): string {
        if (!Number.isInteger(agentId)) {
            throw new QWEDError(
                'Agent ID must be an integer',
                'QWED-AGENT-ID-001',
                400
            );
        }

        return encodeURIComponent(String(agentId));
    }

    private async request<T>(
        method: string,
        endpoint: string,
        body?: unknown,
        extraHeaders?: Record<string, string>
    ): Promise<T> {
        // The URL asked, checked, and sent as the absolute URL checked
        // (#829): the API key goes nowhere that was not checked, even if
        // baseUrl was changed after the client was made (JavaScript does not
        // keep it private).
        const url = protectedHref(`${this.baseUrl}${endpoint}`, this.allowInsecureHttp);

        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), this.timeout);

        try {
            const response = await sendRequest(url, {
                method,
                headers: {
                    ...this.headers,
                    ...extraHeaders,
                },
                body: body ? JSON.stringify(body) : undefined,
                signal: controller.signal,
                // No redirects (#829): fetch would send the API key, and a
                // POST body, on to wherever one points, plain http to
                // another machine included. 'manual' hands back the redirect
                // itself, so the error below can say what happened. The
                // Python SDK does not follow them either.
                redirect: 'manual',
            });

            clearTimeout(timeoutId);

            // A redirect is answered here, not followed: one of the statuses
            // fetch follows, or in a browser an opaque redirect (status 0).
            // Nothing was sent on. Its body is let go, so the connection is
            // not held. Any other 3xx is not a redirect: it is an error below.
            if (response.type === 'opaqueredirect' || REDIRECT_STATUSES.has(response.status)) {
                await response.body?.cancel().catch(() => undefined);
                throw new QWEDError(
                    'the server answered with a redirect, which the client does not follow: '
                    + 'the API key would go wherever it points. Set baseUrl to the server itself',
                    'QWED-TRANSPORT-002',
                    response.status || undefined,
                );
            }

            if (!response.ok) {
                const errorData = await response.json().catch(() => ({})) as {
                    message?: string;
                    error?: {
                        message?: string;
                        code?: string;
                        details?: Record<string, unknown>;
                    };
                };

                if (response.status === 401) {
                    throw new QWEDAuthError(errorData.message || 'Invalid API key');
                }

                if (response.status === 429) {
                    const retryAfter = response.headers.get('Retry-After');
                    throw new QWEDRateLimitError(
                        errorData.message || 'Rate limit exceeded',
                        retryAfter ? parseInt(retryAfter) : undefined
                    );
                }

                throw new QWEDError(
                    errorData.error?.message || `HTTP ${response.status}`,
                    errorData.error?.code || `HTTP-${response.status}`,
                    response.status,
                    errorData.error?.details
                );
            }

            return response.json() as Promise<T>;
        } catch (error) {
            clearTimeout(timeoutId);

            if (error instanceof QWEDError) throw error;

            if (error instanceof Error && error.name === 'AbortError') {
                throw new QWEDError('Request timeout', 'QWED-SYS-TIMEOUT', 504);
            }

            throw new QWEDError(
                error instanceof Error ? error.message : 'Unknown error',
                'QWED-SYS-001'
            );
        }
    }

    // --------------------------------------------------------------------------
    // Health Check
    // --------------------------------------------------------------------------

    async health(): Promise<{ status: string; version?: string }> {
        return this.request('GET', '/health');
    }

    // --------------------------------------------------------------------------
    // Verification Methods
    // --------------------------------------------------------------------------

    async verify(
        query: string,
        options?: {
            type?: VerificationType;
            includeAttestation?: boolean;
            timeout?: number;
        }
    ): Promise<VerificationResponse> {
        const request: VerificationRequest = {
            query,
            type: options?.type || VerificationType.NaturalLanguage,
            options: {
                include_attestation: options?.includeAttestation,
                timeout_ms: options?.timeout,
            },
        };

        return parseVerificationResponse(
            await this.request<unknown>('POST', '/verify/natural_language', request)
        );
    }

    async verifyMath(
        expression: string,
        options?: { precision?: number }
    ): Promise<VerificationResponse> {
        return parseVerificationResponse(await this.request<unknown>('POST', '/verify/math', {
            expression,
            params: { precision: options?.precision },
        }));
    }

    async verifyLogic(
        query: string,
        options?: { format?: 'natural' | 'dsl' }
    ): Promise<VerificationResponse> {
        return parseVerificationResponse(await this.request<unknown>('POST', '/verify/logic', {
            query,
            params: { format: options?.format || 'dsl' },
        }));
    }

    async verifyCode(
        code: string,
        options?: { language?: string }
    ): Promise<VerificationResponse> {
        return parseVerificationResponse(await this.request<unknown>('POST', '/verify/code', {
            code,
            language: options?.language || 'python',
        }));
    }

    async verifyFact(
        claim: string,
        context: string
    ): Promise<VerificationResponse> {
        return parseVerificationResponse(
            await this.request<unknown>('POST', '/verify/fact', { claim, context })
        );
    }

    async verifySQL(
        query: string,
        schema: string,
        options?: { dialect?: string }
    ): Promise<VerificationResponse> {
        return parseVerificationResponse(await this.request<unknown>('POST', '/verify/sql', {
            query,
            schema_ddl: schema,
            // The verdict holds for this dialect only (#556). Only a dialect
            // that is not given is PostgreSQL: an empty one is sent as it
            // is, and the server refuses it.
            dialect: options?.dialect ?? 'postgres',
        }));
    }

    async verifyProcess(
        reasoningTrace: string,
        options?: { mode?: 'irac' | 'milestones'; keyMilestones?: string[] }
    ): Promise<VerificationResponse> {
        return parseVerificationResponse(await this.request<unknown>('POST', '/verify/process', {
            trace: reasoningTrace,
            mode: options?.mode || 'irac',
            milestones: options?.keyMilestones,
        }));
    }

    async verifyRAG(
        targetDocumentId: string,
        retrievedChunks: Record<string, unknown>[],
        options?: { maxDrmRate?: string }
    ): Promise<VerificationResponse> {
        return parseVerificationResponse(await this.request<unknown>('POST', '/verify/rag', {
            target_document_id: targetDocumentId,
            chunks: retrievedChunks,
            max_drm_rate: options?.maxDrmRate,
        }));
    }

    async verifyAgent(
        agentId: number,
        agentToken: string,
        query: string,
        options?: {
            provider?: string;
            toolSchema?: Record<string, unknown>;
        }
    ): Promise<AgentVerificationResponse> {
        // Security checks are enforced server-side and cannot be disabled by clients.
        const payload: Record<string, unknown> = {
            query: query,
        };
        if (options?.provider) payload.provider = options.provider;
        if (options?.toolSchema) {
            payload.tool_schema = options.toolSchema;
        }

        return this.request(
            'POST',
            `/agents/${this.formatAgentId(agentId)}/verify`,
            payload,
            { 'X-Agent-Token': agentToken }
        );
    }

    // --------------------------------------------------------------------------
    // Batch Operations
    // --------------------------------------------------------------------------

    async verifyBatch(
        items: Array<{
            query: string;
            type?: VerificationType;
        }>,
        options?: { maxParallel?: number; failFast?: boolean }
    ): Promise<BatchResponse> {
        const request: BatchRequest = {
            batch: true,
            items: items.map(item => ({
                query: item.query,
                type: item.type || VerificationType.NaturalLanguage,
            })),
            options: {
                max_parallel: options?.maxParallel,
                fail_fast: options?.failFast,
            },
        };

        return parseBatchResponse(await this.request<unknown>('POST', '/verify/batch', request));
    }

    // --------------------------------------------------------------------------
    // Agent Methods
    // --------------------------------------------------------------------------

    async registerAgent(
        registration: AgentRegistration
    ): Promise<{ agent_id: number; agent_token: string; status: string }> {
        return this.request('POST', '/agents/register', registration);
    }

    async verifyAgentAction(
        request: AgentVerificationRequest
    ): Promise<AgentVerificationResponse> {
        const query = request.query ?? request.action?.query;
        if (!query) {
            throw new QWEDError(
                'Agent verification requires a query payload',
                'QWED-AGENT-VERIFY-001',
                400
            );
        }

        const payload: Record<string, unknown> = { query };
        if (request.provider) {
            payload.provider = request.provider;
        }
        if (request.tool_schema) {
            payload.tool_schema = request.tool_schema;
        }

        return this.request(
            'POST',
            `/agents/${this.formatAgentId(request.agent_id)}/verify`,
            payload,
            { 'X-Agent-Token': request.agent_token }
        );
    }

    async getAgentBudget(
        agentId: number,
        agentToken: string
    ): Promise<{
        cost: { current_daily_usd: number; max_daily_usd: number };
        requests: { current_hour: number; max_per_hour: number };
    }> {
        const originalKey = this.headers['X-API-Key'];
        this.headers['X-API-Key'] = agentToken;

        try {
            return await this.request('GET', `/agents/${this.formatAgentId(agentId)}/budget`);
        } finally {
            this.headers['X-API-Key'] = originalKey;
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

const KNOWN_STATUSES: ReadonlySet<unknown> = new Set([
    VerificationStatus.Verified,
    VerificationStatus.Unverifiable,
    VerificationStatus.Blocked,
]);

const KNOWN_ADMISSIONS: ReadonlySet<unknown> = new Set([Admission.Admit, Admission.Blocked]);

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * True only when the server admitted the result: `admission` is ADMIT,
 * `status` is VERIFIED and `proof_ref` is a non-empty string. Anything else,
 * including a missing or unknown admission, is not admitted.
 *
 * VERIFIED alone is not a pass: a claim proven false (`2 + 2 = 5`) or code
 * proven unsafe is VERIFIED with admission BLOCKED.
 */
export function isAdmitted(response: VerificationResponse | null | undefined): boolean {
    return (
        response?.admission === Admission.Admit &&
        response.status === VerificationStatus.Verified &&
        typeof response.proof_ref === 'string' &&
        response.proof_ref.length > 0
    );
}

/**
 * Reads a verification answer from a parsed JSON body. `status` and
 * `admission` keep only the values the server sends; any other status,
 * including a missing one, becomes `Unknown`, any other admission becomes
 * `Unknown`, and a null admission is left out. Neither is ever admitted.
 * The server's status text is kept in `rawStatus`. Every other field is
 * kept as sent; numbers are JavaScript numbers, so an integer above 2^53 or
 * a long decimal is rounded by `JSON.parse` before it gets here.
 *
 * The result has a non-enumerable `toJSON`, so `JSON.stringify` writes no
 * `rawStatus` key and, where `status` is `Unknown`, writes the server's text
 * as `status`. Parsing that JSON again gives the same `status` and
 * `rawStatus`, so a cached or logged response keeps the server's status. A
 * known status is written as it is, including one changed locally.
 *
 * The client calls this for `verify`, `verifyMath`, `verifyLogic`,
 * `verifyCode`, `verifyFact`, `verifySQL`, `verifyProcess` and `verifyRAG`;
 * `verifyAgent` and `verifyAgentAction` return the agent endpoint's own
 * shape and are not parsed.
 */
export function parseVerificationResponse(body: unknown): VerificationResponse {
    if (!isRecord(body)) {
        throw new QWEDError('Response is not a verification result', 'QWED-SDK-PARSE-001');
    }

    const response: VerificationResponse = {
        ...body,
        status: KNOWN_STATUSES.has(body.status)
            ? (body.status as VerificationStatus)
            : VerificationStatus.Unknown,
    };
    // The server's own text, even where status is Unknown; never trusted
    // from a rawStatus key in the body.
    if (typeof body.status === 'string') {
        response.rawStatus = body.status;
    } else {
        delete response.rawStatus;
    }
    if (body.admission === undefined || body.admission === null) {
        delete response.admission;
    } else {
        response.admission = KNOWN_ADMISSIONS.has(body.admission)
            ? (body.admission as Admission)
            : Admission.Unknown;
    }
    // A token is a non-empty string or nothing (#319).
    if (typeof body.attestation !== 'string' || body.attestation.length === 0) {
        delete response.attestation;
    }
    response.verified = isAdmitted(response);
    Object.defineProperty(response, 'toJSON', {
        value: serialiseAsSent,
        enumerable: false,
        configurable: true,
        writable: true,
    });
    return response;
}

/**
 * `toJSON` for a parsed response: every enumerable field and no `rawStatus`
 * key. `status` is the response's own status, except that an `Unknown`
 * status is written as the server's text (`rawStatus`) when that text is one
 * this SDK does not know, such as `SAT`, so it survives a round trip.
 *
 * Invariant: the status written is either the current `status`, or server
 * text the SDK does not know, which always parses back to `Unknown`. So
 * serialising never raises a status: a response changed locally (VERIFIED
 * to BLOCKED, or to `Unknown` to quarantine it) is written as changed. Go's
 * `MarshalJSON` follows the same rule.
 */
function serialiseAsSent(this: VerificationResponse): Record<string, unknown> {
    const { rawStatus, ...fields } = this;
    const keepRawStatus =
        fields.status === VerificationStatus.Unknown &&
        typeof rawStatus === 'string' &&
        rawStatus.length > 0 &&
        !KNOWN_STATUSES.has(rawStatus) &&
        rawStatus !== VerificationStatus.Unknown;
    return { ...fields, status: keepRawStatus ? rawStatus : fields.status };
}

/**
 * Reads a batch job from a parsed JSON body; each item's `result` goes
 * through {@link parseVerificationResponse}.
 */
export function parseBatchResponse(body: unknown): BatchResponse {
    if (!isRecord(body) || !Array.isArray(body.items)) {
        throw new QWEDError('Response is not a batch job', 'QWED-SDK-PARSE-002');
    }

    const items = body.items.map((item: unknown): BatchItemResult => {
        if (!isRecord(item)) {
            throw new QWEDError('Batch item is not an object', 'QWED-SDK-PARSE-002');
        }
        const result = item.result === undefined || item.result === null
            ? item.result
            : parseVerificationResponse(item.result);
        return {
            ...(item as unknown as BatchItemResult),
            result,
            verified: isAdmitted(result),
        };
    });

    return { ...(body as unknown as BatchResponse), items };
}

/**
 * Returns `isAdmitted(response)`.
 * @deprecated Use {@link isAdmitted}. VERIFIED alone is not a pass, and a
 * `verified` field in a response is not an admission decision.
 */
export function isVerified(response: VerificationResponse): boolean {
    return isAdmitted(response);
}

/**
 * The response's `error` field: a string on endpoints such as
 * `/verify/logic`, or the `message` of an error object.
 */
export function getErrorMessage(response: VerificationResponse): string | null {
    const error = response.error;
    if (typeof error === 'string') {
        return error || null;
    }
    if (isRecord(error) && typeof error.message === 'string') {
        return error.message || null;
    }
    return null;
}

export function parseAttestation(jwt: string): {
    header: Record<string, unknown>;
    payload: Record<string, unknown>;
    signature: string;
} | null {
    try {
        const [headerB64, payloadB64, signature] = jwt.split('.');
        return {
            header: JSON.parse(atob(headerB64)),
            payload: JSON.parse(atob(payloadB64)),
            signature,
        };
    } catch {
        return null;
    }
}

