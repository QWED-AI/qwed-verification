// Compiled against the built package (dist/index.d.ts, through package.json's
// "types"), as a project that installs @qwed-ai/sdk would compile it. Run
// after `npm run build` with `npm run typecheck:consumer`.
import {
    QWEDClient,
    QWEDError,
    canonicalJson,
    computeProofRef,
    isAdmitted,
    verifyAttestation,
    type VerificationResponse,
    type VerifyAttestationOptions,
} from '@qwed-ai/sdk';

export async function admitted(apiKey: string, expression: string): Promise<boolean> {
    const client = new QWEDClient({ apiKey, baseUrl: 'https://qwed.example' });
    try {
        const result: VerificationResponse = await client.verifyMath(expression);
        return isAdmitted(result);
    } catch (error) {
        if (error instanceof QWEDError) {
            return false;
        }
        throw error;
    }
}

export const encode: (value: unknown) => string = canonicalJson;
export const proofRef: (evidence: unknown) => Promise<string> = computeProofRef;
export type AttestationOptions = VerifyAttestationOptions;
export { verifyAttestation };
