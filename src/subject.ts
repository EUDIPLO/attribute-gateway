/** Derive the key a source uses to look up the subject. */
import { getClaim } from "./claims.js";
import type { SubjectKey } from "./config.js";
import type { AttributeRequest } from "./contract.js";

export class SubjectUnavailableError extends Error {}

/**
 * Returns the subject's identifying values in a stable order. For
 * `credential`, the first presented credential with the given ID is used;
 * every listed claim must be present.
 */
export function subjectOf(
    key: SubjectKey,
    request: AttributeRequest,
): Record<string, string> {
    if (key.from === "identity.sub") {
        return { sub: request.identity.sub };
    }
    const presented = request.credentials?.find(
        (c) => c.id === key.credentialId,
    );
    const values = presented?.values[0];
    if (!values) {
        throw new SubjectUnavailableError(
            `no presented credential "${key.credentialId}"`,
        );
    }
    const subject: Record<string, string> = {};
    for (const path of key.claims) {
        const value = getClaim(values, path);
        if (typeof value !== "string" && typeof value !== "number") {
            throw new SubjectUnavailableError(
                `presented credential "${key.credentialId}" lacks ${path.join(".")}`,
            );
        }
        subject[path.join(".")] = String(value);
    }
    return subject;
}
