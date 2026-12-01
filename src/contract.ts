/**
 * EUDIPLO attribute provider API: the request EUDIPLO sends and the answers
 * it accepts. Mirrors https://docs.eudiplo.dev/reference/attribute-provider-api
 */
import { z } from "zod";

export const PresentedCredentialSchema = z.object({
    id: z.string(),
    values: z.array(z.record(z.string(), z.unknown())),
});

export const IdentitySchema = z.object({
    iss: z.string(),
    sub: z.string(),
    token_claims: z.record(z.string(), z.unknown()),
});

export const AttributeRequestSchema = z.object({
    session: z.string().min(1),
    reference: z.string().optional(),
    credential_configuration_id: z.string().min(1),
    identity: IdentitySchema,
    credentials: z.array(PresentedCredentialSchema).optional(),
});

export type AttributeRequest = z.infer<typeof AttributeRequestSchema>;

/** Claims answer: the claims under the requested credential configuration ID. */
export type ClaimsResponse = Record<string, Record<string, unknown>>;

/** Deferred answer: EUDIPLO answers the wallet with a transaction ID. */
export interface DeferredResponse {
    deferred: true;
    interval?: number;
}
