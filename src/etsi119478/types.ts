/**
 * Messages of the HTTP / OAuth Authentic Source Interface, ETSI TS 119 478
 * V1.1.1 clause 6.1 and Annex B (OpenAPI
 * 19478-authentic-source-interface-openapi.json). Field names as in the
 * OpenAPI; unknown fields are kept so evidence reflects the full answer.
 */
import { z } from "zod";

export const VerificationResult = {
    Match: "http://uri.etsi.org/19478/VerificationResult/Match",
    NoMatch: "http://uri.etsi.org/19478/VerificationResult/NoMatch",
    MatchWithVariation:
        "http://uri.etsi.org/19478/VerificationResult/MatchWithVariation",
    Unknown: "http://uri.etsi.org/19478/VerificationResult/Unknown",
} as const;

export type VerificationResultUri =
    (typeof VerificationResult)[keyof typeof VerificationResult];

const JsonObject = z.record(z.string(), z.unknown());

/** `provider` / `authenticSource`, 19478-dataservice-schema.json. */
export const ProviderSchema = z.looseObject({
    legalName: z.string(),
    identifiers: z
        .array(z.object({ identifier: z.string(), type: z.string() }))
        .optional(),
    // The OpenAPI names its member legislationIdentifier, the prose of
    // REQ-DIP-5.3.3-03-04-03-01 legislativeIdentifier; accept either.
    establishedByLaw: z.looseObject({}).optional(),
    currentAddress: z.string().optional(),
});

export type Provider = z.infer<typeof ProviderSchema>;

export interface Attribute {
    attributeIdentifier: string;
    attributeValue: Record<string, unknown>;
}

export interface VerifyRequest {
    attributes?: Attribute[];
}

export interface RetrieveRequest {
    attributeIdentifiers: { attributeIdentifier: string }[];
}

export const AttributeSchema = z.looseObject({
    attributeIdentifier: z.string(),
    attributeValue: JsonObject,
});

export const AttributeVerificationResultSchema = z.looseObject({
    attributeIdentifier: z.string(),
    attributeVerificationResult: z.enum([
        VerificationResult.Match,
        VerificationResult.NoMatch,
        VerificationResult.MatchWithVariation,
        VerificationResult.Unknown,
    ]),
    attributeValue: JsonObject.optional(),
});

export const VerifyResponseSchema = z.looseObject({
    attributeVerificationResults: z
        .array(AttributeVerificationResultSchema)
        .optional(),
    provider: ProviderSchema,
    authenticSource: ProviderSchema.optional(),
});

export type VerifyResponse = z.infer<typeof VerifyResponseSchema>;

export const RetrieveResponseSchema = z.looseObject({
    attributes: z.array(AttributeSchema).optional(),
    provider: ProviderSchema,
    authenticSource: ProviderSchema.optional(),
});

export type RetrieveResponse = z.infer<typeof RetrieveResponseSchema>;
