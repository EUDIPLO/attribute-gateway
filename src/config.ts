/**
 * Gateway configuration: the sources it may call and, per credential
 * configuration, which source may supply which claim.
 */
import { readFile } from "node:fs/promises";
import { z } from "zod";

/**
 * An attribute identifier: a URI (ETSI TS 119 478 REQ-ASIP-6.1.1.1-06-01),
 * for example a URN from the catalogue of attributes.
 */
export const AttributeIdentifierSchema = z.string().refine(
    (value) => {
        try {
            return /^[a-z][a-z0-9+.-]*:/i.test(value) && !!new URL(value);
        } catch {
            return false;
        }
    },
    { message: "must be a URI" },
);

/** A claim path as in EUDIPLO's credential configuration `fields[].path`. */
const ClaimPathSchema = z.array(z.string().min(1)).min(1);

/**
 * How a connector finds the subject: the `sub` of the wallet's authorization,
 * or claims of a credential the wallet presented (for example the PID).
 */
export const SubjectKeySchema = z.discriminatedUnion("from", [
    z.object({ from: z.literal("identity.sub") }),
    z.object({
        from: z.literal("credential"),
        credentialId: z.string().min(1),
        claims: z.array(ClaimPathSchema).min(1),
    }),
]);

export type SubjectKey = z.infer<typeof SubjectKeySchema>;

export const SourceSchema = z.object({
    connector: z.string().min(1),
    /** Not used by `etsi-119478`, where the person authorises instead. */
    subject: SubjectKeySchema.default({ from: "identity.sub" }),
    /** Connector-specific options, validated by the connector. */
    options: z.record(z.string(), z.unknown()).default({}),
});

export type SourceConfig = z.infer<typeof SourceSchema>;

export const ClaimRuleSchema = z.object({
    path: ClaimPathSchema,
    /** Source IDs permitted for this claim, tried in order. */
    sources: z.array(z.string().min(1)).min(1),
    /** Oldest acceptable value, measured from the source's retrieval time. */
    maxAgeSeconds: z.number().int().positive().optional(),
    /** What happens when no permitted source supplies a fresh value. */
    onMissing: z.enum(["fail", "defer", "omit"]).default("fail"),
    /**
     * Verify the value at an authentic source (ETSI TS 119 478 I2 Verify)
     * before issuing it. The value must be a JSON object conforming to the
     * attribute's schema in the catalogue of attributes.
     */
    verify: z
        .object({
            /** An `etsi-119478` source with a `verifyEndpoint`. */
            source: z.string().min(1),
            attributeIdentifier: AttributeIdentifierSchema,
            /** Issue the authentic source's value on MatchWithVariation. */
            useAuthenticSourceValue: z.boolean().default(true),
            /** NoMatch, Unknown or no answer. */
            onUnverified: z.enum(["fail", "defer"]).default("fail"),
        })
        .optional(),
});

export type ClaimRule = z.infer<typeof ClaimRuleSchema>;

export const CredentialMapSchema = z.object({
    claims: z.array(ClaimRuleSchema).min(1),
    /** Polling interval suggested to the wallet when the answer is deferred. */
    deferInterval: z.number().int().positive().optional(),
});

export type CredentialMap = z.infer<typeof CredentialMapSchema>;

export const GatewayConfigSchema = z
    .object({
        sources: z.record(z.string().min(1), SourceSchema),
        credentials: z.record(z.string().min(1), CredentialMapSchema),
    })
    .superRefine((config, ctx) => {
        for (const [credentialId, map] of Object.entries(config.credentials)) {
            // One I2 request per source carries every verified claim, and
            // results are matched by attribute identifier.
            const verifyPairs = new Set<string>();
            map.claims.forEach((rule, i) => {
                if (rule.verify) {
                    const pair = JSON.stringify([
                        rule.verify.source,
                        rule.verify.attributeIdentifier,
                    ]);
                    if (verifyPairs.has(pair)) {
                        ctx.addIssue({
                            code: "custom",
                            path: [
                                "credentials",
                                credentialId,
                                "claims",
                                i,
                                "verify",
                            ],
                            message: `attribute "${rule.verify.attributeIdentifier}" is verified at source "${rule.verify.source}" by another claim`,
                        });
                    }
                    verifyPairs.add(pair);
                }
                const named = rule.verify
                    ? [...rule.sources, rule.verify.source]
                    : rule.sources;
                for (const source of named) {
                    if (!(source in config.sources)) {
                        ctx.addIssue({
                            code: "custom",
                            path: ["credentials", credentialId, "claims", i],
                            message: `unknown source "${source}"`,
                        });
                    }
                }
                const verifier = rule.verify
                    ? config.sources[rule.verify.source]
                    : undefined;
                if (verifier && verifier.connector !== "etsi-119478") {
                    ctx.addIssue({
                        code: "custom",
                        path: [
                            "credentials",
                            credentialId,
                            "claims",
                            i,
                            "verify",
                        ],
                        message: `source "${rule.verify?.source}" is not an etsi-119478 source`,
                    });
                }
            });
        }
    });

export type GatewayConfig = z.infer<typeof GatewayConfigSchema>;

export async function loadConfig(file: string): Promise<GatewayConfig> {
    const raw: unknown = JSON.parse(await readFile(file, "utf8"));
    const parsed = GatewayConfigSchema.safeParse(raw);
    if (!parsed.success) {
        throw new Error(
            `Invalid gateway configuration ${file}:\n${z.prettifyError(parsed.error)}`,
        );
    }
    return parsed.data;
}
