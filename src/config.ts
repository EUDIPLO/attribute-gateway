/**
 * Gateway configuration: the sources it may call and, per credential
 * configuration, which source may supply which claim.
 */
import { readFile } from "node:fs/promises";
import { z } from "zod";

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
    subject: SubjectKeySchema,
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
            map.claims.forEach((rule, i) => {
                for (const source of rule.sources) {
                    if (!(source in config.sources)) {
                        ctx.addIssue({
                            code: "custom",
                            path: ["credentials", credentialId, "claims", i],
                            message: `unknown source "${source}"`,
                        });
                    }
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
