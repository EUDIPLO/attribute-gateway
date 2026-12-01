/**
 * In-memory source for tests and demos. Records are keyed by the subject's
 * identifying values joined with "|", in the order the source's `subject`
 * lists them.
 */
import { z } from "zod";
import { getClaim, pathKey } from "../claims.js";
import type { Connector, ConnectorFactory } from "./connector.js";

const MockOptionsSchema = z.object({
    records: z.record(z.string(), z.record(z.string(), z.unknown())),
    /** Pretend the data is this old, to exercise freshness rules. */
    ageSeconds: z.number().int().nonnegative().default(0),
});

export const mockConnector: ConnectorFactory = (sourceId, options) => {
    const parsed = MockOptionsSchema.safeParse(options);
    if (!parsed.success) {
        throw new Error(
            `source "${sourceId}": ${z.prettifyError(parsed.error)}`,
        );
    }
    const { records, ageSeconds } = parsed.data;
    const connector: Connector = {
        async query({ subject, claims }) {
            const key = Object.values(subject).join("|");
            const record = Object.hasOwn(records, key)
                ? records[key]
                : undefined;
            const retrievedAt = new Date(Date.now() - ageSeconds * 1000);
            if (!record) {
                return { found: false, values: {}, retrievedAt };
            }
            const values: Record<string, unknown> = {};
            for (const path of claims) {
                const value = getClaim(record, path);
                if (value !== undefined) values[pathKey(path)] = value;
            }
            return {
                found: true,
                values,
                retrievedAt,
                raw: JSON.stringify(record),
            };
        },
    };
    return connector;
};
