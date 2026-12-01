/** The interface every source connector implements. */
import type { ClaimPath } from "../claims.js";

export interface SourceQuery {
    /** Identifying values of the subject, see `subjectOf`. */
    subject: Record<string, string>;
    /** Claims the gateway wants from this source. */
    claims: ClaimPath[];
    /** EUDIPLO issuance session, for the source's own logs. */
    session: string;
}

export interface SourceResult {
    /** `false` when the source does not know the subject. */
    found: boolean;
    /** Claim values keyed by `pathKey(path)` of the requested paths. */
    values: Record<string, unknown>;
    /** When the source produced or last confirmed these values. */
    retrievedAt: Date;
    /**
     * The source's response as received, for evidence. Signed responses
     * (Annex IV) are verified by the connector before it returns.
     */
    raw?: string;
}

export interface Connector {
    query(query: SourceQuery): Promise<SourceResult>;
}

/** Builds a connector from a source's `options`; validates them. */
export type ConnectorFactory = (
    sourceId: string,
    options: Record<string, unknown>,
) => Connector;
