/** The interface every source connector implements. */
import type { ClaimPath } from "../claims.js";
import type { AttributeRequest } from "../contract.js";
import type { AuthorizationStore } from "../etsi119478/store.js";

export interface SourceQuery {
    /** Identifying values of the subject, see `subjectOf`. */
    subject: Record<string, string>;
    /** Claims the gateway wants from this source. */
    claims: ClaimPath[];
    /** EUDIPLO issuance session, for the source's own logs. */
    session: string;
    /** The whole attribute request, for sources that need more context. */
    request: AttributeRequest;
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
    /** Who stands behind the answer, where the source says so. */
    attestedBy?: { provider: string; authenticSource?: string };
}

export interface Connector {
    query(query: SourceQuery): Promise<SourceResult>;
}

/** Shared state connectors may need beyond their own options. */
export interface ConnectorRuntime {
    /** Authorizations at authentic source interface providers. */
    authorizations: AuthorizationStore;
    /** Public URL of the gateway's OAuth callback. */
    callbackUrl: string;
    /** The gateway's clock. */
    now: () => Date;
}

/** Builds a connector from a source's `options`; validates them. */
export type ConnectorFactory = (
    sourceId: string,
    options: Record<string, unknown>,
    runtime: ConnectorRuntime,
) => Connector;
