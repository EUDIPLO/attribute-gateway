/**
 * Resolves the claims of one EUDIPLO attribute request: per claim, the
 * permitted sources are tried in order until one supplies a fresh value.
 */
import { type ClaimPath, pathKey, setClaim } from "./claims.js";
import type { GatewayConfig } from "./config.js";
import type {
    Connector,
    ConnectorFactory,
    SourceResult,
} from "./connectors/index.js";
import type { AttributeRequest } from "./contract.js";
import { digest, type EvidenceStore, newEvidenceId } from "./evidence.js";
import { subjectOf } from "./subject.js";

export type Outcome =
    | {
          kind: "claims";
          claims: Record<string, unknown>;
          sources: Record<string, string>;
      }
    | { kind: "deferred"; interval?: number; pending: string[] }
    | { kind: "failed"; missing: string[] }
    | { kind: "unknown_credential" };

export interface GatewayOptions {
    config: GatewayConfig;
    connectors: Record<string, ConnectorFactory>;
    evidence: EvidenceStore;
    now?: () => Date;
    onSourceError?: (sourceId: string, error: unknown) => void;
}

export class Gateway {
    private readonly connectors = new Map<string, Connector>();
    private readonly now: () => Date;

    constructor(private readonly options: GatewayOptions) {
        this.now = options.now ?? (() => new Date());
        for (const [sourceId, source] of Object.entries(
            options.config.sources,
        )) {
            const factory = Object.hasOwn(options.connectors, source.connector)
                ? options.connectors[source.connector]
                : undefined;
            if (!factory) {
                throw new Error(
                    `source "${sourceId}": unknown connector "${source.connector}"`,
                );
            }
            this.connectors.set(sourceId, factory(sourceId, source.options));
        }
    }

    async resolve(request: AttributeRequest): Promise<Outcome> {
        const { credentials } = this.options.config;
        const credentialId = request.credential_configuration_id;
        const map = Object.hasOwn(credentials, credentialId)
            ? credentials[credentialId]
            : undefined;
        if (!map) return { kind: "unknown_credential" };

        // One query per source, asking for every claim it may supply.
        const wanted = new Map<string, ClaimPath[]>();
        for (const rule of map.claims) {
            for (const sourceId of rule.sources) {
                wanted.set(sourceId, [
                    ...(wanted.get(sourceId) ?? []),
                    rule.path,
                ]);
            }
        }
        const results = new Map<string, Promise<SourceResult | undefined>>();
        const query = (sourceId: string) => {
            let pending = results.get(sourceId);
            if (!pending) {
                pending = this.querySource(
                    sourceId,
                    wanted.get(sourceId) ?? [],
                    request,
                );
                results.set(sourceId, pending);
            }
            return pending;
        };

        const claims: Record<string, unknown> = {};
        const used: Record<string, string> = {};
        const missing: string[] = [];
        const pending: string[] = [];
        for (const rule of map.claims) {
            const key = pathKey(rule.path);
            let found = false;
            for (const sourceId of rule.sources) {
                const result = await query(sourceId);
                if (!result?.found || !Object.hasOwn(result.values, key))
                    continue;
                if (rule.maxAgeSeconds !== undefined) {
                    const age =
                        this.now().getTime() - result.retrievedAt.getTime();
                    if (age > rule.maxAgeSeconds * 1000) continue;
                }
                setClaim(claims, rule.path, result.values[key]);
                used[rule.path.join(".")] = sourceId;
                found = true;
                break;
            }
            if (found || rule.onMissing === "omit") continue;
            (rule.onMissing === "defer" ? pending : missing).push(
                rule.path.join("."),
            );
        }
        if (missing.length > 0) return { kind: "failed", missing };
        if (pending.length > 0) {
            return { kind: "deferred", interval: map.deferInterval, pending };
        }
        return { kind: "claims", claims, sources: used };
    }

    private async querySource(
        sourceId: string,
        claims: ClaimPath[],
        request: AttributeRequest,
    ): Promise<SourceResult | undefined> {
        const source = this.options.config.sources[sourceId];
        const connector = this.connectors.get(sourceId);
        if (!source || !connector) return undefined;
        let result: SourceResult;
        try {
            result = await connector.query({
                subject: subjectOf(source.subject, request),
                claims,
                session: request.session,
            });
        } catch (error) {
            this.options.onSourceError?.(sourceId, error);
            return undefined;
        }
        await this.options.evidence.record({
            id: newEvidenceId(),
            recordedAt: this.now().toISOString(),
            session: request.session,
            reference: request.reference,
            credentialConfigurationId: request.credential_configuration_id,
            sourceId,
            retrievedAt: result.retrievedAt.toISOString(),
            found: result.found,
            claims: claims
                .filter((p) => Object.hasOwn(result.values, pathKey(p)))
                .map((p) => p.join(".")),
            answerDigest:
                result.raw === undefined ? undefined : digest(result.raw),
        });
        return result;
    }
}
