/**
 * Resolves the claims of one EUDIPLO attribute request: per claim, the
 * permitted sources are tried in order until one supplies a fresh value;
 * claims with a `verify` rule are then checked at an authentic source.
 */
import { type ClaimPath, pathKey, setClaim } from "./claims.js";
import type { ClaimRule, GatewayConfig } from "./config.js";
import type {
    Connector,
    ConnectorFactory,
    ConnectorRuntime,
    SourceResult,
} from "./connectors/index.js";
import type { AttributeRequest } from "./contract.js";
import {
    type AsipConnector,
    isAsipConnector,
    providerNames,
} from "./etsi119478/connector.js";
import { AuthorizationStore } from "./etsi119478/store.js";
import { VerificationResult } from "./etsi119478/types.js";
import { digest, type EvidenceStore, newEvidenceId } from "./evidence.js";
import { subjectOf } from "./subject.js";

export type Outcome =
    | {
          kind: "claims";
          claims: Record<string, unknown>;
          sources: Record<string, string>;
          /** Per verified claim path, the verification result URI. */
          verified: Record<string, string>;
      }
    | { kind: "deferred"; interval?: number; pending: string[] }
    | { kind: "failed"; missing: string[] }
    | { kind: "unknown_credential" };

export interface GatewayOptions {
    config: GatewayConfig;
    connectors: Record<string, ConnectorFactory>;
    evidence: EvidenceStore;
    runtime?: Partial<ConnectorRuntime>;
    now?: () => Date;
    onSourceError?: (sourceId: string, error: unknown) => void;
}

const ACCEPTED: ReadonlySet<string> = new Set([
    VerificationResult.Match,
    VerificationResult.MatchWithVariation,
]);

export class Gateway {
    private readonly connectors = new Map<string, Connector>();
    private readonly now: () => Date;
    readonly runtime: ConnectorRuntime;

    constructor(private readonly options: GatewayOptions) {
        this.now = options.now ?? (() => new Date());
        this.runtime = {
            authorizations:
                options.runtime?.authorizations ??
                new AuthorizationStore(this.now),
            callbackUrl:
                options.runtime?.callbackUrl ?? "http://localhost/callback",
            now: this.now,
        };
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
            this.connectors.set(
                sourceId,
                factory(sourceId, source.options, this.runtime),
            );
        }
    }

    /** The `etsi-119478` connector of a source, for the authorization routes. */
    asipSource(sourceId: string): AsipConnector | undefined {
        const connector = this.connectors.get(sourceId);
        return connector && isAsipConnector(connector) ? connector : undefined;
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

        const values = new Map<ClaimRule, unknown>();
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
                values.set(rule, result.values[key]);
                used[rule.path.join(".")] = sourceId;
                found = true;
                break;
            }
            if (found || rule.onMissing === "omit") continue;
            (rule.onMissing === "defer" ? pending : missing).push(
                rule.path.join("."),
            );
        }

        const verified: Record<string, string> = {};
        if (missing.length === 0) {
            const unverified = await this.verifyClaims(
                values,
                verified,
                request,
            );
            for (const rule of unverified) {
                (rule.verify?.onUnverified === "defer"
                    ? pending
                    : missing
                ).push(rule.path.join("."));
            }
        }

        if (missing.length > 0) return { kind: "failed", missing };
        if (pending.length > 0) {
            return { kind: "deferred", interval: map.deferInterval, pending };
        }
        const claims: Record<string, unknown> = {};
        for (const [rule, value] of values) setClaim(claims, rule.path, value);
        return { kind: "claims", claims, sources: used, verified };
    }

    /**
     * Sends each verify source one I2 (Verify) request with every claim it
     * checks; replaces values on MatchWithVariation where configured.
     * Returns the rules whose value was not verified.
     */
    private async verifyClaims(
        values: Map<ClaimRule, unknown>,
        verified: Record<string, string>,
        request: AttributeRequest,
    ): Promise<ClaimRule[]> {
        const bySource = new Map<string, ClaimRule[]>();
        for (const rule of values.keys()) {
            if (!rule.verify) continue;
            const rules = bySource.get(rule.verify.source) ?? [];
            rules.push(rule);
            bySource.set(rule.verify.source, rules);
        }
        const unverified: ClaimRule[] = [];
        for (const [sourceId, rules] of bySource) {
            const connector = this.asipSource(sourceId);
            const objects = rules.filter((r) => isJsonObject(values.get(r)));
            unverified.push(...rules.filter((r) => !objects.includes(r)));
            if (!connector || objects.length === 0) {
                unverified.push(...objects);
                continue;
            }
            const attributes = objects.map((rule) => ({
                attributeIdentifier: rule.verify?.attributeIdentifier ?? "",
                attributeValue: values.get(rule) as Record<string, unknown>,
            }));
            const base = {
                id: newEvidenceId(),
                session: request.session,
                reference: request.reference,
                credentialConfigurationId: request.credential_configuration_id,
                sourceId,
                operation: "verify" as const,
                claims: objects.map((r) => r.path.join(".")),
            };
            let answer: Awaited<ReturnType<AsipConnector["verify"]>>;
            try {
                answer = await connector.verify(request, attributes);
            } catch (error) {
                this.options.onSourceError?.(sourceId, error);
                const now = this.now().toISOString();
                await this.options.evidence.record({
                    ...base,
                    recordedAt: now,
                    retrievedAt: now,
                    found: false,
                    error: error instanceof Error ? error.message : "error",
                });
                unverified.push(...objects);
                continue;
            }
            const outcomes = answer.body.attributeVerificationResults ?? [];
            const results: Record<string, string> = {};
            for (const rule of objects) {
                const outcome = outcomes.find(
                    (o) =>
                        o.attributeIdentifier ===
                        rule.verify?.attributeIdentifier,
                );
                const path = rule.path.join(".");
                const result = outcome?.attributeVerificationResult;
                results[path] = result ?? "none";
                // Match and MatchWithVariation must carry attributeValue
                // (REQ-ASIP-6.1.1.2-04-01); an answer without it is not
                // taken as verified.
                if (
                    !result ||
                    !ACCEPTED.has(result) ||
                    !outcome?.attributeValue
                ) {
                    unverified.push(rule);
                    continue;
                }
                verified[path] = result;
                if (
                    result === VerificationResult.MatchWithVariation &&
                    rule.verify?.useAuthenticSourceValue &&
                    outcome?.attributeValue
                ) {
                    values.set(rule, outcome.attributeValue);
                }
            }
            const now = this.now().toISOString();
            await this.options.evidence.record({
                ...base,
                recordedAt: now,
                retrievedAt: now,
                found: true,
                results,
                attestedBy: providerNames(answer.body),
                answerDigest: digest(answer.raw),
            });
        }
        return unverified;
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
                request,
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
            ...(result.attestedBy ? { attestedBy: result.attestedBy } : {}),
        });
        return result;
    }
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}
