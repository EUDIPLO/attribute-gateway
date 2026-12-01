/**
 * Evidence of each source call: which source answered, when, for which
 * session and claims, and a digest of its answer. Claim values are not
 * stored; the digest lets a stored raw answer be matched later.
 */
import { createHash, randomUUID } from "node:crypto";
import { appendFile } from "node:fs/promises";

export interface EvidenceRecord {
    id: string;
    recordedAt: string;
    session: string;
    reference?: string;
    credentialConfigurationId: string;
    sourceId: string;
    retrievedAt: string;
    found: boolean;
    /** Dotted paths of the claims the source supplied. */
    claims: string[];
    /** SHA-256 of the source's raw answer, hex. */
    answerDigest?: string;
    /** `query` (default) or `verify` (ETSI TS 119 478 I2). */
    operation?: "query" | "verify";
    /** Per claim path, the verification result URI. */
    results?: Record<string, string>;
    /** Provider and authentic source named in the answer. */
    attestedBy?: { provider: string; authenticSource?: string };
    /** Why the source gave no usable answer. */
    error?: string;
}

export interface EvidenceStore {
    record(record: EvidenceRecord): Promise<void>;
}

export function digest(raw: string): string {
    return createHash("sha256").update(raw).digest("hex");
}

export function newEvidenceId(): string {
    return randomUUID();
}

/** Keeps records in memory; for tests. */
export class MemoryEvidenceStore implements EvidenceStore {
    readonly records: EvidenceRecord[] = [];
    async record(record: EvidenceRecord): Promise<void> {
        this.records.push(record);
    }
}

/** Appends one JSON line per record to a file. */
export class JsonLinesEvidenceStore implements EvidenceStore {
    constructor(private readonly file: string) {}
    async record(record: EvidenceRecord): Promise<void> {
        await appendFile(this.file, `${JSON.stringify(record)}\n`, {
            mode: 0o600,
        });
    }
}
