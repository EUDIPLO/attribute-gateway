/**
 * In-memory state of authorizations at authentic source interface
 * providers: pending links and redirects, and the access tokens they
 * produced, by EUDIPLO issuance session and source. Lost on restart, which
 * only means the person has to authorise again.
 */
import { randomBytes } from "node:crypto";
import type { AccessToken, Pkce } from "./oauth.js";

export interface PendingAuthorization {
    session: string;
    sourceId: string;
    returnTo: string;
    expiresAt: Date;
    /** Set once the person followed the link. */
    pkce?: Pkce;
    /**
     * Random value also set as a cookie in the browser that followed the
     * link; the callback must present it, so a code obtained in another
     * browser cannot complete this authorization.
     */
    browserBinding?: string;
    /** OpenID Connect nonce sent in the authorization request. */
    nonce?: string;
}

const LINK_TTL_MS = 10 * 60 * 1000;

export class AuthorizationStore {
    /** By link ID, then by OAuth `state` once started. */
    private readonly links = new Map<string, PendingAuthorization>();
    private readonly states = new Map<string, PendingAuthorization>();
    private readonly tokens = new Map<string, AccessToken>();

    constructor(private readonly now: () => Date = () => new Date()) {}

    private key(session: string, sourceId: string): string {
        return JSON.stringify([session, sourceId]);
    }

    private expired(entry: { expiresAt: Date }): boolean {
        return entry.expiresAt.getTime() <= this.now().getTime();
    }

    createLink(session: string, sourceId: string, returnTo: string): string {
        this.prune();
        const id = randomBytes(24).toString("base64url");
        this.links.set(id, {
            session,
            sourceId,
            returnTo,
            expiresAt: new Date(this.now().getTime() + LINK_TTL_MS),
        });
        return id;
    }

    /** Looks at a link without consuming it. */
    peekLink(id: string): PendingAuthorization | undefined {
        const pending = this.links.get(id);
        return pending && !this.expired(pending) ? pending : undefined;
    }

    /** Consumes a link once; returns the OAuth state for the redirect. */
    startLink(
        id: string,
        pkce: Pkce,
    ): { state: string; pending: PendingAuthorization } | undefined {
        const pending = this.links.get(id);
        this.links.delete(id);
        if (!pending || this.expired(pending)) return undefined;
        const state = randomBytes(24).toString("base64url");
        const browserBinding = randomBytes(24).toString("base64url");
        const nonce = randomBytes(24).toString("base64url");
        const started = { ...pending, pkce, browserBinding, nonce };
        this.states.set(state, started);
        return { state, pending: started };
    }

    /** Looks at an OAuth state without consuming it. */
    peekState(state: string): PendingAuthorization | undefined {
        const pending = this.states.get(state);
        return pending && !this.expired(pending) ? pending : undefined;
    }

    /** Consumes an OAuth state once. */
    takeState(state: string): PendingAuthorization | undefined {
        const pending = this.states.get(state);
        this.states.delete(state);
        if (!pending || this.expired(pending)) return undefined;
        return pending;
    }

    saveToken(session: string, sourceId: string, token: AccessToken): void {
        this.tokens.set(this.key(session, sourceId), token);
    }

    token(session: string, sourceId: string): AccessToken | undefined {
        const token = this.tokens.get(this.key(session, sourceId));
        if (!token) return undefined;
        if (token.expiresAt.getTime() <= this.now().getTime()) {
            this.tokens.delete(this.key(session, sourceId));
            return undefined;
        }
        return token;
    }

    private prune(): void {
        for (const map of [this.links, this.states]) {
            for (const [k, v] of map) if (this.expired(v)) map.delete(k);
        }
        for (const [k, v] of this.tokens) {
            if (v.expiresAt.getTime() <= this.now().getTime())
                this.tokens.delete(k);
        }
    }
}
