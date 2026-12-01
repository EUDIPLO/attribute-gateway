/**
 * Calls the I2 (Verify) and I3 (Retrieve) operations of an authentic source
 * interface provider (ASIP) with a DPoP-bound access token,
 * ETSI TS 119 478 clauses 6.1.1 and 6.1.2.
 */
import type { z } from "zod";
import { parseJson, readCapped } from "../http.js";
import { type AccessToken, fetchWithDpop } from "./oauth.js";
import {
    type Attribute,
    type RetrieveResponse,
    RetrieveResponseSchema,
    type VerifyResponse,
    VerifyResponseSchema,
} from "./types.js";

export class AsipError extends Error {
    constructor(
        message: string,
        readonly status?: number,
    ) {
        super(message);
    }
}

export interface AsipAnswer<T> {
    body: T;
    /** The answer as received, for evidence. */
    raw: string;
}

async function call<T>(
    endpoint: string,
    payload: unknown,
    token: AccessToken,
    schema: z.ZodType<T>,
    what: string,
): Promise<AsipAnswer<T>> {
    const { response, nonce } = await fetchWithDpop(
        endpoint,
        {
            method: "POST",
            headers: {
                "content-type": "application/json",
                accept: "application/json",
                authorization: `DPoP ${token.accessToken}`,
            },
            body: async () => JSON.stringify(payload),
        },
        token.dpopKey,
        { nonce: token.nonce, accessToken: token.accessToken },
    );
    token.nonce = nonce;
    const raw = await readCapped(response, what);
    if (!response.ok) {
        throw new AsipError(
            `${what} answered ${response.status}`,
            response.status,
        );
    }
    const parsed = schema.safeParse(parseJson(raw, what));
    if (!parsed.success) {
        throw new AsipError(`${what} answered an invalid ${what} response`);
    }
    return { body: parsed.data, raw };
}

export function verify(
    endpoint: string,
    attributes: Attribute[],
    token: AccessToken,
): Promise<AsipAnswer<VerifyResponse>> {
    return call(
        endpoint,
        { attributes },
        token,
        VerifyResponseSchema,
        "verify",
    );
}

export function retrieve(
    endpoint: string,
    attributeIdentifiers: string[],
    token: AccessToken,
): Promise<AsipAnswer<RetrieveResponse>> {
    return call(
        endpoint,
        {
            attributeIdentifiers: attributeIdentifiers.map(
                (attributeIdentifier) => ({ attributeIdentifier }),
            ),
        },
        token,
        RetrieveResponseSchema,
        "retrieve",
    );
}
