# EUDIPLO Attribute Gateway

A service between [EUDIPLO](https://github.com/EUDIPLO/eudiplo)'s [attribute provider API](https://docs.eudiplo.dev/reference/attribute-provider-api) and the sources that hold the data of a credential: registers, case systems, other authentic sources.

EUDIPLO calls the gateway when a wallet requests a credential. For each claim of the credential, the gateway tries only the sources permitted for it, in order, until one supplies a value that is recent enough. It records which source answered, when and with what digest, then answers EUDIPLO with the claims, a deferral or an error.

> **Status: early scaffold.** The contract with EUDIPLO, the source map, freshness rules, deferral, evidence records and the `mock` and `http` connectors work. Verification of signed source responses and the Annex IV authentic-source client are not built yet; see [#1](https://github.com/EUDIPLO/attribute-gateway/issues/1).

## Run it

```bash
pnpm install
cp config/gateway.example.json config/gateway.json
GATEWAY_API_KEY=change-me pnpm build && pnpm start
```

Or as a container:

```bash
docker build -t attribute-gateway .
docker run -p 8080:8080 -e GATEWAY_API_KEY=change-me \
  -v $PWD/config/gateway.json:/config/gateway.json:ro \
  -v gateway-evidence:/data attribute-gateway
```

Register it in EUDIPLO as an attribute provider with `apiKey` authentication and the same key:

```json
{
    "id": "gateway",
    "name": "Attribute gateway",
    "url": "https://gateway.example.com/claims",
    "auth": { "type": "apiKey", "config": { "headerName": "x-api-key", "value": "change-me" } }
}
```

Then set `"attributeProviderId": "gateway"` on each credential configuration the gateway serves.

| Variable | Default | Purpose |
| --- | --- | --- |
| `GATEWAY_CONFIG` | `config/gateway.json` (`/config/gateway.json` in the image) | Source map, see below. |
| `GATEWAY_API_KEY` | none | Key EUDIPLO must send. Required unless `GATEWAY_ALLOW_NO_AUTH=true`. |
| `GATEWAY_API_KEY_HEADER` | `x-api-key` | Header the key is read from. |
| `GATEWAY_ALLOW_NO_AUTH` | `false` | Accept requests without a key. Local development only. |
| `GATEWAY_EVIDENCE_FILE` | `evidence.jsonl` (`/data/evidence.jsonl` in the image) | Where evidence records are appended. |
| `PORT` | `8080` | Listening port. |

## Configure sources and claims

[`config/gateway.example.json`](config/gateway.example.json) is a complete example. The file has two parts.

**`sources`**: every source the gateway may call.

| Field | Meaning |
| --- | --- |
| `connector` | `mock` or `http`, or a connector you add. |
| `subject` | How the source finds the person: `{ "from": "identity.sub" }`, or `{ "from": "credential", "credentialId": "pid", "claims": [["family_name"], ["given_name"], ["birthdate"]] }` to use claims of a credential the wallet presented. A source the subject cannot be derived for counts as unavailable. |
| `options` | Connector options. |

**`credentials`**: per EUDIPLO credential configuration ID, the claims and their rules.

| Field | Meaning |
| --- | --- |
| `claims[].path` | Claim path, as in the credential configuration's `fields[].path`. |
| `claims[].sources` | Permitted sources, tried in order. |
| `claims[].maxAgeSeconds` | A value older than this, measured from the source's retrieval time, is not used. |
| `claims[].onMissing` | `fail` (default): EUDIPLO fails the credential request. `defer`: EUDIPLO answers the wallet with a deferred transaction. `omit`: issue without the claim. |
| `deferInterval` | Polling interval in seconds suggested to the wallet when deferred. |

Each source is called at most once per request, with every claim it is permitted for. A source that errors or times out counts as unavailable, and the next permitted source is tried.

A deferred answer only tells EUDIPLO to wait. Completing the transaction later, with `POST /api/issuer/deferred/{transactionId}/complete`, is up to your case handling; see [Deferred issuance](https://docs.eudiplo.dev/issuance/deferred-issuance).

## Connectors

- **`mock`**: records in the configuration, keyed by the subject's values joined with `|`. `ageSeconds` makes the data look older, to try freshness rules.
- **`http`**: a generic JSON source. The gateway sends `POST url` with `{ "session", "subject", "claims": [[...path]] }` and expects `{ "found": true, "retrieved_at": "<RFC 3339>", "values": [{ "path": [...], "value": ... }] }`. Options: `url` (HTTPS unless `allowHttp`), `headers` (a value `env:NAME` is read from the environment), `timeoutMs` (default 10 s). Redirects are refused and answers are capped at 1 MiB.

A connector implements one method, `query({ subject, claims, session })`, and returns the values, whether the subject was found, when the data was retrieved and the raw answer. See [`src/connectors/connector.ts`](src/connectors/connector.ts). National or organisation-specific connectors are expected to live in their operators' code and be registered next to the built-in ones.

## Evidence

Each source call appends one JSON line: evidence ID, session, your offer `reference`, credential configuration, source, retrieval time, whether the subject was found, the claim paths the source supplied, and the SHA-256 digest of the source's raw answer. Claim values are not written. Keeping the raw answers, if your policy requires it, is left to the connector.

EUDIPLO validates the claims it receives against the credential configuration, so the evidence reference cannot travel in the answer today. Match evidence to an issuance by `session` or `reference`.

## Develop

```bash
pnpm test        # unit and HTTP tests
pnpm lint        # Biome
pnpm typecheck
```

Contributions follow the [EUDIPLO contribution rules](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
