import type { ConnectorFactory } from "./connector.js";
import { httpConnector } from "./http.js";
import { mockConnector } from "./mock.js";

export type {
    Connector,
    ConnectorFactory,
    SourceQuery,
    SourceResult,
} from "./connector.js";

/** Built-in connectors by the name a source's `connector` uses. */
export const builtInConnectors: Record<string, ConnectorFactory> = {
    http: httpConnector,
    mock: mockConnector,
};
