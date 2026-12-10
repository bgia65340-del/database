/**
 * Official DATARIN Database Cloud JavaScript / Node.js 18+ SDK (ESM).
 *
 * Example:
 *   import { createDatarinClient } from "./datarin-sdk.js";
 *   const db = createDatarinClient({
 *     databaseUrl: process.env.DATABASE_URL,
 *     token: process.env.DATABASE_TOKEN,
 *   });
 *   const res = await db.execute("SELECT * FROM users LIMIT ?", [10]);
 */

export class DatarinError extends Error {
  constructor(code, message, status, requestId = "") {
    super(`[${code}] ${message}`);
    this.name = "DatarinError";
    this.code = code;
    this.status = status;
    this.requestId = requestId;
  }
}

export function createDatarinClient({ databaseUrl, token, timeoutMs = 12000 }) {
  if (!databaseUrl || !token) {
    throw new Error("Both databaseUrl and token are required.");
  }
  const baseUrl = databaseUrl.replace(/\/+$/, "");

  async function request(path, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(`${baseUrl}${path}`, {
        ...options,
        signal: controller.signal,
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          ...(options.headers || {}),
        },
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        const err = data.error || {};
        throw new DatarinError(
          err.code || "UNKNOWN_ERROR",
          err.message || `HTTP ${resp.status}`,
          resp.status,
          err.request_id || ""
        );
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    async execute(sql, params = undefined) {
      const body = params !== undefined ? { sql, params } : { sql };
      const data = await request("/execute", {
        method: "POST",
        body: JSON.stringify(body),
      });
      return {
        ...data.results[0],
        metrics: data.metrics,
        request_id: data.request_id,
      };
    },

    async batch(statements, { transactional = true } = {}) {
      return request("/batch", {
        method: "POST",
        body: JSON.stringify({ statements, transactional }),
      });
    },

    async health() {
      return request("/health", { method: "GET" });
    },
  };
}
