// The D1 REST `/query` endpoint over an empty database of workerd, the engine
// that Cloudflare runs D1 on. Prints its port, and ends with its standard input.
//
// node server.mjs ACCOUNT_ID TOKEN
import http from "node:http";
import { Miniflare } from "miniflare";

const [account, token] = process.argv.slice(2);
const engine = new Miniflare({
  // Nothing here needs the network.
  cf: false,
  telemetry: { enabled: false },
  workers: [
    {
      config: {
        name: "d1",
        compatibilityDate: "2026-12-01",
        manifest: {
          mainModule: "index.mjs",
          modules: { "index.mjs": { type: "esm", contents: "export default {};" } },
        },
        env: { DB: { type: "d1", id: "DB" } },
      },
    },
  ],
});
const database = await engine.getD1Database("DB");

async function answer(request, body) {
  if (request.headers.authorization !== `Bearer ${token}`) {
    return [401, { success: false, errors: [{ code: 10000, message: "Authentication error" }] }];
  }
  if (!request.url.includes(`/accounts/${account}/`)) {
    return [404, { success: false, errors: [{ code: 7404, message: "not found" }] }];
  }
  const statements = JSON.parse(body).batch.map(({ sql, params }) =>
    database.prepare(sql).bind(...(params ?? [])),
  );
  try {
    const result = (await database.batch(statements)).map(({ results }) => ({
      success: true,
      meta: { served_by_primary: true },
      results,
    }));
    return [200, { success: true, errors: [], messages: [], result }];
  } catch (error) {
    const message = error.message.replace(/^D1_ERROR: /, "");
    return [400, { success: false, result: [], errors: [{ code: 7500, message }] }];
  }
}

const server = http.createServer(async (request, response) => {
  const parts = [];
  for await (const part of request) parts.push(part);
  const [status, value] = await answer(request, Buffer.concat(parts));
  const data = Buffer.from(JSON.stringify(value));
  response.writeHead(status, { "content-type": "application/json", "content-length": data.length });
  response.end(data);
});
server.listen(0, "127.0.0.1", () => console.log(server.address().port));

process.stdin.resume().on("end", async () => {
  server.closeAllConnections();
  await engine.dispose();
  process.exit();
});
