import { build } from "esbuild";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { resolve, join } from "node:path";

if (process.argv.length !== 4) throw Error("Usage: node scripts/build-access-demo.mjs SDK_DIRECTORY OUTPUT_DIRECTORY");
const [, , sdk, output] = process.argv;
const sdkSrc = resolve(sdk,"src");
const out = resolve(output);
const html = await readFile("preview/access-demo.html","utf8");
const bundled = await build({
  entryPoints:["preview/access-demo-client.mjs"],bundle:true,write:false,platform:"browser",format:"esm",
  alias:{"@batakostudio/passkey-vault/crypto":join(sdkSrc,"crypto.mjs"),
    "@batakostudio/passkey-vault/passkey":join(sdkSrc,"passkey.mjs")},
});
await mkdir(out,{recursive:true});
await writeFile(join(out,"access-demo-worker.mjs"), `import relay from ${JSON.stringify(resolve("src/worker.mjs"))};
const files = new Map([
  ["/__relay-demo/", [${JSON.stringify(html)},"text/html; charset=utf-8"]],
  ["/__relay-demo/client.js", [${JSON.stringify(bundled.outputFiles[0].text)},"text/javascript; charset=utf-8"]],
]);
export default { ...relay, async fetch(request,env) {
  const url = new URL(request.url);
  const asset = files.get(url.pathname);
  if (!asset) return relay.fetch(request,env);
  if (request.method !== "GET" || env.RELAY_AUTH_MODE !== "access-preview") return new Response("not found",{status:404});
  const checked = await relay.fetch(new Request(new URL("/api/relay/me",url),{headers:request.headers}),env);
  if (!checked.ok) return checked;
  return new Response(asset[0],{headers:{
    "Content-Type":asset[1],"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
    "Referrer-Policy":"no-referrer",
    "Content-Security-Policy":"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
  }});
}};
`);
