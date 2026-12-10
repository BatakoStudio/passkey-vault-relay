import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
const repo=fileURLToPath(new URL("..",import.meta.url));
const [source,output]=process.argv.slice(2);
if(!source||!output) throw Error("Usage: node scripts/build-split-hardware.mjs <operator UI source> <new output directory>");
const input=resolve(source),out=resolve(output);
const sdk=join(repo,"packages/passkey-vault-sdk/src/index.mjs");
await access(sdk);
await mkdir(out);
const exact=(text,old,newText)=>{
  if(!text.includes(old)||text.indexOf(old)!==text.lastIndexOf(old))throw Error("Unexpected operator UI version");
  return text.replace(old,()=>newText);
};
let client=await readFile(join(input,"client.mjs"),"utf8");
client=exact(client,
 'const save = (id, fixture) => localStorage.setItem(storage + ":" + id, fixture);\nconst load = id => localStorage.getItem(storage + ":" + id);',
 `const appRecord = async (id, body) => {
    const result=await fetch("/__relay-hardware-check/records/"+id,{
      method:body?"POST":"GET",headers:body?{"content-type":"application/json"}:{},
      body:body?JSON.stringify(body):undefined,cache:"no-store"
    });
    if(!result.ok)throw Error("アプリ側の暗号文を取得・保存できません (HTTP "+result.status+")");
    return result.json();
  };`);
client=exact(client,`    a = {id,key};
    $("packet").value = JSON.stringify({id,publicKey:key.publicKey,record});`,`    await appRecord(id,{recipient:who,publicKey:key.publicKey,record});
    a = {id,key};
    $("packet").value = id;`);
client=exact(client,`    let packet;
    try { packet = JSON.parse(field("incoming")); } catch { throw Error("Aの招待データを貼り付けてください"); }
    if (!idPattern.test(packet?.id) || packet?.record?.version !== 1 ||
        !Array.isArray(packet.publicKey)) throw Error("招待データの形式が違います");
    const registration = await call(route(packet.id,"registration-options"));`,`    const id=field("incoming");
    const registration = await call(route(id,"registration-options"));
    const packet = await appRecord(id);`);
client=exact(client,'    save(state.packet.id,JSON.stringify(state.packet));\n','');
client=exact(client,`    const raw = load(id);
    if (!raw) throw Error("この端末に受領済みの合成データがありません");
    challenge = undefined;
    challenge = {packet:JSON.parse(raw),...await call("server/read-options")};`,`    challenge = undefined;
    challenge = {packet:await appRecord(id),...await call("server/read-options")};`);
client=client.replaceAll("招待データ","招待ID");
await build({stdin:{contents:client,resolveDir:repo},bundle:true,format:"esm",platform:"browser",
  outfile:join(out,"client.txt"),plugins:[{name:"sdk",setup(b){
    b.onResolve({filter:/^\.\/sdk\/index\.mjs$/},()=>({path:sdk}));
  }}]});
const html=(await readFile(join(input,"index.html"),"utf8")).replaceAll("招待データ","招待ID")
  .replace("架空データ専用。","別Worker接続の実機検証。架空データ専用。");
await writeFile(join(out,"index.html"),html);
await writeFile(join(out,"style.css"),await readFile(join(input,"style.css")));
await writeFile(join(out,"app-entry.mjs"),`
import {createHardwareApp,hardwareAppRoute as base} from ${JSON.stringify(join(repo,"scripts/fixtures/hardware-app.mjs"))};
import html from "./index.html";
import js from "./client.txt";
import css from "./style.css";
export default createHardwareApp(new Map([
  [base,["text/html; charset=utf-8",html]],
  [base+"client.mjs",["text/javascript; charset=utf-8",js]],
  [base+"style.css",["text/css; charset=utf-8",css]]
]));
`);
await build({entryPoints:[join(out,"app-entry.mjs")],bundle:true,format:"esm",platform:"browser",
  loader:{".html":"text",".txt":"text",".css":"text"},outfile:join(out,"app-worker.mjs")});
