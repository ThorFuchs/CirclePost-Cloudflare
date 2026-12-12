import { readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here=dirname(fileURLToPath(import.meta.url));
const source=await readFile(resolve(here,"../schema-store.sql"),"utf8");
const target=resolve(here,"../src/schema-text.mjs");
const expected="// GENERATED from ../schema-store.sql by scripts/build-schema-text.mjs. Do not edit.\n"+
  "export default "+JSON.stringify(source)+";\n";
if(process.argv.includes("--check")){
  const actual=await readFile(target,"utf8");
  if(actual!==expected)throw new Error("generated schema-text.mjs is stale; run npm run schema:build");
  process.stdout.write("PASS generated schema text matches canonical schema-store.sql\n");
}else{
  await writeFile(target,expected);
  process.stdout.write("WROTE generated schema-text.mjs\n");
}
