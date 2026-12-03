import {execFileSync} from 'node:child_process';
import {mkdirSync,writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
const root=new URL('../../',import.meta.url);
const report=JSON.parse(execFileSync('python3',['gate/worlds_gate.py','examples/worlds.example.json','--json'],{cwd:fileURLToPath(root),encoding:'utf8',timeout:15000,maxBuffer:262144}));
const out=new URL('../generated/',import.meta.url);
mkdirSync(out,{recursive:true});
writeFileSync(new URL('example.mjs',out),'export default '+JSON.stringify(report)+';\n');
