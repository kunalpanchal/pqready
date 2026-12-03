import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
export async function inventory(root){const lock=JSON.parse(await readFile(join(root,'package-lock.json'),'utf8'));if(!lock.packages)throw new Error('npm lockfile v2 or v3 required');return Object.entries(lock.packages).filter(([path])=>path).map(([path,p])=>({path,name:p.name??path.split('node_modules/').at(-1),version:p.version??null,dependencies:Object.keys(p.dependencies??{}),cryptoUsage:'unknown'}));}
