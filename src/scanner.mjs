import ts from 'typescript';
import {readdir,readFile} from 'node:fs/promises';
import {join,extname} from 'node:path';
const ignored=new Set(['node_modules','.git','dist','build','.next','coverage']);
const rules=[
[/^(?:rsa(?:[-_]?\d+)?|rs(?:256|384|512)|ps(?:256|384|512)|rsa-sha(?:256|384|512))$/i,'RSA','migration-candidate'],
[/^(?:ecdsa|ec|es(?:256|384|512)|ed25519|ed448|eddsa|x25519|x448|secp256k1|prime256v1|p-256|p-384|p-521|dh|diffie-hellman)$/i,'Classical public-key','migration-candidate'],
[/^(?:ml[-_]?kem(?:[-_]?\d+)?|ml[-_]?dsa(?:[-_]?\d+)?|slh[-_]?dsa(?:[-_].*)?)$/i,'Post-quantum','pqc-indicator'],
[/^aes[-_]?(?:128|192|256)(?:[-_].*)?$/i,'AES','review-context']
];
export function scanSource(source,file){
 const ast=ts.createSourceFile(file,source,ts.ScriptTarget.Latest,true);
 const findings=[];
 function visit(node){
  if(ts.isStringLiteralLike(node)){
   const rule=rules.find(([pattern])=>pattern.test(node.text));
   if(rule){
    const {line,character}=ast.getLineAndCharacterOfPosition(node.getStart(ast));
    findings.push({file,line:line+1,column:character+1,algorithm:node.text,family:rule[1],status:rule[2],confidence:'literal-indicator'});
   }
  }
  ts.forEachChild(node,visit);
 }
 visit(ast);return findings;
}
export async function scanDirectory(root){
 const findings=[];const errors=[];let filesScanned=0;
 async function walk(dir){
  for(const entry of (await readdir(dir,{withFileTypes:true})).sort((a,b)=>a.name.localeCompare(b.name))){
   const path=join(dir,entry.name);
   if(entry.isDirectory()&&!ignored.has(entry.name))await walk(path);
   else if(entry.isFile()&&/^(?:\.js|\.jsx|\.ts|\.tsx|\.mjs|\.cjs|\.mts|\.cts)$/.test(extname(path))){
    try{findings.push(...scanSource(await readFile(path,'utf8'),path));filesScanned++;}
    catch(error){errors.push({file:path,message:error.message});}
   }
  }
 }
 await walk(root);return {filesScanned,findings,errors};
}
