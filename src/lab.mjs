import { createServer } from 'node:http';
import { generateKeyPairSync, createHash, createPublicKey, sign, verify, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
const ID = 'https://agent.example/keys';
const cover = '("@method" "@authority" "@path" "signature-agent";key="sig1")';
const profile = /^\("@method" "@authority" "@path" "signature-agent";key="sig1"\);created=(\d+);expires=(\d+);nonce="([a-f0-9-]+)";keyid="([A-Za-z0-9_-]+)";tag="web-bot-auth"$/;
const now = () => Math.floor(Date.now()/1000);
const digest = s => createHash('sha256').update(s).digest('base64url');
const thumb = j => digest(JSON.stringify({crv:j.crv,kty:j.kty,x:j.x}));
const base = (method,authority,path,agent,params) => [
  '"@method": '+method, '"@authority": '+authority, '"@path": '+path,
  '"signature-agent";key="sig1": "'+agent+'"', '"@signature-params": '+params
].join('\n');
const listen = (server,port) => new Promise((resolve,reject)=>{
  server.once('error',reject); server.listen(port,'127.0.0.1',()=>resolve(server.address().port));
});
const json = (res,status,data) => {res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(data));};
export const cases = {valid:200,forged:401,tampered:401,expired:401,replay:409,unknown:403,unsigned:401,checkout:403,wrongkey:401};
export async function startLab({uiPort=0,merchantPort=0,directoryPort=0}={}){
  const trusted = generateKeyPairSync('ed25519'), other = generateKeyPairSync('ed25519');
  const jwk=trusted.publicKey.export({format:'jwk'}), kid=thumb(jwk);
  const directory=createServer((req,res)=>req.url==='/keys'&&req.method==='GET'?json(res,200,{keys:[{...jwk,kid}]}):json(res,404,{}));
  const servers=[directory];
  try {
  const dp=await listen(directory,directoryPort);
  const directoryUrl='http://127.0.0.1:'+dp+'/keys';
  const nonces=new Map(), cache=new Map();
  let authority;
  async function resolveKey(keyId,trace){
    const entry=cache.get(keyId);
    if(entry&&entry.until>Date.now()){trace.push('Key cache hit');return entry.key;}
    trace.push('Fetch allowed local key directory over HTTP');
    const response=await fetch(directoryUrl,{redirect:'error',signal:AbortSignal.timeout(2000)});
    if(!response.ok)throw new Error('directory unavailable');
    const {keys}=await response.json();
    const key=keys.find(j=>j.kid===keyId&&j.kty==='OKP'&&j.crv==='Ed25519'&&thumb(j)===keyId);
    if(!key)throw new Error('key ID not found');
    const publicKey=createPublicKey({key,format:'jwk'});
    cache.set(keyId,{key:publicKey,until:Date.now()+30000});
    return publicKey;
  }
  const merchant=createServer(async(req,res)=>{
    const trace=['Merchant received request'];
    const result=(status,decision,verified=false)=>json(res,status,{decision,verified,trace});
    try{
      if(req.method!=='GET'||req.headers.host!==authority||!['/products','/checkout'].includes(req.url)||req.headers['content-length']||req.headers['transfer-encoding']) return result(400,'Unsupported request profile');
      for(const name of ['signature-agent','signature-input','signature']){
        if(req.headersDistinct[name]?.length!==1)return result(401,'Missing or duplicate signature field');
      }
      const agent=req.headers['signature-agent'];
      if(agent!=='sig1="'+ID+'"')return result(403,'Unknown agent directory');
      const input=req.headers['signature-input'];
      const sig=req.headers.signature;
      const match=input.startsWith('sig1=')&&profile.exec(input.slice(5));
      const sm=/^sig1=:([A-Za-z0-9+/]+={0,2}):$/.exec(sig);
      if(!match||!sm)return result(401,'Unsupported signature profile');
      const [,created,expires,nonce,keyId]=match;
      const t=now(),c=Number(created),e=Number(expires);
      if(!Number.isSafeInteger(c)||!Number.isSafeInteger(e)||c>t+5||e<=t||e<=c||e-c>60)return result(401,'Invalid signature lifetime');
      trace.push('Freshness check passed');
      const key=await resolveKey(keyId,trace);
      const reconstructed=base(req.method,authority,req.url,ID,input.slice(5));
      if(!verify(null,Buffer.from(reconstructed),key,Buffer.from(sm[1],'base64')))return result(401,'Signature verification failed');
      trace.push('Ed25519 signature verified');
      for(const [n,until] of nonces)if(until<=now())nonces.delete(n);
      if(e<=now())return result(401,'Signature expired during verification');
      // No await between check and set: atomic within this single Node process.
      if(nonces.has(nonce))return result(409,'Replay detected',true);
      if(nonces.size>=10000)return result(503,'Replay store full',true);
      nonces.set(nonce,e);trace.push('Nonce accepted');
      if(req.url==='/checkout')return result(403,'Verified agent; separate user purchase authorization required',true);
      trace.push('Merchant browse policy allows request');
      return result(200,'Demo catalog: Dell laptop $899',true);
    }catch(err){trace.push('Verification error: '+err.message);return result(401,'Verification failed');}
  });
  servers.push(merchant);
  const mp=await listen(merchant,merchantPort);authority='127.0.0.1:'+mp;
  async function run(scenario){
    if(!(Object.hasOwn(cases,scenario)))throw new Error('unknown scenario');
    const created=now()-(scenario==='expired'?120:0);
    const path=scenario==='checkout'?'/checkout':'/products';
    const keyId=scenario==='wrongkey'?'unknown-key':kid;
    const params=cover+';created='+created+';expires='+(created+60)+';nonce="'+randomUUID()+'";keyid="'+keyId+'";tag="web-bot-auth"';
    const signedBase=base('GET',authority,path,ID,params);
    const signature=sign(null,Buffer.from(signedBase),scenario==='forged'?other.privateKey:trusted.privateKey).toString('base64');
    const headers=scenario==='unsigned'?{}:{'Signature-Agent':'sig1="'+(scenario==='unknown'?'https://unknown.example/keys':ID)+'"','Signature-Input':'sig1='+params,'Signature':'sig1=:'+signature+':'};
    const sentPath=scenario==='tampered'?'/checkout':path;
    async function send(){const r=await fetch('http://'+authority+sentPath,{headers,signal:AbortSignal.timeout(4500)});return {status:r.status,...await r.json()};}
    const first=scenario==='replay'?await send():null;
    const response=await send();
    return {scenario,request:'GET '+sentPath+' HTTP/1.1\nHost: '+authority+'\n'+Object.entries(headers).map(([k,v])=>k+': '+v).join('\n'),signatureBase:scenario==='unsigned'?null:signedBase,directory:{keys:[{...jwk,kid}]},first,response};
  }
  const html=await readFile(new URL('../public/index.html',import.meta.url));
  const ui=createServer(async(req,res)=>{
    if(req.method!=='GET')return json(res,405,{error:'GET only'});
    if(req.url==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'"});return res.end(html);}
    const match=/^\/run\/([a-z]+)$/.exec(req.url);
    if(match&&Object.hasOwn(cases,match[1]))try{return json(res,200,await run(match[1]));}catch(err){return json(res,500,{error:err.message});}
    return json(res,404,{error:'not found'});
  });
  servers.push(ui);
  const up=await listen(ui,uiPort);
  return {url:'http://127.0.0.1:'+up,run,close:()=>Promise.all(servers.map(s=>new Promise(r=>s.close(r))))};
  }catch(err){for(const s of servers)s.close();throw err;}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const lab=await startLab({uiPort:8787,merchantPort:8788,directoryPort:8789});
  console.log('Open '+lab.url+' (Ctrl+C to stop)');
  for(const signal of ['SIGINT','SIGTERM'])process.once(signal,async()=>{await lab.close();process.exit(0);});
}
