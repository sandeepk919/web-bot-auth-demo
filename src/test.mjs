import assert from 'node:assert/strict';
import {startLab,cases} from './lab.mjs';
const lab=await startLab();
try{
  const page=await fetch(lab.url);assert.equal(page.status,200);assert.match(await page.text(),/Web Bot Auth Lab/);
  console.log('PASS browser lab HTML route');
  for(const [scenario,status] of Object.entries(cases)){
    const r=await fetch(lab.url+'/run/'+scenario);assert.equal(r.status,200);
    const data=await r.json(); assert.equal(data.response.status,status,scenario);
    assert.equal(data.response.verified,['valid','replay','checkout'].includes(scenario),scenario);
    if(scenario==='replay')assert.equal(data.first.status,200);
    console.log('PASS '+scenario+' -> '+status+' '+data.response.decision);
  }
  assert.equal((await fetch(lab.url+'/run/nope')).status,404);
  console.log('PASS invalid scenario route');
  console.log('11 checks passed (9 security scenarios + 2 interface checks).');
}finally{await lab.close();}
