"use strict";
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { mkdtempSync, rmSync } = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const port = 41000 + Math.floor(Math.random()*10000);
const dir = mkdtempSync(path.join(os.tmpdir(),'vinix-test-'));
const dbPath = path.join(dir,'test.sqlite');
let child, cookie='';
const base = `http://127.0.0.1:${port}`;
async function waitReady(){for(let i=0;i<80;i++){try{const r=await fetch(base+'/api/config');if(r.ok)return;}catch{} await new Promise(r=>setTimeout(r,100));}throw new Error('server did not start');}
test('API authentication, persistence, role-aware overview and record creation', async t=>{
 child=spawn(process.execPath,['server.js'],{cwd:process.cwd(),env:{...process.env,PORT:String(port),DB_PATH:dbPath},stdio:'ignore'});
 t.after(()=>{child?.kill('SIGTERM');rmSync(dir,{recursive:true,force:true});});
 await waitReady();
 const cfg=await (await fetch(base+'/api/config')).json(); assert.ok(cfg.resources.length>=4);
 const login=await fetch(base+'/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:cfg.demoAccounts[0].email,password:'Demo@1234'})});
 assert.equal(login.status,200); cookie=login.headers.get('set-cookie').split(';')[0];
 const session=await fetch(base+'/api/session',{headers:{cookie}}); assert.ok((await session.json()).user);
 const overview=await fetch(base+'/api/overview',{headers:{cookie}}); assert.equal(overview.status,200); assert.ok((await overview.json()).metrics.length>=4);
 if(cfg.theme==='food' && cfg.demoAccounts.some(a=>a.role==='Customer')) {
  const menuResponse=await fetch(base+'/api/records/menuItems',{headers:{cookie}}); const menu=(await menuResponse.json()).items; const item=menu.find(x=>x.available); assert.ok(item);
  const orderResponse=await fetch(base+'/api/records/orders',{method:'POST',headers:{'content-type':'application/json',cookie},body:JSON.stringify({restaurantId:item.restaurantId,items:[{menuItemId:item.id,quantity:2}],deliveryAddress:'Test address, Pune',paymentMethod:'Cash on delivery'})}); assert.equal(orderResponse.status,201); const order=(await orderResponse.json()).item; assert.equal(order.customerEmail,cfg.demoAccounts.find(a=>a.role==='Customer').email); assert.ok(order.total>0);
 }
 const writable=cfg.resources.find(x=>x.fields.some(f=>f.required)); const body={}; for(const field of writable.fields){ if(field.required){body[field.name]=field.type==='select'?field.options[0]:field.type==='number'?1:field.type==='boolean'?true:field.type==='date'?'2026-12-26':'Test value';}}
 // Select a resource writable by the first demo account; fallback to verifying read access only.
 let created=false; for(const meta of cfg.resources){const data={};for(const f of meta.fields){if(f.required)data[f.name]=f.type==='select'?f.options[0]:f.type==='number'?1:f.type==='boolean'?true:f.type==='date'?'2026-12-26':'Test value';}
  const response=await fetch(base+`/api/records/${meta.key}`,{method:'POST',headers:{'content-type':'application/json',cookie},body:JSON.stringify(data)});
  if(response.status===201){created=true;const list=await fetch(base+`/api/records/${meta.key}`,{headers:{cookie}});assert.equal(list.status,200);break;}
 }
 assert.ok(created,'at least one demo role should be able to create a record');
 if(cfg.theme==='hr') {
  const employeeCookie=await authCookie('employee@peoplecore.demo'); const ownEmployees=await jsonWithCookie('/api/records/employees',employeeCookie); assert.equal(ownEmployees.items.length,1); assert.equal(ownEmployees.items[0].email,'employee@peoplecore.demo');
 }
 if(cfg.theme==='jobs') {
  const recruiterCookie=await authCookie('recruiter@talentbridge.demo'); const recruiterApps=await jsonWithCookie('/api/records/applications',recruiterCookie); assert.ok(recruiterApps.items.length>=1); assert.ok(recruiterApps.items.every(x=>x.companyId==='tb-northstar'));
 }
 if(cfg.theme==='food') {
  const restaurantCookie=await authCookie('restaurant@cravemarket.demo'); const restaurantOrders=await jsonWithCookie('/api/records/orders',restaurantCookie); assert.ok(restaurantOrders.items.every(x=>x.restaurantId==='rest-rohan'));
 }
 if(cfg.theme==='pm') {
  const stakeholderCookie=await authCookie('stakeholder@orbit.demo'); const noCreate=await fetch(base+'/api/records/tasks',{method:'POST',headers:{'content-type':'application/json',cookie:stakeholderCookie},body:JSON.stringify({title:'Should be blocked'})}); assert.equal(noCreate.status,403);
 }
 if(cfg.theme==='intern') {
  const studentCookie=await authCookie('student@internflow.demo'); const ownAllocations=await jsonWithCookie('/api/records/allocations',studentCookie); assert.ok(ownAllocations.items.length>=1); assert.ok(ownAllocations.items.every(x=>x.studentEmail==='student@internflow.demo'));
 }
 const unauth=await fetch(base+'/api/overview');assert.equal(unauth.status,401);
});
async function authCookie(email){const response=await fetch(base+'/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email,password:'Demo@1234'})});assert.equal(response.status,200);return response.headers.get('set-cookie').split(';')[0];}
async function jsonWithCookie(path,cookie){const response=await fetch(base+path,{headers:{cookie}});assert.equal(response.status,200);return response.json();}
