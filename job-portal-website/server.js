"use strict";
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");
const cfg = require("./project.json");
const PORT = Number(process.env.PORT || 3000);
const DB_PATH = process.env.DB_PATH || path.join(__dirname, "data", "app.sqlite");
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
db.exec(`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, scope_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_logs (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, user_email TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, record_id TEXT, detail TEXT, created_at TEXT NOT NULL);`);
const quote = (s) => '"' + String(s).replace(/"/g, '""') + '"';
const resourceMap = new Map(cfg.resources.map(r => [r.key, r]));
function sqlType(field) { return field.type === 'number' ? 'REAL' : field.type === 'boolean' ? 'INTEGER' : 'TEXT'; }
for (const resource of cfg.resources) {
  const cols = resource.fields.map(field => `${quote(field.name)} ${sqlType(field)}`).join(', ');
  db.exec(`CREATE TABLE IF NOT EXISTS ${quote('rec_' + resource.key)} (id TEXT PRIMARY KEY, ${cols}, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, created_by TEXT NOT NULL);`);
  db.exec(`CREATE INDEX IF NOT EXISTS ${quote('idx_' + resource.key + '_created')} ON ${quote('rec_' + resource.key)}(created_at);`);
}
const now = () => new Date().toISOString();
const uuid = () => crypto.randomUUID();
function hashPassword(password, salt) { return crypto.scryptSync(password, salt, 64).toString('hex'); }
function verifyPassword(password, salt, expected) {
  const actual = Buffer.from(hashPassword(password, salt), 'hex');
  const target = Buffer.from(expected, 'hex');
  return actual.length === target.length && crypto.timingSafeEqual(actual, target);
}
function seed() {
  const existing = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (existing > 0) return;
  const insertUser = db.prepare('INSERT INTO users (id,email,name,role,password_salt,password_hash,scope_json,created_at) VALUES (?,?,?,?,?,?,?,?)');
  for (const user of cfg.seedUsers) {
    const salt = crypto.randomBytes(16).toString('hex');
    insertUser.run(uuid(), user.email.toLowerCase(), user.name, user.role, salt, hashPassword(user.password, salt), JSON.stringify(user.scope || {}), now());
  }
  for (const resource of cfg.resources) {
    const rows = cfg.seedData[resource.key] || [];
    const names = resource.fields.map(x => x.name);
    const stmt = db.prepare(`INSERT INTO ${quote('rec_' + resource.key)} (id,${names.map(quote).join(',')},created_at,updated_at,created_by) VALUES (${['?'].concat(names.map(() => '?'), ['?','?','?']).join(',')})`);
    for (const row of rows) {
      const values = names.map(name => row[name] === undefined ? null : (typeof row[name] === 'boolean' ? (row[name] ? 1 : 0) : row[name]));
      stmt.run(row.id || uuid(), ...values, now(), now(), 'system@demo.local');
    }
  }
  db.prepare('INSERT INTO audit_logs (id,user_id,user_email,action,resource,record_id,detail,created_at) VALUES (?,?,?,?,?,?,?,?)')
    .run(uuid(), 'system', 'system@demo.local', 'seeded', 'workspace', null, 'Demo records initialized. Replace demo data before production use.', now());
}
seed();
const sessions = new Map();
const loginAttempts = new Map();
function parseCookies(header='') { return Object.fromEntries(header.split(';').map(x => x.trim()).filter(Boolean).map(pair => { const i=pair.indexOf('='); return [decodeURIComponent(pair.slice(0,i)), decodeURIComponent(pair.slice(i+1))]; })); }
function getUser(req) {
  const token = parseCookies(req.headers.cookie || '').sid;
  if (!token) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const row = db.prepare('SELECT s.expires_at,u.id,u.email,u.name,u.role,u.scope_json FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?').get(tokenHash);
  if (!row || new Date(row.expires_at) <= new Date()) { if (row) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(tokenHash); return null; }
  return { id: row.id, email: row.email, name: row.name, role: row.role, scope: JSON.parse(row.scope_json || '{}') };
}
function send(res, status, payload, extra={}) {
  const body = Buffer.from(JSON.stringify(payload));
  res.writeHead(status, {'Content-Type':'application/json; charset=utf-8','Content-Length':body.length,'Cache-Control':'no-store',...extra}); res.end(body);
}
function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
}
async function readBody(req) {
  let raw=''; for await (const chunk of req) { raw += chunk; if (raw.length > 2_000_000) throw new Error('Request body is too large.'); }
  if (!raw) return {}; try { return JSON.parse(raw); } catch { throw new Error('Request body must be valid JSON.'); }
}
function audit(user, action, resource, recordId, detail='') {
  db.prepare('INSERT INTO audit_logs (id,user_id,user_email,action,resource,record_id,detail,created_at) VALUES (?,?,?,?,?,?,?,?)')
    .run(uuid(), user?.id || 'system', user?.email || 'system', action, resource, recordId || null, String(detail).slice(0,500), now());
}
function allRows(resource) {
  const meta = resourceMap.get(resource); if (!meta) throw new Error('Unknown resource.');
  const rows = db.prepare(`SELECT * FROM ${quote('rec_' + resource)} ORDER BY updated_at DESC`).all();
  return rows.map(row => { const out={id:row.id,createdAt:row.created_at,updatedAt:row.updated_at,createdBy:row.created_by}; for (const field of meta.fields) { const v=row[field.name]; out[field.name]=field.type==='boolean' ? Boolean(v) : v; } return out; });
}
function roleAllowed(user, roles) { return roles.includes(user.role); }
function isAdmin(user) { return cfg.adminRoles.includes(user.role); }
function findRow(resource,id) { return allRows(resource).find(r => r.id === id) || null; }
function canRead(user, resource, row) {
  if (!user) return false;
  if (isAdmin(user)) return true;
  const meta=resourceMap.get(resource); if (!meta || !meta.readRoles.includes(user.role)) return false;
  const equal = (key, value) => String(row[key] ?? '').toLowerCase() === String(value ?? '').toLowerCase();
  switch (meta.visibility) {
    case 'public': return !row.status || !['Draft','Closed','Suspended','Archived'].includes(String(row.status));
    case 'own':
      if (equal('ownerEmail',user.email) || equal('employeeEmail',user.email) || equal('candidateEmail',user.email) || equal('customerEmail',user.email) || equal('studentEmail',user.email) || equal('userEmail',user.email) || equal('authorEmail',user.email)) return true;
      if (user.role==='employee' && resource==='employees' && equal('email',user.email)) return true;
      if (user.role==='department_manager') { const employeeEmail=resource==='employees'?row.email:row.employeeEmail; if (employeeEmail) { const employee=allRows('employees').find(x=>x.email===employeeEmail); if (employee && employee.manager===user.name) return true; } }
      if (user.role==='employer' && resource==='applications') { const job=findRow('jobs',row.jobId); return equal('companyId',user.scope.companyId) || (job && job.employerEmail===user.email); }
      if (user.role==='company_hr' && ['attendance','deliverables','evaluations','stipendRecords','certificates','onboardingTasks'].includes(resource)) return equal('companyId',user.scope.companyId);
      if (user.role==='coordinator' && resource==='certificates') return equal('institutionId',user.scope.institutionId);
      if (user.role==='restaurant_operator' && resource==='orders') return equal('restaurantId',user.scope.restaurantId) || equal('deliveryEmail',user.email);
      if (user.role==='restaurant_operator' && resource==='menuItems') return equal('restaurantId',user.scope.restaurantId);
      if (user.role==='delivery_operator' && resource==='orders') return equal('deliveryEmail',user.email);
      if (user.role==='company_hr' && (resource==='applications'||resource==='allocations')) return equal('companyId',user.scope.companyId);
      if (user.role==='mentor' && ['allocations','attendance','deliverables','evaluations'].includes(resource)) return equal('mentorEmail',user.email);
      if (user.role==='coordinator' && resource!=='certificates') return equal('institutionId',user.scope.institutionId);
      if (user.role==='employee' && resource==='announcements') return true;
      return false;
    case 'workspace': return !row.workspaceId || row.workspaceId===user.scope.workspaceId;
    case 'company': return (user.role==='company_hr' ? row.hrEmail===user.email || row.id===user.scope.companyId : ['student','mentor','coordinator','super_admin'].includes(user.role));
    case 'institution': return user.role==='coordinator' ? row.coordinatorEmail===user.email || row.id===user.scope.institutionId : ['student','company_hr','mentor'].includes(user.role);
    default: return true;
  }
}
function canCreate(user, resource) { const m=resourceMap.get(resource); return !!m && (isAdmin(user) || m.writeRoles.includes(user.role)); }
function canUpdate(user, resource, row) {
  const m=resourceMap.get(resource); if (!m || !canRead(user,resource,row)) return false;
  if (isAdmin(user)) return true;
  if (!m.writeRoles.includes(user.role)) return false;
  if (resource==='tasks' && user.role==='contributor') return row.assigneeEmail===user.email;
  if (resource==='attendance' && user.role==='student') return row.studentEmail===user.email && row.status==='Correction requested';
  if (resource==='applications' && user.role==='candidate') return row.candidateEmail===user.email && ['Submitted','New','Reviewing'].includes(row.status);
  return true;
}
function canDelete(user, resource, row) { const m=resourceMap.get(resource); return !!m && (isAdmin(user) || (m.deleteRoles.includes(user.role) && canRead(user,resource,row))); }
function normalizeValue(field, value) {
  if (value === '' || value === undefined) return null;
  if (field.type==='number') { const n=Number(value); if (!Number.isFinite(n)) throw new Error(`${field.label} must be a valid number.`); return n; }
  if (field.type==='boolean') return value===true || value==='true' || value===1 || value==='1' ? 1 : 0;
  if (field.options && !field.options.includes(value)) throw new Error(`${field.label} has an invalid value.`);
  const str=String(value); if (str.length>5000) throw new Error(`${field.label} is too long.`); return str;
}
function sanitizeRecord(resource, input, user, existing=null) {
  const meta=resourceMap.get(resource); if (!meta) throw new Error('Unknown resource.');
  const out={};
  for (const field of meta.fields) {
    const value = Object.prototype.hasOwnProperty.call(input,field.name) ? input[field.name] : (existing ? existing[field.name] : field.default);
    if (value===undefined) { if (field.required && !existing) throw new Error(`${field.label} is required.`); continue; }
    out[field.name]=normalizeValue(field,value);
    if (field.required && (out[field.name]===null || out[field.name]==='')) throw new Error(`${field.label} is required.`);
  }
  // Identity and tenancy values are always assigned by the server.
  const forced = {
    employeeEmail: ['employee@peoplecore.demo',''], candidateEmail: ['candidate@talentbridge.demo',''],
  };
  if (resource==='leaveRequests' && user.role==='employee') out.employeeEmail=user.email;
  if (resource==='applications' && user.role==='candidate') out.candidateEmail=user.email;
  if (resource==='savedJobs' && user.role==='candidate') out.candidateEmail=user.email;
  if (resource==='orders' && user.role==='customer') { out.customerEmail=user.email; out.customerName=user.name; }
  if (resource==='addresses' && user.role==='customer') out.customerEmail=user.email;
  if (resource==='reviews' && user.role==='customer') out.customerEmail=user.email;
  if (resource==='tasks' && user.role==='contributor') out.assigneeEmail=user.email;
  if (resource==='timeEntries' && user.role!=='owner' && user.role!=='manager') out.userEmail=user.email;
  if (resource==='applications' && user.role==='student') out.studentEmail=user.email;
  if (resource==='attendance' && user.role==='student') out.studentEmail=user.email;
  if (resource==='deliverables' && user.role==='student') out.studentEmail=user.email;
  if (resource==='evaluations' && user.role==='student') out.studentEmail=user.email;
  if (resource==='stipendRecords' && user.role==='student') out.studentEmail=user.email;
  if (resource==='certificates' && user.role==='student') out.studentEmail=user.email;
  if (resource==='onboardingTasks' && user.role==='student') out.studentEmail=user.email;
  if (resource==='opportunities' && user.role==='company_hr') out.hrEmail=user.email;
  if (resource==='jobs' && user.role==='employer') { out.employerEmail=user.email; out.companyId=out.companyId || user.scope.companyId; }
  if (resource==='menuItems' && user.role==='restaurant_operator') out.restaurantId=user.scope.restaurantId;
  if (resource==='restaurants' && user.role==='restaurant_operator') out.operatorEmail=user.email;
  if (resource==='projects' || ['tasks','milestones','comments','timeEntries','risks'].includes(resource)) out.workspaceId=out.workspaceId || user.scope.workspaceId || 'orbit-demo';
  if (resource==='opportunities' && user.role==='company_hr') out.companyId=user.scope.companyId;
  if (resource==='applications' && user.role==='company_hr') out.companyId=user.scope.companyId;
  if (resource==='allocations' && user.role==='company_hr') out.companyId=user.scope.companyId;
  if (resource==='allocations' && user.role==='mentor') out.mentorEmail=user.email;
  if (resource==='attendance' && user.role==='mentor') out.mentorEmail=user.email;
  if (resource==='deliverables' && user.role==='mentor') out.mentorEmail=user.email;
  if (resource==='evaluations' && user.role==='mentor') out.mentorEmail=user.email;
  return out;
}
function csvEscape(v) { const s=String(v ?? ''); return '"'+s.replace(/"/g,'""')+'"'; }
function visibleRows(user, resource) { return allRows(resource).filter(row=>canRead(user,resource,row)); }
function overview(user) {
  const metrics=cfg.resources.map(meta=>({key:meta.key,label:meta.label,count:visibleRows(user,meta.key).length,icon:meta.icon}));
  const relevant=db.prepare('SELECT action,resource,record_id,detail,created_at,user_email FROM audit_logs ORDER BY created_at DESC LIMIT 12').all();
  const activity=relevant.filter(x=>isAdmin(user)||x.user_email===user.email).slice(0,8);
  return {metrics,activity,role:user.role,workspace:cfg.short};
}
const mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.svg':'image/svg+xml'};
async function handle(req,res) {
  securityHeaders(res);
  const url=new URL(req.url,'http://localhost');
  const pathname=decodeURIComponent(url.pathname);
  if (pathname.startsWith('/api/')) {
    if (req.headers.origin) { const origin=new URL(req.headers.origin).host; const host=req.headers.host; if (origin!==host) return send(res,403,{error:'Cross-origin request blocked.'}); }
    if (req.method==='GET' && pathname==='/api/config') {
      const publicCfg={name:cfg.name,short:cfg.short,description:cfg.description,tagline:cfg.tagline,theme:cfg.theme,roles:cfg.roles,demoAccounts:cfg.demoAccounts,resources:cfg.resources.map(({key,label,icon,fields,columns,description,readRoles})=>({key,label,icon,fields,columns,description,readRoles})),homeResource:cfg.homeResource};
      return send(res,200,publicCfg);
    }
    if (req.method==='POST' && pathname==='/api/login') {
      const ip=req.socket.remoteAddress||'local'; const bucket=loginAttempts.get(ip)||{n:0,until:Date.now()+600000};
      if (bucket.until<Date.now()) {bucket.n=0;bucket.until=Date.now()+600000;}
      if (bucket.n>=8) return send(res,429,{error:'Too many sign-in attempts. Try again in ten minutes.'});
      let body; try { body=await readBody(req); } catch(e){return send(res,400,{error:e.message});}
      const userRow=db.prepare('SELECT * FROM users WHERE email=?').get(String(body.email||'').toLowerCase().trim());
      if (!userRow || !verifyPassword(String(body.password||''),userRow.password_salt,userRow.password_hash)) { bucket.n++; loginAttempts.set(ip,bucket); return send(res,401,{error:'Email or password is incorrect.'}); }
      loginAttempts.delete(ip);
      const token=crypto.randomBytes(32).toString('base64url'); const tokenHash=crypto.createHash('sha256').update(token).digest('hex');
      const expires=new Date(Date.now()+8*60*60*1000).toISOString();
      db.prepare('INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)').run(tokenHash,userRow.id,expires);
      const user={id:userRow.id,email:userRow.email,name:userRow.name,role:userRow.role,scope:JSON.parse(userRow.scope_json||'{}')};
      audit(user,'signed_in','session',null,'Signed in');
      return send(res,200,{user},{'Set-Cookie':`sid=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800`});
    }
    if (req.method==='POST' && pathname==='/api/logout') {
      const token=parseCookies(req.headers.cookie||'').sid;
      if (token) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(crypto.createHash('sha256').update(token).digest('hex'));
      return send(res,200,{ok:true},{'Set-Cookie':'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'});
    }
    const user=getUser(req);
    if (pathname==='/api/session' && req.method==='GET') return send(res,200,{user:user?{id:user.id,email:user.email,name:user.name,role:user.role,scope:user.scope}:null});
    if (!user) return send(res,401,{error:'Sign in to continue.'});
    if (pathname==='/api/overview' && req.method==='GET') return send(res,200,overview(user));
    if (pathname==='/api/audit' && req.method==='GET') {
      if (!isAdmin(user)) return send(res,403,{error:'Only platform administrators can view the audit log.'});
      return send(res,200,{items:db.prepare('SELECT id,user_email,action,resource,record_id,detail,created_at FROM audit_logs ORDER BY created_at DESC LIMIT 200').all()});
    }
    const exportMatch=pathname.match(/^\/api\/export\/([a-zA-Z0-9]+)\.csv$/);
    if (exportMatch && req.method==='GET') {
      const resource=exportMatch[1]; if (!resourceMap.has(resource)) return send(res,404,{error:'Unknown resource.'});
      const meta=resourceMap.get(resource); const rows=visibleRows(user,resource); const lines=[meta.fields.map(x=>csvEscape(x.label)).join(','),...rows.map(row=>meta.fields.map(x=>csvEscape(row[x.name])).join(','))];
      res.writeHead(200,{'Content-Type':'text/csv; charset=utf-8','Content-Disposition':`attachment; filename="${resource}-export.csv"`,'Cache-Control':'no-store'}); return res.end('\uFEFF'+lines.join('\r\n'));
    }
    const listMatch=pathname.match(/^\/api\/records\/([a-zA-Z0-9]+)$/);
    if (listMatch && req.method==='GET') {
      const resource=listMatch[1]; if (!resourceMap.has(resource)) return send(res,404,{error:'Unknown resource.'});
      let rows=visibleRows(user,resource); const q=(url.searchParams.get('q')||'').toLowerCase(); const status=url.searchParams.get('status');
      if (q) rows=rows.filter(row=>Object.values(row).some(value=>String(value??'').toLowerCase().includes(q)));
      if (status) rows=rows.filter(row=>String(row.status||'')===status);
      const total=rows.length; const limit=Math.min(100,Math.max(1,Number(url.searchParams.get('limit')||100))); const offset=Math.max(0,Number(url.searchParams.get('offset')||0));
      return send(res,200,{items:rows.slice(offset,offset+limit),total,limit,offset});
    }
    if (listMatch && req.method==='POST') {
      const resource=listMatch[1]; const meta=resourceMap.get(resource); if (!meta) return send(res,404,{error:'Unknown resource.'});
      if (!canCreate(user,resource)) return send(res,403,{error:'Your role cannot create this record.'});
      let body; try { body=await readBody(req); } catch(e){return send(res,400,{error:e.message});}
      try {
        if (resource==='orders' && Array.isArray(body.items)) {
          if (user.role!=='customer' && !isAdmin(user)) return send(res,403,{error:'Only customers can place orders.'});
          let total=0,summary=[]; for (const item of body.items) { const menu=findRow('menuItems',item.menuItemId); if (!menu || !menu.available) throw new Error('One or more menu items are unavailable.'); const qty=Math.max(1,Math.min(20,Number(item.quantity)||1)); total+=Number(menu.price)*qty; summary.push(`${qty} × ${menu.name}`); }
          if (!summary.length) throw new Error('Add at least one item before checkout.');
          body={orderCode:'CM-'+String(Date.now()).slice(-6),customerEmail:user.email,customerName:user.name,restaurantId:body.restaurantId,restaurantName:body.restaurantName||'Restaurant',itemsSummary:summary.join(', '),total:Math.round((total+49)*100)/100,deliveryAddress:body.deliveryAddress||'Address to be confirmed',status:'Placed',paymentMethod:body.paymentMethod==='Demo payment'?'Demo payment':'Cash on delivery',placedAt:now().slice(0,16),deliveryEmail:null};
        }
        const data=sanitizeRecord(resource,body,user); const id=uuid(); const names=meta.fields.map(x=>x.name); const values=names.map(n=>data[n]===undefined?null:data[n]);
        const stmt=db.prepare(`INSERT INTO ${quote('rec_'+resource)} (id,${names.map(quote).join(',')},created_at,updated_at,created_by) VALUES (${['?'].concat(names.map(()=>'?'),['?','?','?']).join(',')})`);
        stmt.run(id,...values,now(),now(),user.email); audit(user,'created',resource,id,`${meta.label} record created`); return send(res,201,{item:findRow(resource,id)});
      } catch(e) { return send(res,400,{error:e.message}); }
    }
    const itemMatch=pathname.match(/^\/api\/records\/([a-zA-Z0-9]+)\/([a-f0-9-]+)$/i);
    if (itemMatch) {
      const resource=itemMatch[1], id=itemMatch[2]; const meta=resourceMap.get(resource); if (!meta) return send(res,404,{error:'Unknown resource.'});
      const existing=findRow(resource,id); if (!existing || !canRead(user,resource,existing)) return send(res,404,{error:'Record not found.'});
      if (req.method==='PATCH') {
        if (!canUpdate(user,resource,existing)) return send(res,403,{error:'Your role cannot update this record.'});
        let body; try { body=await readBody(req); } catch(e){return send(res,400,{error:e.message});}
        try {
          const data=sanitizeRecord(resource,body,user,existing); const keys=meta.fields.map(x=>x.name); const set=keys.map(k=>`${quote(k)}=?`).join(',');
          db.prepare(`UPDATE ${quote('rec_'+resource)} SET ${set},updated_at=? WHERE id=?`).run(...keys.map(k=>data[k]===undefined?existing[k]:data[k]),now(),id);
          audit(user,'updated',resource,id,`${meta.label} record updated`); return send(res,200,{item:findRow(resource,id)});
        } catch(e) { return send(res,400,{error:e.message}); }
      }
      if (req.method==='DELETE') {
        if (!canDelete(user,resource,existing)) return send(res,403,{error:'Your role cannot delete this record.'});
        db.prepare(`DELETE FROM ${quote('rec_'+resource)} WHERE id=?`).run(id); audit(user,'deleted',resource,id,`${meta.label} record removed`); return send(res,200,{ok:true});
      }
    }
    return send(res,404,{error:'API route not found.'});
  }
  // Static application files
  let filePath=pathname==='/'?'/index.html':pathname;
  const resolved=path.resolve(__dirname,'public','.'+filePath);
  if (!resolved.startsWith(path.resolve(__dirname,'public')+path.sep)) { res.writeHead(403); return res.end('Forbidden'); }
  fs.readFile(resolved,(err,data)=>{
    if (err) { res.writeHead(404,{'Content-Type':'text/plain; charset=utf-8'}); return res.end('Not found'); }
    res.writeHead(200,{'Content-Type':mime[path.extname(resolved)]||'application/octet-stream','Cache-Control':path.basename(resolved)==='index.html'?'no-cache':'public, max-age=300'}); res.end(data);
  });
}
const server=http.createServer((req,res)=>{handle(req,res).catch(err=>{console.error(err); if (!res.headersSent) send(res,500,{error:'Unexpected server error.'}); else res.end();});});
server.listen(PORT,()=>console.log(`${cfg.short} ready at http://localhost:${PORT}`));
function shutdown(){server.close(()=>{db.close();process.exit(0);});}
process.on('SIGINT',shutdown); process.on('SIGTERM',shutdown);
