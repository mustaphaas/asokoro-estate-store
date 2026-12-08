interface Env { DB: D1Database; BOOTSTRAP_TOKEN?: string }
type User = {id:string;name:string;email:string;role:string};
type Ctx = {user:User; token:string};
const json=(data:unknown,status=200)=>Response.json(data,{status,headers:{"Cache-Control":"no-store"}});
const fail=(message:string,status=400)=>json({error:message},status);
const uid=()=>crypto.randomUUID();
const enc=new TextEncoder();
const hex=(a:ArrayBuffer|Uint8Array)=>Array.from(new Uint8Array(a)).map(v=>v.toString(16).padStart(2,"0")).join("");
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
async function digest(v:string){return hex(await crypto.subtle.digest("SHA-256",enc.encode(v)));}
async function hashPassword(password:string,salt:string){
 const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
 return hex(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(salt),iterations:310000},key,256));
}
const goodPassword=(v:unknown):v is string=>typeof v==="string"&&v.length>=12&&v.length<=128;
function cookie(req:Request){return req.headers.get("Cookie")?.split(";").map(s=>s.trim()).find(s=>s.startsWith("session="))?.slice(8)||"";}
function sameOrigin(req:Request){
 const origin=req.headers.get("Origin");if(!origin)return true;
 return origin===new URL(req.url).origin;
}
function authCookie(value:string,maxAge:number){return "session="+value+"; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age="+maxAge;}
async function getUser(req:Request,db:D1Database):Promise<Ctx|null>{
 const token=cookie(req);if(!token||!/^[0-9a-f]{64}$/.test(token))return null;
 const user=await db.prepare("SELECT u.id,u.name,u.email,u.role FROM sessions s JOIN users u ON s.user_id=u.id WHERE s.token_hash=? AND s.expires_at>datetime('now') AND u.enabled=1").bind(await digest(token)).first<User>();
 return user?{user,token}:null;
}
const roles=(c:Ctx,...r:string[])=>r.includes(c.user.role);
const str=(x:unknown,max=200)=>typeof x==="string"?x.trim().slice(0,max):"";
const positive=(x:unknown)=>typeof x==="number"&&Number.isFinite(x)&&x>0;
const nonnegative=(x:unknown)=>typeof x==="number"&&Number.isFinite(x)&&x>=0;
async function body(req:Request):Promise<Record<string,any>>{
 const type=req.headers.get("content-type")||"";if(!type.includes("application/json"))throw new Error("JSON body required");
 const raw=await req.text();if(raw.length>30000)throw new Error("Request too large");
 const parsed=JSON.parse(raw);if(!parsed||Array.isArray(parsed)||typeof parsed!=="object")throw new Error("Invalid request body");
 return parsed;
}
async function list(db:D1Database,sql:string,...params:unknown[]){return (await db.prepare(sql).bind(...params).all()).results;}
async function run(db:D1Database,sql:string,...params:unknown[]){return db.prepare(sql).bind(...params).run();}
function csv(rows:Record<string,unknown>[]){
 const keys=rows.length?Object.keys(rows[0]):["No records"];
 const escape=(v:unknown)=>'"'+String(v??"").replace(/^[=+\-@\t\r]/,"' $&").replace(/"/g,'""')+'"';
 return [keys.map(escape).join(","),...rows.map(r=>keys.map(k=>escape(r[k])).join(","))].join("\r\n");
}
export default {
 async fetch(request:Request,env:Env):Promise<Response>{
  const url=new URL(request.url);if(!url.pathname.startsWith("/api/"))return fail("Not found",404);
  if(!env.DB)return fail("Database not configured",503);
  const path=url.pathname.slice(5),method=request.method;
  try{
   if(method!=="GET"&&!sameOrigin(request))return fail("Invalid request origin",403);
   if(path==="health"&&method==="GET")return json({ok:true,service:"asokoro-store"});
   if(path==="setup/status"&&method==="GET"){
    const r=await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first<{n:number}>();return json({needsSetup:!r?.n});
   }
   if(path==="setup"&&method==="POST"){
    const b=await body(request);const token=str(b.token,256);
    if(!env.BOOTSTRAP_TOKEN||token!==env.BOOTSTRAP_TOKEN||!goodPassword(b.password)||!str(b.name)||!str(b.email).includes("@"))return fail("Invalid setup details",403);
    const id=uid(),salt=random(),ph=await hashPassword(b.password,salt);
    try{await run(env.DB,"INSERT INTO users(id,name,email,role,password_hash,salt) SELECT ?,?,?,'admin',?,? WHERE NOT EXISTS (SELECT 1 FROM users)",id,str(b.name),str(b.email).toLowerCase(),ph,salt);}catch{return fail("Initialization failed",409);}
    return json({ok:true});
   }
   if(path==="login"&&method==="POST"){
    const b=await body(request);const email=str(b.email).toLowerCase();
    const record=await env.DB.prepare("SELECT * FROM users WHERE email=? AND enabled=1").bind(email).first<any>();
    const check=await hashPassword(str(b.password,128),record?.salt||"0".repeat(64));
    if(!record||check!==record.password_hash)return fail("Invalid credentials",401);
    const token=random(),expires=new Date(Date.now()+8*3600000).toISOString().replace("T"," ").slice(0,19);
    await run(env.DB,"INSERT INTO sessions(token_hash,user_id,expires_at) VALUES (?,?,?)",await digest(token),record.id,expires);
    return new Response(JSON.stringify({user:{id:record.id,name:record.name,email:record.email,role:record.role}}),{headers:{"Content-Type":"application/json","Cache-Control":"no-store","Set-Cookie":authCookie(token,8*3600)}});
   }
   const ctx=await getUser(request,env.DB);
   if(!ctx)return fail("Please sign in",401);
   if(path==="me"&&method==="GET")return json({user:ctx.user});
   if(path==="logout"&&method==="POST"){
    await run(env.DB,"DELETE FROM sessions WHERE token_hash=?",await digest(ctx.token));
    return new Response(JSON.stringify({ok:true}),{headers:{"Content-Type":"application/json","Set-Cookie":authCookie("",0)}});
   }
   if(path==="dashboard"&&method==="GET"){
    const [materials,buildings,suppliers,pending,low,valuation]=await Promise.all([
     env.DB.prepare("SELECT COUNT(*) n FROM materials").first<{n:number}>(),
     env.DB.prepare("SELECT COUNT(*) n FROM buildings").first<{n:number}>(),
     env.DB.prepare("SELECT COUNT(*) n FROM suppliers").first<{n:number}>(),
     env.DB.prepare("SELECT COUNT(*) n FROM requisitions WHERE status='pending'").first<{n:number}>(),
     env.DB.prepare("SELECT COUNT(*) n FROM materials WHERE stock<=min_stock").first<{n:number}>(),
     env.DB.prepare("SELECT COALESCE(SUM(stock*unit_cost),0) n FROM materials").first<{n:number}>()
    ]);
    return json({materials:materials?.n||0,buildings:buildings?.n||0,suppliers:suppliers?.n||0,pending:pending?.n||0,low:low?.n||0,valuation:valuation?.n||0});
   }
   if(method==="GET"){
    const queries:Record<string,string>={
     materials:"SELECT * FROM materials ORDER BY name",
     buildings:"SELECT * FROM buildings ORDER BY name",
     suppliers:"SELECT * FROM suppliers ORDER BY name",
     requisitions:"SELECT r.*,b.name building,u.name requester,(SELECT COUNT(*) FROM requisition_lines l WHERE l.requisition_id=r.id) line_count FROM requisitions r JOIN buildings b ON r.building_id=b.id JOIN users u ON r.requested_by=u.id ORDER BY r.created_at DESC LIMIT 500",
     receipts:"SELECT r.*,m.name material,s.name supplier,b.name building,u.name created_by_name FROM receipts r JOIN materials m ON r.material_id=m.id LEFT JOIN suppliers s ON r.supplier_id=s.id LEFT JOIN buildings b ON r.building_id=b.id JOIN users u ON r.created_by=u.id ORDER BY r.created_at DESC LIMIT 500",
     movements:"SELECT v.*,m.name material,b.name building,u.name performed_by_name FROM stock_movements v JOIN materials m ON v.material_id=m.id LEFT JOIN buildings b ON v.building_id=b.id JOIN users u ON v.performed_by=u.id ORDER BY v.created_at DESC LIMIT 1000",
     users:"SELECT id,name,email,role,enabled,created_at FROM users ORDER BY created_at DESC"
    };
    if(path==="users"&&!roles(ctx,"admin"))return fail("Forbidden",403);
    if(queries[path]){
     const rows=await list(env.DB,queries[path]);
     if(url.searchParams.get("format")==="csv"){
      return new Response(csv(rows as Record<string,unknown>[]),{headers:{"Content-Type":"text/csv; charset=utf-8","Content-Disposition":"attachment; filename="+path+".csv"}});
     }
     return json({rows});
    }
    if(path.startsWith("requisitions/")&&path.endsWith("/lines")){
     const id=path.split("/")[1];
     const reqRow=await env.DB.prepare("SELECT id FROM requisitions WHERE id=?").bind(id).first();
     if(!reqRow)return fail("Not found",404);
     return json({rows:await list(env.DB,"SELECT l.*,m.name material,m.unit,m.stock FROM requisition_lines l JOIN materials m ON l.material_id=m.id WHERE l.requisition_id=?",id)});
    }
   }
   if(method==="POST"){
    const b=await body(request);
    if(path==="buildings"||path==="suppliers"||path==="materials"){
     if(!roles(ctx,"admin","manager"))return fail("Forbidden",403);
     if(!str(b.name))return fail("Name required");
     if(path==="buildings"){await run(env.DB,"INSERT INTO buildings(id,name,location) VALUES (?,?,?)",uid(),str(b.name),str(b.location));return json({ok:true},201);}
     if(path==="suppliers"){await run(env.DB,"INSERT INTO suppliers(id,name,contact,phone) VALUES (?,?,?,?)",uid(),str(b.name),str(b.contact),str(b.phone));return json({ok:true},201);}
     if(!str(b.sku)||!str(b.unit)||!nonnegative(b.unit_cost)||!nonnegative(b.min_stock))return fail("Invalid material details");
     await run(env.DB,"INSERT INTO materials(id,sku,name,category,unit,unit_cost,min_stock) VALUES (?,?,?,?,?,?,?)",uid(),str(b.sku),str(b.name),str(b.category)||"General",str(b.unit),b.unit_cost,b.min_stock);
     return json({ok:true},201);
    }
    if(path==="users"){
     if(!roles(ctx,"admin"))return fail("Forbidden",403);
     if(!str(b.name)||!str(b.email).includes("@")||!goodPassword(b.password)||!["admin","manager","storekeeper","viewer"].includes(b.role))return fail("Invalid user details");
     const salt=random();await run(env.DB,"INSERT INTO users(id,name,email,role,password_hash,salt) VALUES (?,?,?,?,?,?)",uid(),str(b.name),str(b.email).toLowerCase(),b.role,await hashPassword(b.password,salt),salt);
     return json({ok:true},201);
    }
    if(path==="receipts"){
     if(!roles(ctx,"admin","manager","storekeeper"))return fail("Forbidden",403);
     if(!str(b.material_id)||!positive(b.quantity)||!nonnegative(b.unit_cost)||!str(b.reference))return fail("Invalid receipt");
     const id=uid(),movement=uid();
     await env.DB.batch([
      env.DB.prepare("INSERT INTO receipts(id,material_id,supplier_id,building_id,quantity,unit_cost,reference,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?)").bind(id,b.material_id,b.supplier_id||null,b.building_id||null,b.quantity,b.unit_cost,str(b.reference),str(b.notes),ctx.user.id),
      env.DB.prepare("INSERT INTO stock_movements(id,material_id,quantity,movement_type,document_id,building_id,performed_by) VALUES (?,?,?,'received',?,?,?)").bind(movement,b.material_id,b.quantity,id,b.building_id||null,ctx.user.id)
     ]);
     return json({ok:true},201);
    }
    if(path==="requisitions"){
     if(!str(b.building_id)||!str(b.reference)||!Array.isArray(b.lines)||b.lines.length<1||b.lines.length>30)return fail("Invalid requisition");
     const seen=new Set<string>();
     for(const l of b.lines){if(!str(l.material_id)||!positive(l.quantity)||seen.has(l.material_id))return fail("Invalid or duplicate line");seen.add(l.material_id);}
     const id=uid(),stmts=[env.DB.prepare("INSERT INTO requisitions(id,reference,building_id,requested_by,purpose) VALUES (?,?,?,?,?)").bind(id,str(b.reference),b.building_id,ctx.user.id,str(b.purpose))];
     for(const l of b.lines)stmts.push(env.DB.prepare("INSERT INTO requisition_lines(id,requisition_id,material_id,quantity) VALUES (?,?,?,?)").bind(uid(),id,l.material_id,l.quantity));
     await env.DB.batch(stmts);return json({ok:true},201);
    }
    const match=path.match(/^requisitions\/([^/]+)\/(approve|reject|issue)$/);
    if(match){
     const [,id,action]=match;
     if(action==="issue"){
      if(!roles(ctx,"admin","manager","storekeeper"))return fail("Forbidden",403);
      const r=await env.DB.prepare("SELECT * FROM requisitions WHERE id=?").bind(id).first<any>();
      if(!r||r.status!=="approved")return fail("Only approved requisitions can be issued",409);
      const lines=await list(env.DB,"SELECT material_id,quantity FROM requisition_lines WHERE requisition_id=?",id) as {material_id:string,quantity:number}[];
      if(!lines.length)return fail("Empty requisition");
      const issueId=uid();
      await env.DB.batch([
       env.DB.prepare("UPDATE requisitions SET status='issued' WHERE id=? AND status='approved'").bind(id),
       env.DB.prepare("INSERT INTO issues(id,requisition_id,issued_by) VALUES (?,?,?)").bind(issueId,id,ctx.user.id),
       ...lines.map(l=>env.DB.prepare("INSERT INTO stock_movements(id,material_id,quantity,movement_type,document_id,building_id,performed_by) VALUES (?,?,?,'issued',?,?,?)").bind(uid(),l.material_id,-l.quantity,issueId,r.building_id,ctx.user.id))
      ]);return json({ok:true});
     }
     if(!roles(ctx,"admin","manager"))return fail("Forbidden",403);
     const r=await env.DB.prepare("UPDATE requisitions SET status=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(action==="approve"?"approved":"rejected",ctx.user.id,id).run();
     if(!r.meta.changes)return fail("Request has already been processed",409);
     return json({ok:true});
    }
   }
   return fail("Not found",404);
  }catch(e){
   const message=e instanceof Error?e.message:"Unexpected error";
   if(/UNIQUE constraint|FOREIGN KEY constraint|CHECK constraint|Insufficient stock/i.test(message))return fail(message,409);
   if(/JSON|Invalid request body|Request too large|body required/i.test(message))return fail("Invalid request data",400);
   console.error("API failure",e);return fail("Operation failed. Check values and try again.",500);
  }
 }
} satisfies ExportedHandler<Env>;
