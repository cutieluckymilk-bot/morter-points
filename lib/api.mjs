
const base={shop:'MF Melody',title:'Melody Letter',subtitle:'จดหมายสะสมแต้มของคุณ',description:'ส่งสลิปเพื่อสะสมโน้ต เมื่อร้านตรวจสอบยอดแล้วแต้มจะเข้าบัตรนี้',reward:'',line:'',facebook:'',instagram:'',rate:10,goal:20,logo:''}
const json=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'private, no-store'}})
function need(ok,msg='ข้อมูลไม่ถูกต้อง'){if(!ok)throw new Error('!'+msg)}
const clean=(s,n=80)=>String(s??'').trim().slice(0,n)
const sha=async b=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),x=>x.toString(16).padStart(2,'0')).join('')
const uuid=()=>crypto.randomUUID()
const bytesOf=s=>new TextEncoder().encode(s)
function equal(a,b){
 if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false
 let diff=0
 for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i)
 return diff===0
}
async function derive(password,salt,env){
 need(env.MF_PW_PEPPER&&typeof password==='string'&&password.length<=128,'ตรวจสอบรหัสผ่านอีกครั้ง')
 const material=await crypto.subtle.importKey('raw',bytesOf(password+'|'+env.MF_PW_PEPPER),'PBKDF2',false,['deriveBits'])
 return sha(await crypto.subtle.deriveBits({name:'PBKDF2',salt:bytesOf(salt),iterations:600000,hash:'SHA-256'},material,256))
}
async function image(data,limit){
 need(typeof data==='string'&&data.length<limit&&/^data:image\/jpeg;base64,\/9j\//.test(data),'ภาพใหญ่เกินไปหรือรูปแบบไม่ถูกต้อง')
 let bytes=Uint8Array.from(atob(data.split(',')[1]),c=>c.charCodeAt(0))
 need(bytes.length>100)
 return bytes
}
export async function POST(req,env){
 try{
 if(!req.headers.get('content-type')?.startsWith('application/json')||req.headers.get('x-mf')!=='1')return json({error:'คำขอไม่ถูกต้อง'},403)
 need(Number(req.headers.get('content-length')||0)<2500000,'ภาพใหญ่เกินไป')
 const raw=await req.text()
 need(raw.length<2500000,'ภาพใหญ่เกินไป')
 const b=JSON.parse(raw),a=b.action,now=Date.now(),db=env.DB
 need(typeof a==='string')
 const q=(sql,...args)=>db.prepare(sql).bind(...args),one=(...args)=>q(...args).first(),all=async(...args)=>(await q(...args).all()).results
 const authAction=['setup','login','changePassword'].includes(a)
 const login=(a==='init'||a.startsWith('admin')||authAction||a==='logout')?await one('SELECT * FROM shop_access WHERE id=1'):null
 const token=req.headers.get('x-mf-session')
 const owner=!!(login&&login.expires>now&&token&&token.length===72&&equal(login.session,await sha(bytesOf(token))))
 if(a==='logout'){
  if(owner)await q('UPDATE shop_access SET session=NULL,expires=0 WHERE id=1 AND session=?',login.session).run()
  return json({ok:true})
 }
 if(authAction){
  const ip=req.headers.get('cf-connecting-ip')||'local'
  const slot=Math.floor(now/600000),tag=await sha(bytesOf('owner|'+ip+'|'+slot))
  const count=await one('INSERT INTO quotas(id,used,expiry) VALUES(?,1,?) ON CONFLICT(id) DO UPDATE SET used=quotas.used+1 RETURNING used',tag,(slot+1)*600000)
  if(count.used===1)await q('DELETE FROM quotas WHERE expiry<=?',now).run()
  if(count.used>8)return json({error:'ลองหลายครั้งเกินไป กรุณารอ 10 นาที'},429)
  if(a==='setup'){
   need(!login,'ตั้งรหัสผ่านแล้ว กรุณาเปิดหลังบ้านอีกครั้ง')
   const code=clean(b.code,80).toUpperCase().replace(/[-\s]/g,'')
   need(env.MF_SETUP_HASH&&equal(await sha(bytesOf(code)),env.MF_SETUP_HASH),'รหัสเปิดใช้งานไม่ถูกต้อง')
   need(String(b.password).toUpperCase().replace(/[-\s]/g,'')!==code,'กรุณาใช้รหัสผ่านใหม่ที่ต่างจากรหัสเปิดใช้งาน')
  }else{
   if(a==='changePassword'&&!owner)return json({error:'กรุณาเข้าหลังบ้านใหม่'},403)
   need(login&&equal(login.verifier,await derive(a==='login'?b.password:b.current,login.salt,env)),'รหัสผ่านร้านไม่ถูกต้อง')
  }
  const fresh=uuid()+uuid(),digest=await sha(bytesOf(fresh)),expires=now+28800000
  let result
  if(a==='login'){
   result=await q('UPDATE shop_access SET session=?,expires=? WHERE id=1 AND verifier=?',digest,expires,login.verifier).run()
  }else{
   need(typeof b.password==='string'&&b.password.trim().length>=12&&b.password.length<=128,'ใช้รหัสผ่าน 12–128 ตัวอักษร')
   const salt=uuid(),verifier=await derive(b.password,salt,env)
   result=a==='setup'?await q('INSERT INTO shop_access(id,salt,verifier,session,expires) VALUES(1,?,?,?,?) ON CONFLICT DO NOTHING',salt,verifier,digest,expires).run():await q('UPDATE shop_access SET salt=?,verifier=?,session=?,expires=? WHERE id=1 AND session=?',salt,verifier,digest,expires,login.session).run()
  }
  need(result.meta.changes,'กรุณาเข้าหลังบ้านใหม่')
  await q('DELETE FROM quotas WHERE id=?',tag).run()
  return json({session:fresh,expires})
 }
 if(!owner && ['create','submit','profile'].includes(a)){
  const ip=req.headers.get('cf-connecting-ip')
  if(ip){
   const slot=Math.floor(now/600000)
   const tag=await sha(new TextEncoder().encode([ip,slot,a].join('|')))
   const count=await one('INSERT INTO quotas(id,used,expiry) VALUES(?,1,?) ON CONFLICT(id) DO UPDATE SET used=quotas.used+1 RETURNING used',tag,(slot+1)*600000)
   if(count.used===1)await q('DELETE FROM quotas WHERE expiry<=?',now).run()
   if(count.used>({create:30,submit:30,profile:40})[a])return json({error:'ทำรายการถี่เกินไป กรุณาลองใหม่ในอีกสักครู่'},429)
  }
 }
 const cfg={...base,...JSON.parse((await one('SELECT data FROM config WHERE id=1'))?.data||'{}')}
 const history=card=>all('SELECT created,status,cents,p,note FROM ledger WHERE card=? ORDER BY created DESC',card)
 if(a==='init')return json({cfg,owner,setupRequired:!login})
 if(a.startsWith('admin')){
 if(!owner)return json({error:'เฉพาะบัญชีเจ้าของร้าน'},403)
 if(a==='adminSave'){
 need(!b.revision||b.revision===cfg.revision,'การตั้งค่าถูกแก้ไขจากเครื่องอื่น กรุณากลับไปหน้าหลังบ้านแล้วเปิดใหม่')
 let data={}
 for(let key in base)data[key]=clean(b[key],key==='description'?1200:key==='reward'?500:180)
 for(let key of ['rate','goal']){data[key]=Number(b[key]);need(Number.isSafeInteger(data[key])&&data[key]>=1&&data[key]<= (key==='goal'?1000:99999))}
 need(data.shop&&data.title,'ระบุชื่อร้านและชื่อจดหมาย')
 if(b.logo)await image(b.logo,180000)
 data.logo=b.logo||'';data.revision=uuid()
 await q('INSERT INTO config(id,data) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data',JSON.stringify(data)).run()
 return json({cfg:data})
 }
 if(a==='adminList'){
 let term='%'+clean(b.term,40)+'%',offset=Math.max(0,parseInt(b.offset)||0)
 return json({cards:await all("SELECT c.id,c.name,coalesce(sum(l.p),0) AS balance FROM cards c LEFT JOIN ledger l ON c.id=l.card WHERE c.id LIKE ? OR c.name LIKE ? GROUP BY c.id ORDER BY coalesce(max(l.created),c.created) DESC LIMIT 31 OFFSET ?",term,term,offset),
 pending:await all("SELECT id,card,created,cents,rate FROM ledger WHERE status='pending' ORDER BY created LIMIT 50")})
 }
 if(a==='adminCard')return json({rows:await history(b.card)})
 if(a==='adminAdjust'){
 let p=Number(b.p),note=clean(b.note,150)
 need(Number.isSafeInteger(p)&&p&&Math.abs(p)<=100000&&note,'ระบุจำนวนเต็มและเหตุผล')
 let res=await q("INSERT INTO ledger(id,card,created,status,cents,rate,p,note) SELECT ?,id,?,'adjust',0,0,?,? FROM cards WHERE id=? AND (SELECT coalesce(sum(p),0) FROM ledger WHERE card=?) + ? >= 0",uuid(),now,p,note,b.card,b.card,p).run()
 need(res.meta.changes,'ไม่พบบัตรหรือยอดแต้มไม่พอ')
 return json({ok:true})
 }
 let row=await one("SELECT * FROM ledger WHERE id=? AND status='pending'",b.id)
 need(row,'รายการนี้ตรวจแล้ว')
 if(a==='adminImage'){
 let obj=await env.BUCKET.get(row.file);need(obj,'ไม่พบภาพ')
 return new Response(obj.body,{headers:{'Content-Type':'image/jpeg','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}})
 }
 need(a==='adminReview')
 let yes=b.approve===true,ref=yes?clean(b.ref,100).toUpperCase().replace(/[^A-Z0-9]/g,''):null,note=clean(b.note,150)
 need(yes?ref.length>=6:note,'กรอกเลขธุรกรรมอย่างน้อย 6 ตัว หรือเหตุผลที่ไม่อนุมัติ')
 const amount=yes?(b.cents??row.cents):row.cents
 need(Number.isSafeInteger(amount)&&amount>=row.rate*100&&amount<=99999900,'ตรวจยอดเงินอีกครั้ง')
 let res=await q("UPDATE ledger SET status=?,p=?,ref=?,note=?,cents=?,file=NULL WHERE id=? AND status='pending'",yes?'approved':'rejected',yes?Math.floor(amount/(100*row.rate)):0,ref,note,amount,row.id).run()
 need(res.meta.changes,'ตรวจรายการนี้แล้ว')
 await env.BUCKET.delete(row.file)
 return json({ok:true})
 }
 need(['create','state','submit','profile'].includes(a))
 need(typeof b.key==='string'&&/^[a-f0-9]{48}$/.test(b.key),'รหัสกู้คืนไม่ถูกต้อง')
 let secret=await sha(new TextEncoder().encode(b.key))
 if(a==='create')await q('INSERT INTO cards(id,secret,created) VALUES(?,?,?) ON CONFLICT DO NOTHING',uuid().slice(0,13).toUpperCase(),secret,now).run()
 let card=await one('SELECT id,name,avatar FROM cards WHERE secret=?',secret)
 need(card,'ไม่พบบัตร กรุณาตรวจรหัสกู้คืน')
 if(a==='profile'){
 if(b.avatar)await image(b.avatar,120000)
 card.name=clean(b.name,36);card.avatar=b.avatar||''
 await q('UPDATE cards SET name=?,avatar=? WHERE id=?',card.name,card.avatar,card.id).run()
 }
 if(a==='submit'){
 let bytes=await image(b.image,2200000),digest=await sha(bytes),id=uuid(),file='slips/'+id
 need(Number.isSafeInteger(b.cents)&&b.cents>=cfg.rate*100&&b.cents<=99999900,'ตรวจสอบยอดเงินและกติกาอีกครั้ง')
 need(b.rate===cfg.rate,'อัตราแต้มเปลี่ยนแล้ว กรุณาโหลดเว็บใหม่')
 need(!(await one('SELECT id FROM ledger WHERE digest=?',digest)),'ภาพสลิปนี้ถูกส่งแล้ว')

 await env.BUCKET.put(file,bytes)
 try{const saved=await q("INSERT INTO ledger(id,card,created,status,cents,rate,p,note,digest,file) SELECT ?,?,?,'pending',?,?,0,'',?,? WHERE (SELECT count(*) FROM ledger WHERE card=? AND status='pending')<5",id,card.id,now,b.cents,cfg.rate,digest,file,card.id).run()
 need(saved.meta.changes,'รอร้านตรวจรายการก่อนหน้า')}catch(err){await env.BUCKET.delete(file);throw err}
 }
 return json({card,rows:await history(card.id),cfg})
 }catch(err){
 let message=String(err.message)
 return json({error:message.startsWith('!')?message.slice(1):(err.code==='23505'||message.includes('UNIQUE'))?'สลิปหรือเลขธุรกรรมซ้ำ':'ดำเนินการไม่สำเร็จ กรุณาลองใหม่'},400)
 }
}
