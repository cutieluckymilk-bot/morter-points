import {createHash} from 'node:crypto'
import {POST} from './api.mjs'
export async function handle(req,ip,client,setup){
 const code=(setup||'').toUpperCase().replace(/[-\s]/g,'')
 const query=async(sql,args=[])=>{
  let i=0
  const r=await client.query(sql.replace(/\?/g,()=>'$'+(++i)),args)
  for(let row of r.rows)for(let k of ['created','expires','balance'])if(row[k]!=null)row[k]=Number(row[k])
  return r
 }
 const env={
  MF_SETUP_HASH:/^[A-Z0-9]{20,64}$/.test(code)?createHash('sha256').update(code).digest('hex'):'',
  DB:{prepare(sql){return {bind(...args){return {
   first:async()=>(await query(sql,args)).rows[0],
   all:async()=>({results:(await query(sql,args)).rows}),
   run:async()=>({meta:{changes:(await query(sql,args)).rowCount}})
  }}}}},
  BUCKET:{
   get:async name=>(await query('SELECT body FROM uploads WHERE name=?',[name])).rows[0],
   put:(name,data)=>query('INSERT INTO uploads VALUES(?,?)',[name,Buffer.from(data)]),
   delete:name=>query('DELETE FROM uploads WHERE name=?',[name])
  }
 }
 await client.query('BEGIN')
 try{
  await client.query("SET LOCAL lock_timeout = '5s'")
  const {rows}=await client.query('SELECT pepper FROM mf_private WHERE id=1 FOR UPDATE')
  env.MF_PW_PEPPER=rows[0].pepper
  let headers=new Headers(req.headers)
  headers.set('cf-connecting-ip',ip||'unknown')
  const response=await POST(new Request(req,{headers}),env)
  await client.query('COMMIT')
  return response
 }catch(err){await client.query('ROLLBACK');throw err}
}
