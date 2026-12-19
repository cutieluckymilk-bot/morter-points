import {getDatabase} from '@netlify/database'
import {handle} from '../../lib/database.mjs'
export const config={path:'/api'}
let db
export default async function(req,context){
 if(req.method!=='POST')return new Response(null,{status:405})
 if(req.headers.get('x-mf')!=='1'||!req.headers.get('content-type')?.startsWith('application/json'))return new Response(null,{status:403})
 if(Number(req.headers.get('content-length'))>=2500000)return new Response(null,{status:413})
 let client
 try{
  db??=getDatabase()
  client=await db.pool.connect()
  return await handle(req,context.ip,client,process.env.MF_SETUP_CODE)
 }catch(e){
  console.error('Melody DB',e.code||e.name)
  return Response.json({error:'ระบบร้านยังไม่พร้อม โปรดลองใหม่'},{status:503,headers:{'Cache-Control':'no-store'}})
 }finally{client?.release()}
}
