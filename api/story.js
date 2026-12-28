import crypto from 'node:crypto'
import {promisify} from 'node:util'
const key=promisify(crypto.scrypt),random=()=>crypto.randomBytes(20).toString('hex'),hash=s=>crypto.createHash('sha256').update(s).digest('hex')
const week=604800000
const requireThat=(v,error='Invalid request',status=400)=>{if(!v)throw Object.assign(Error(error),{status})}
const price=[49,79,99,129,199]
function validate(d){
 requireThat(d&&Number.isInteger(d.plan)&&price[d.plan]&&Number.isInteger(d.theme)&&d.theme>=0&&d.theme<7)
 let p=d.plan,txt=(s,m)=>typeof s==='string'&&s.trim()&&s.length<=m
 for(let k of ['from','to','note','memory'])requireThat(txt(d[k],k==='from'||k==='to'?32:500))
 requireThat(typeof d.occasion==='string'&&d.occasion.length<=32&&[0,1,2].includes(d.sky)&&['♥','🐱','🦊','🐼','🐰'].includes(d.avatar)&&(p>=2||d.avatar==='♥')&&typeof d.hard==='boolean')
 requireThat(Array.isArray(d.questions)&&d.questions.length>0&&d.questions.length<=[10,12,15,18,24][p]&&d.questions.every(a=>Array.isArray(a)&&a.length===3&&txt(a[0],120)&&txt(a[1],60)&&txt(a[2],60)&&a[1].toLowerCase().trim()!==a[2].toLowerCase().trim()))
 requireThat(Array.isArray(d.photos)&&d.photos.length<=[2,4,6,10,15][p]&&d.photos.every(x=>typeof x==='string'&&x.length<1100000&&/^data:image\/jpeg;base64,[a-zA-Z0-9+/]+=*$/.test(x)))
 requireThat(Array.isArray(d.captions)&&d.captions.length<=15&&d.captions.every(x=>x==null||typeof x==='string'&&x.length<=100))
 requireThat(d.voice===''||p>=3&&typeof d.voice==='string'&&d.voice.length<2800000&&/^data:audio\/(mpeg|webm);base64,[a-zA-Z0-9+/]+=*$/.test(d.voice))
 requireThat(d.video===''||p===4&&typeof d.video==='string'&&d.video.length<11200000&&/^data:video\/(mp4|webm);base64,[a-zA-Z0-9+/]+=*$/.test(d.video))
 return price[p]*100
}

function signature(raw,secret,provided){
 requireThat(secret&&typeof provided==='string'&&/^[a-f0-9]{64}$/.test(provided)&&crypto.timingSafeEqual(crypto.createHmac('sha256',secret).update(raw).digest(),Buffer.from(provided,'hex')),'Invalid signature',403)
}
async function store(){
 const {put,get,list,del}=await import('@vercel/blob')
 return {
 async read(k){let r=await get(k,{access:'private',useCache:false});if(!r)return null;return new Response(r.stream).json()},
 async write(k,data,overwrite=false){await put(k,JSON.stringify(data),{access:'private',contentType:'application/json',addRandomSuffix:false,allowOverwrite:overwrite})},
 async remove(k){await del(k)},
 async names(prefix){let keys=[],cursor;do{let r=await list({prefix,cursor});keys.push(...r.blobs.map(x=>x.pathname));cursor=r.hasMore?r.cursor:undefined}while(cursor);return keys}
 }}
export function build(env=process.env,db=null,provider=null){
const live=env.PMS_ENABLE_LIVE==='YES',kid=live?env.RZP_LIVE_ID:env.RZP_TEST_ID,secret=live?env.RZP_LIVE_SECRET:env.RZP_TEST_SECRET
const ready=!!(kid?.startsWith(live?'rzp_live_':'rzp_test_')&&secret&&(!live||env.RZP_WEBHOOK_SECRET)),mode=ready?(live?'live':'test'):'blocked'
const pay=provider||async function(path,payload){
 let r=await fetch('https://api.razorpay.com/v1/'+path,{method:payload?'POST':'GET',headers:{Authorization:'Basic '+Buffer.from(kid+':'+secret).toString('base64'),'Content-Type':'application/json'},body:payload?JSON.stringify(payload):undefined,signal:AbortSignal.timeout(12000)})
 requireThat(r.ok,'Razorpay request failed. Check your order in My stories before retrying.',502);return r.json()}
return async function handler(req){
 let u=new URL(req.url),route=u.searchParams.get('route')||'me',now=Date.now()
 const send=(data,status=200,headers={})=>Response.json(data,{status,headers:{'Cache-Control':'private,no-store','X-Content-Type-Options':'nosniff',...headers}})
 try{
 let token=hash(req.headers.get('cookie')?.match(/(?:^|; )pms=([a-f0-9]{40})/)?.[1]||''),sess='sessions/'+token
 if(!env.BLOB_READ_WRITE_TOKEN&&!db){if(route==='me')return send({mode:'blocked',storage:false,user:null});return send({error:'Private storage is not connected yet.'},503)}
 let {read,write,remove,names}=db||await store()
 async function fulfill(order,pid,owner){
 requireThat(ready&&/^order_[A-Za-z0-9]+$/.test(order)&&/^pay_[A-Za-z0-9]+$/.test(pid))
 let row=await read('orders/'+order)
 requireThat(row&&row.mode===mode&&row.expires>now&&(!owner||owner===row.owner),'Order unavailable',404)
 const receipt='receipts/'+row.id
 let issued=await read(receipt)
 if(!issued){
 let p=await pay('payments/'+pid)
 requireThat(p.id===pid&&p.order_id===order&&p.amount===row.amount&&p.currency==='INR'&&p.status==='captured'&&!p.amount_refunded,'Waiting for a captured payment',409)
 await write(receipt,{pid,order,expires:row.expires},true)
 }else requireThat(issued.pid===pid,'Order already completed',409)
 await write('mine/'+row.owner+'/'+row.id,{id:row.id,recipient:row.recipient,expires:row.expires},true)
 return send({id:row.id})
 }
 if(route==='webhook'){
 requireThat(req.method==='POST'&&ready&&env.RZP_WEBHOOK_SECRET,'Webhook unavailable',503)
 let raw=await req.text();signature(raw,env.RZP_WEBHOOK_SECRET,req.headers.get('x-razorpay-signature'))
 let event=JSON.parse(raw),p=event.payload?.payment?.entity
 if(!['order.paid','payment.captured'].includes(event.event)||!p?.order_id||!/^order_[a-zA-Z0-9]+$/.test(p.order_id)||!await read('orders/'+p.order_id))return send({ignored:true})
 return await fulfill(p.order_id,p.id)
 }
 if(route==='cleanup'){
 requireThat(env.CRON_SECRET&&req.headers.get('authorization')==='Bearer '+env.CRON_SECRET,'Unauthorized',401)
 for(let prefix of ['sessions/','orders/','gifts/','mine/','receipts/','tmp/','ratelimit/']){
 for(let k of await names(prefix)){let value=await read(k);if(value&&value.expires<=now)await remove(k)}
 }return send({ok:true})}
 if(route.startsWith('play/')){
 let [,id,part]=route.split('/');requireThat(/^[a-f0-9]{40}$/.test(id))
 let r=await read('receipts/'+id);requireThat(r&&r.expires>now,'This gift is locked or expired',404)
 let gift=await read('gifts/'+id);requireThat(gift&&gift.expires>now,'Gift unavailable',404)
 let json=JSON.stringify(gift.story)
 if(json.length<1700000)return send(gift.story)
 if(!part)return send({parts:Math.ceil(json.length/1700000)})
 requireThat(/^\d{1,2}$/.test(part)&&Number(part)*1700000<json.length)
 return send({chunk:json.slice(+part*1700000,(+part+1)*1700000)})
 }
 let session=req.headers.has('cookie')?await read(sess):null,user=session?.expires>now?session.user:null
 if(route==='me')return send({mode,user,storage:true})
 if(route==='mine'){requireThat(user,'Sign in first',401);let rows=await Promise.all((await names('mine/'+user+'/')).map(read));return send(rows.filter(x=>x?.expires>now))}
 requireThat(req.method==='POST'&&req.headers.get('content-type')==='application/json'&&(!req.headers.get('origin')||new URL(req.headers.get('origin')).host===u.host),'Invalid origin or format',403)
 let body=await req.json()
 if(route==='signup'||route==='login'){
 let name=String(body.name||'').trim().toLowerCase(),pass=body.password
 requireThat(/^[a-z0-9_]{3,24}$/.test(name)&&typeof pass==='string'&&pass.length>=10&&pass.length<=128,'Use 3–24 letters, digits or underscores and a password of 10+ characters.')
 let addr=req.headers.get('x-vercel-forwarded-for')||req.headers.get('x-real-ip')||'unknown'
 let rate='ratelimit/'+hash(addr)+'/'+Math.floor(now/60000),counter=await read(rate)
 requireThat((counter?.count||0)<10,'Too many attempts',429)
 await write(rate,{count:(counter?.count||0)+1,expires:now+120000},true)
 let k='users/'+name,record=await read(k),salt=record?.salt||random(),pw=await key(pass,salt,64)
 if(route==='signup'){requireThat(!record,'Username unavailable',409);await write(k,{salt,pw:pw.toString('hex')})}
 else requireThat(record&&crypto.timingSafeEqual(Buffer.from(record.pw,'hex'),pw),'Sign-in failed',401)
 let cookie=random();await write('sessions/'+hash(cookie),{user:name,expires:now+week})
 return send({user:name},200,{'Set-Cookie':'pms='+cookie+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800'})}
 if(route==='logout'){if(session)await remove(sess);return send({ok:true},200,{'Set-Cookie':'pms=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax'})}
 requireThat(user,'Sign in first',401)
 if(route==='remove'){
 requireThat(/^[a-f0-9]{40}$/.test(body.id));let k='gifts/'+body.id,g=await read(k)
 requireThat(g&&g.owner===user,'Unavailable',404)
 await remove(k);await Promise.all([remove('orders/'+g.order),remove('receipts/'+body.id),remove('mine/'+user+'/'+body.id)]);return send({ok:true})}
 requireThat(ready,'Razorpay is not configured',503)
 if(route==='begin')return send({upload:random()})
 let tmp='tmp/'+user+'/'+body.upload+'/'
 if(route==='part'){
 requireThat(/^[a-f0-9]{40}$/.test(body.upload)&&Number.isInteger(body.index)&&body.index>=0&&body.index<19&&typeof body.chunk==='string'&&body.chunk.length<=1700000)
 await write(tmp+body.index,{chunk:body.chunk,expires:now+3600000});return send({ok:true})}
 if(route==='order'){
 let story=body.story
 if(body.upload){
 requireThat(/^[a-f0-9]{40}$/.test(body.upload)&&Number.isInteger(body.parts)&&body.parts>0&&body.parts<=19)
 let parts=Array.from({length:body.parts},(_,i)=>tmp+i),chunks=await Promise.all(parts.map(read))
 requireThat(chunks.every(x=>x?.expires>now));story=JSON.parse(chunks.map(c=>c.chunk).join(''));await Promise.all(parts.map(remove))}
 let amount=validate(story),id=random(),expires=now+week
 let order=await pay('orders',{amount,currency:'INR',receipt:id})
 requireThat(order.amount===amount&&order.currency==='INR'&&/^order_[a-zA-Z0-9]+$/.test(order.id),'Invalid payment order',502)
 await write('gifts/'+id,{owner:user,story,order:order.id,expires})
 await write('orders/'+order.id,{owner:user,amount,recipient:story.to,id,expires,mode})
 return send({key:kid,amount,order:order.id})}
 if(route==='verify'){
 let {razorpay_order_id:o,razorpay_payment_id:p,razorpay_signature:s}=body
 signature(o+'|'+p,secret,s);return await fulfill(o,p,user)}
 if(route==='recover'){
 let order=body.order;requireThat(/^order_[a-zA-Z0-9]+$/.test(order))
 let row=await read('orders/'+order);requireThat(row?.owner===user,'Order unavailable',404)
 let data=await pay('orders/'+order+'/payments'),payment=data.items.find(p=>p.status==='captured')
 requireThat(payment,'No captured payment yet. You can check again later.',409)
 return await fulfill(order,payment.id,user)}
 return send({error:'Not found'},404)
 }catch(e){return send({error:e.status?e.message:'Service unavailable. Please retry.'},e.status||503)}
}}
export default {fetch:build()}
