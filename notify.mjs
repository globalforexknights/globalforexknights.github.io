// Sends an alert to members' phones. Only the GFK admin can use it.
// A member can only cause one thing: a fixed "new member" alert to the admin, with their own real name.
// The secret key lives in Netlify as GFK_PUSH_KEY and is never written here.
import {createECDH,createHmac,createCipheriv,createDecipheriv,createPrivateKey,sign,randomBytes} from 'node:crypto';
const DB='https://firestore.googleapis.com/v1/projects/global-forex-knights/databases/(default)/documents';
const SITES=['https://globalforexknights.netlify.app','https://globalforexknights.github.io','https://www.globalforexknights.com','https://globalforexknights.com'];
const HOSTS=/^https:\/\/(fcm\.googleapis\.com|([a-z0-9-]+\.)*push\.apple\.com|([a-z0-9-]+\.)*push\.services\.mozilla\.com|([a-z0-9-]+\.)*notify\.windows\.com)\//;
const b64=b=>Buffer.from(b).toString('base64url'),raw=s=>Buffer.from(s,'base64url');
const hmac=(k,d)=>createHmac('sha256',k).update(d).digest();
const hkdf=(salt,ikm,info,n)=>hmac(hmac(salt,ikm),Buffer.concat([info,Buffer.from([1])])).subarray(0,n);

export function encrypt(text,p256dh,auth){
 const ua=raw(p256dh),e=createECDH('prime256v1'),mine=e.generateKeys(),salt=randomBytes(16);
 const ikm=hkdf(raw(auth),e.computeSecret(ua),Buffer.concat([Buffer.from('WebPush: info\0'),ua,mine]),32);
 const key=hkdf(salt,ikm,Buffer.from('Content-Encoding: aes128gcm\0'),16),iv=hkdf(salt,ikm,Buffer.from('Content-Encoding: nonce\0'),12);
 const c=createCipheriv('aes-128-gcm',key,iv),size=Buffer.alloc(4);size.writeUInt32BE(4096);
 return Buffer.concat([salt,size,Buffer.from([mine.length]),mine,c.update(Buffer.concat([Buffer.from(text),Buffer.from([2])])),c.final(),c.getAuthTag()]);
}
export function pass(origin,pub,d){
 const p=raw(pub),key=createPrivateKey({format:'jwk',key:{kty:'EC',crv:'P-256',x:b64(p.subarray(1,33)),y:b64(p.subarray(33,65)),d}});
 const t=b64('{"typ":"JWT","alg":"ES256"}')+'.'+b64(JSON.stringify({aud:origin,exp:Math.floor(Date.now()/1000)+43200,sub:SITES[0]}));
 return`vapid t=${t}.${b64(sign('sha256',Buffer.from(t),{key,dsaEncoding:'ieee-p1363'}))}, k=${pub}`;
}
// The admin's phone addresses are kept in settings/ap, locked with a key made from GFK_PUSH_KEY
const lock=d=>hkdf(Buffer.from('gfk'),raw(d),Buffer.from('admin phones'),32);
export const shut=(d,o)=>{const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',lock(d),iv),x=Buffer.concat([c.update(JSON.stringify(o)),c.final()]);return b64(Buffer.concat([iv,c.getAuthTag(),x]))};
export const open=(d,s)=>{const b=raw(s),c=createDecipheriv('aes-256-gcm',lock(d),b.subarray(0,12));c.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([c.update(b.subarray(28)),c.final()]))};
const HI={new:n=>['👤 New member: '+n,'They just joined GFK. Tap to open Manage.'],num:n=>['🏦 '+n+' sent a broker number','GFK marks them by itself when Weltrade confirms.'],move:n=>['🏦 '+n+' is in','They say they asked the broker to move them under you.'],later:n=>['🏦 '+n+' is in','They are not under you at the broker yet.']};
async function hello(k,h,d,say){
 let uid;try{uid=JSON.parse(raw(h.authorization.split('.')[1])).sub}catch{}
 if(!Object.hasOwn(HI,k)||!/^[\w-]{1,128}$/.test(uid||''))return say(400,{error:'body'});
 // Firestore checks the member's login. A fake or old one cannot read this
 const q=await fetch(DB+'/users/'+uid,{headers:h});if(q.status!=200)return say(403,{error:'member'});
 const u=await q.json(),f=u.fields||{},t=k=='new'?Date.parse(f.at?.timestampValue):Date.parse(u.updateTime);
 if(f.blocked?.booleanValue!==false||!(Date.now()-t<300000)||k!='new'&&f.broker?.integerValue!='1')return say(403,{error:'old'});
 const g=async i=>(await(await fetch(DB+'/settings/'+i,{headers:h})).json()).fields,x=(await g('ap'))?.x?.stringValue,pub=(await g('app'))?.vk?.stringValue;
 if(!x||!pub)return say(200,{sent:0});
 let L;try{L=open(d,x)}catch{return say(200,{sent:0})}
 const[title,body]=HI[k](String(f.name?.stringValue||'Member').slice(0,30)),text=JSON.stringify({title,body,tab:'man',at:Date.now()});
 return say(200,{sent:await push1(L,text,pub,d)});
}
// Weltrade tells GFK about each sign-up through this address (a "postback"). GFK's own helper account then files it as a report that only the admin can read
const WEB='AIzaSyDveW501QNHr3oGD2U_QVweOryPbrBoi2Y',BOT='weltrade-helper@globalforexknights.com',ID='https://identitytoolkit.googleapis.com/v1/accounts:';
const code=d=>b64(hkdf(Buffer.from('gfk'),raw(d),Buffer.from('weltrade postback'),18)),J={'content-type':'application/json'};
const DOC=DB.replace('https://firestore.googleapis.com/v1/','')+'/';
const helper=async(d,make)=>{const body=JSON.stringify({email:BOT,password:b64(hkdf(Buffer.from('gfk'),raw(d),Buffer.from('weltrade helper'),24)),returnSecureToken:true});
 let q=await fetch(ID+'signInWithPassword?key='+WEB,{method:'POST',headers:J,body});if(!q.ok&&make)q=await fetch(ID+'signUp?key='+WEB,{method:'POST',headers:J,body});
 if(!q.ok)throw Error('helper sign-in '+q.status);const x=await q.json();return{uid:x.localId,h:{authorization:'Bearer '+x.idToken,...J}}};
const file=(b,path,fields)=>fetch(DB+':commit',{method:'POST',headers:b.h,body:JSON.stringify({writes:[{update:{name:DOC+path,fields},currentDocument:{exists:false},updateTransforms:[{fieldPath:'at',setToServerValue:'REQUEST_TIME'}]}]})});
const S=x=>({stringValue:x}),NAME='Weltrade helper';
const push1=async(L,text,pub,d)=>(await Promise.all(L.filter(y=>HOSTS.test(y.ep)).slice(0,10).map(async y=>{try{return(await fetch(y.ep,{method:'POST',redirect:'error',signal:AbortSignal.timeout(6000),headers:{authorization:pass(new URL(y.ep).origin,pub,d),'content-encoding':'aes128gcm','content-type':'application/octet-stream',ttl:'86400',urgency:'high'},body:encrypt(text,y.k,y.s)})).ok}catch{return false}}))).filter(Boolean).length;
async function signedUp(p,d){
 const u=p.get('u')||'',a=/^\w{20,40}$/.test(p.get('p')||'')?p.get('p'):'';if(!/^[A-Za-z0-9-]{3,40}$/.test(u))return'ignored';
 const b=await helper(d),q=await file(b,'reports/wt_'+u,{uid:S(b.uid),w:S(NAME),a:{booleanValue:false},c:S('chat'),pid:S('wt'),by:S('Weltrade sign-up'),t:S(u+'|'+a)});
 if(!q.ok)return q.status==409?'known':'not saved '+q.status;
 try{const g=async i=>(await(await fetch(DB+'/settings/'+i,{headers:b.h})).json()).fields,x=(await g('ap'))?.x?.stringValue,pub=(await g('app'))?.vk?.stringValue;
  if(x&&pub)await push1(open(d,x),JSON.stringify({title:'✅ New Weltrade account under you',body:'Someone just signed up with your GFK link. Open GFK to see who.',tab:'man',at:Date.now()}),pub,d)}catch(e){console.error('admin alert',e.message)}
 return'saved'}
// ---------- group chat ----------
// A member who sends a message can only cause one thing: an alert with that same message, taken from the database, to phones that asked for chat alerts
const mine=h=>{try{const u=JSON.parse(raw(h.authorization.split('.')[1])).sub;return/^[\w-]{1,128}$/.test(u||'')?u:''}catch{return''}},KIND={pic:'📷 Picture',aud:'🎤 Voice message',poll:'📊 Poll'};
const once=new Map();let kept=null;
const bells=async(h,d)=>{if(kept&&Date.now()-kept.at<60000)return kept.L;const P=new Map();let next='';
 do{const q=await fetch(`${DB}/ideas/_bell/replies?pageSize=300${next?'&pageToken='+encodeURIComponent(next):''}`,{headers:h});if(!q.ok)throw Error('chat phones '+q.status);const r=await q.json();
  for(const x of r.documents||[]){const id=x.name.split('/').pop(),i=id.lastIndexOf('_'),k=id.slice(0,i),f=x.fields||{};if(!P.has(k))P.set(k,{u:f.uid?.stringValue,n:[],p:[]});const y=P.get(k);if(y.u!=f.uid?.stringValue)continue;y.p[+id.slice(i+1)]=f.t?.stringValue||'';y.n.push(x.name)}next=r.nextPageToken||''}while(next);
 const L=new Map();for(const y of P.values())try{const[u,ep,k,s]=open(d,y.p.join(''));if(u==y.u&&HOSTS.test(ep))L.set(ep,{u,ep,k,s,n:y.n})}catch{}
 kept={at:Date.now(),L:[...L.values()]};return kept.L};
async function chatOn(m,h,d,say){const u=mine(h),ep=String(m.ep||''),k=String(m.k||''),s=String(m.s||'');if(!u||ep.length>700||!HOSTS.test(ep)||!/^[\w-]{80,100}$/.test(k)||!/^[\w-]{16,40}$/.test(s))return say(400,{error:'body'});
 const q=await fetch(DB+'/users/'+u,{headers:h});if(q.status!=200||(await q.json()).fields?.blocked?.booleanValue!==false)return say(403,{error:'member'});
 return say(200,{t:shut(d,[u,ep,k,s]).match(/.{1,290}/g)})}
async function chatNew(m,h,d,say,t0){const u=mine(h),id=String(m.id||'');if(!u||!/^[\w-]{1,60}$/.test(id))return say(400,{error:'body'});
 for(const[k,t]of once)if(Date.now()-t>300000)once.delete(k);if(once.has(id))return say(200,{sent:0});
 const[q,a]=await Promise.all([fetch(DB+'/chat/'+id,{headers:h}),fetch(DB+'/settings/app',{headers:h})]);if(q.status!=200||a.status!=200)return say(403,{error:'member'});
 const f=(await q.json()).fields||{},pub=(await a.json()).fields?.vk?.stringValue;if(f.uid?.stringValue!=u||!(Date.now()-Date.parse(f.at?.timestampValue)<180000)||!pub)return say(403,{error:'old'});
 if(once.has(id))return say(200,{sent:0});once.set(id,Date.now());
 const L=(await bells(h,d)).filter(x=>x.u!=u),t=String(f.t?.stringValue||'').slice(0,140),k=KIND[f.k?.stringValue]||'';
 const text=JSON.stringify({title:'GFK Community',body:String(f.w?.stringValue||'Member').slice(0,30)+': '+(k&&t?k+': '+t:k||t),tab:'talk',at:Date.now()}),passes={},dead=[],left=()=>8000-(Date.now()-t0);let sent=0,at=0;
 const one=async()=>{while(at<L.length&&left()>500){const x=L[at++];try{const og=new URL(x.ep).origin,r=await fetch(x.ep,{method:'POST',redirect:'error',signal:AbortSignal.timeout(Math.min(4000,left())),headers:{authorization:passes[og]??=pass(og,pub,d),'content-encoding':'aes128gcm','content-type':'application/octet-stream',ttl:'3600',urgency:'high',topic:'gfk-chat'},body:encrypt(text,x.k,x.s)});
  if(r.ok)sent++;else if(r.status==404||r.status==410)dead.push(x.ep)}catch{}}};
 await Promise.all(Array.from({length:Math.min(100,L.length)},one));if(dead.length&&kept)kept.L=kept.L.filter(x=>!dead.includes(x.ep));return say(200,{sent})}
// If anything breaks, the app still gets a readable answer that says what broke
export default async req=>{const t0=Date.now();try{return await main(req,t0)}catch(e){console.error(e);const o=req.headers.get('origin');return new Response(JSON.stringify({error:'crash',why:String(e?.message||e).slice(0,120)}),{status:500,headers:{'content-type':'application/json',...(SITES.includes(o)?{'access-control-allow-origin':o}:{})}})}};
const main=async(req,t0)=>{
 const o=req.headers.get('origin'),head={'content-type':'application/json','vary':'origin',...(SITES.includes(o)?{'access-control-allow-origin':o,'access-control-allow-headers':'authorization,content-type','access-control-allow-methods':'POST'}:{})};
 const say=(status,x)=>new Response(JSON.stringify(x),{status,headers:head});
 if(req.method=='OPTIONS')return new Response(null,{status:204,headers:head});
 {const p=new URL(req.url).searchParams,k=p.get('wt');if(k!=null){const d=(process.env.GFK_PUSH_KEY||'').trim();if(!d||k!=code(d))return say(403,{error:'code'});
  try{return say(200,{ok:await signedUp(p,d)})}catch(e){console.error(e);return say(502,{error:'try again'})}}}
 if(req.method!='POST')return say(405,{error:'method'});
 const h={authorization:req.headers.get('authorization')||''};
 let m;try{m=await req.json()}catch{return say(400,{error:'body'})}
 if(m?.op=='hi'){const d=(process.env.GFK_PUSH_KEY||'').trim();return d?hello(m.k,h,d,say):say(500,{error:'key'})}
 if(m?.op=='cb'||m?.op=='cm'){const d=(process.env.GFK_PUSH_KEY||'').trim();return d?m.op=='cb'?chatOn(m,h,d,say):chatNew(m,h,d,say,t0):say(500,{error:'key'})}
 // Firestore's own rules decide who is the admin: anyone else gets 401 or 403 here
 const who=await fetch(DB+'/admin/check',{headers:h});
 if(who.status!=200&&who.status!=404)return say(403,{error:'admin'});
 const d=(process.env.GFK_PUSH_KEY||'').trim();if(!d)return say(500,{error:'key'});
 const s=await(await fetch(DB+'/settings/app',{headers:h})).json(),pub=s.fields?.vk?.stringValue;if(!pub)return say(500,{error:'setup'});
 try{const e=createECDH('prime256v1');e.setPrivateKey(raw(d));if(b64(e.getPublicKey())!=pub)throw 0}catch{return say(500,{error:'key'})}
 if(m.op=='wt'){try{const b=await helper(d,true),q=await file(b,'users/'+b.uid,{name:S(NAME),broker:{integerValue:'0'},blocked:{booleanValue:false}});if(!q.ok&&q.status!=409)throw Error('member '+q.status);
   return say(200,{uid:b.uid,url:SITES[0]+'/.netlify/functions/notify?wt='+code(d)+'&u={userid}&p={afp}'})}catch(e){console.error(e);return say(502,{error:'helper'})}}
 if(m.op=='seal'){let me='',next='';const L=[];try{me=JSON.parse(raw(h.authorization.split('.')[1])).sub}catch{}
  do{const r=await(await fetch(`${DB}/push?pageSize=300${next?'&pageToken='+encodeURIComponent(next):''}`,{headers:h})).json();
   for(const x of r.documents||[]){const f=x.fields,ep=f.ep?.stringValue||'';if(f.uid?.stringValue==me&&HOSTS.test(ep))L.push({ep,k:f.k?.stringValue,s:f.s?.stringValue,at:f.at?.timestampValue||''})}next=r.nextPageToken||''}while(next);
  return say(200,{x:shut(d,L.sort((a,b)=>a.at<b.at?1:-1).slice(0,10)),n:L.length})}
 const text=JSON.stringify({title:String(m.title||'').slice(0,80),body:String(m.body||'').slice(0,200),tab:String(m.tab||'').slice(0,10),at:Date.now()});
 // A signal goes stale fast: if a phone cannot be reached within 15 minutes, its alert is dropped
 const ttl=String(m.title||'').match(/^New (VIP )?signal/)?'900':'86400';
 const subs=new Map();let next='',vip=null;
 // "vip" = everyone whose VIP time has not ended, and the admin who sent it
 if(m.only=='vip'){vip=new Set();try{vip.add(JSON.parse(raw(h.authorization.split('.')[1])).sub)}catch{}
  do{const r=await(await fetch(`${DB}/users?pageSize=300&mask.fieldPaths=vip${next?'&pageToken='+encodeURIComponent(next):''}`,{headers:h})).json();
   for(const x of r.documents||[])if(Number(x.fields?.vip?.integerValue??x.fields?.vip?.doubleValue??0)>Date.now())vip.add(x.name.split('/').pop());next=r.nextPageToken||''}while(next)}
 // A list of members: only their own phones are looked up
 const ids=Array.isArray(m.ids)?m.ids.filter(x=>/^[\w-]{1,128}$/.test(x)).slice(0,300):null;
 if(ids){for(let i=0;i<ids.length;i+=30){const q=await fetch(DB+':runQuery',{method:'POST',headers:{...h,...J},body:JSON.stringify({structuredQuery:{from:[{collectionId:'push'}],where:{fieldFilter:{field:{fieldPath:'uid'},op:'IN',value:{arrayValue:{values:ids.slice(i,i+30).map(S)}}}}}})});
   for(const{document:x}of q.ok?await q.json():[])if(x){const f=x.fields,ep=f.ep?.stringValue||'';if(HOSTS.test(ep))subs.set(ep,{ep,k:f.k?.stringValue,s:f.s?.stringValue,name:x.name})}}}
 else do{const r=await(await fetch(`${DB}/push?pageSize=300${next?'&pageToken='+encodeURIComponent(next):''}`,{headers:h})).json();
  for(const x of r.documents||[]){const f=x.fields,ep=f.ep?.stringValue||'';if(HOSTS.test(ep)&&(vip?vip.has(f.uid?.stringValue):!m.only||f.uid?.stringValue==m.only))subs.set(ep,{ep,k:f.k?.stringValue,s:f.s?.stringValue,name:x.name})}
  next=r.nextPageToken||''}while(next);
 // Netlify stops a function after about 10 seconds. So one slow phone must never hold up the others, and the answer always goes back in time
 const passes={},list=[...subs.values()],dead=[],left=()=>8000-(Date.now()-t0);let sent=0,failed=0,at=0;
 const one=async()=>{while(at<list.length&&left()>500){const x=list[at++];try{
  const og=new URL(x.ep).origin,r=await fetch(x.ep,{method:'POST',redirect:'error',signal:AbortSignal.timeout(Math.min(4000,left())),headers:{authorization:passes[og]??=pass(og,pub,d),'content-encoding':'aes128gcm','content-type':'application/octet-stream',ttl,urgency:'high'},body:encrypt(text,x.k,x.s)});
  if(r.ok)sent++;else{failed++;if(r.status==404||r.status==410)dead.push(x.name)}}catch{failed++}}};
 await Promise.all(Array.from({length:Math.min(100,list.length)},one));
 if(left()>1500)await Promise.race([Promise.all(dead.slice(0,50).map(n=>fetch('https://firestore.googleapis.com/v1/'+n,{method:'DELETE',headers:h}).catch(()=>{}))),new Promise(ok=>setTimeout(ok,left()-1000))]);
 return say(200,{sent,failed:failed+list.length-at});
};
