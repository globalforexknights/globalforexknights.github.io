// Sends an alert to members' phones. Only the GFK admin can use it.
// The secret key lives in Netlify as GFK_PUSH_KEY and is never written here.
import {createECDH,createHmac,createCipheriv,createPrivateKey,sign,randomBytes} from 'node:crypto';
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
export default async req=>{
 const o=req.headers.get('origin'),head={'content-type':'application/json','vary':'origin',...(SITES.includes(o)?{'access-control-allow-origin':o,'access-control-allow-headers':'authorization,content-type','access-control-allow-methods':'POST'}:{})};
 const say=(status,x)=>new Response(JSON.stringify(x),{status,headers:head});
 if(req.method=='OPTIONS')return new Response(null,{status:204,headers:head});
 if(req.method!='POST')return say(405,{error:'method'});
 const h={authorization:req.headers.get('authorization')||''};
 // Firestore's own rules decide who is the admin: anyone else gets 401 or 403 here
 const who=await fetch(DB+'/admin/check',{headers:h});
 if(who.status!=200&&who.status!=404)return say(403,{error:'admin'});
 const d=(process.env.GFK_PUSH_KEY||'').trim();if(!d)return say(500,{error:'key'});
 const s=await(await fetch(DB+'/settings/app',{headers:h})).json(),pub=s.fields?.vk?.stringValue;if(!pub)return say(500,{error:'setup'});
 let m;try{m=await req.json()}catch{return say(400,{error:'body'})}
 try{const e=createECDH('prime256v1');e.setPrivateKey(raw(d));if(b64(e.getPublicKey())!=pub)throw 0}catch{return say(500,{error:'key'})}
 const text=JSON.stringify({title:String(m.title||'').slice(0,80),body:String(m.body||'').slice(0,200),tab:String(m.tab||'').slice(0,10),at:Date.now()});
 // A signal goes stale fast: if a phone cannot be reached within 15 minutes, its alert is dropped
 const ttl=String(m.title||'').match(/^New (VIP )?signal/)?'900':'86400';
 const subs=new Map();let next='',vip=null;
 // "vip" = everyone whose VIP time has not ended, and the admin who sent it
 if(m.only=='vip'){vip=new Set();try{vip.add(JSON.parse(raw(h.authorization.split('.')[1])).sub)}catch{}
  do{const r=await(await fetch(`${DB}/users?pageSize=300&mask.fieldPaths=vip${next?'&pageToken='+encodeURIComponent(next):''}`,{headers:h})).json();
   for(const x of r.documents||[])if(Number(x.fields?.vip?.integerValue??x.fields?.vip?.doubleValue??0)>Date.now())vip.add(x.name.split('/').pop());next=r.nextPageToken||''}while(next)}
 do{const r=await(await fetch(`${DB}/push?pageSize=300${next?'&pageToken='+encodeURIComponent(next):''}`,{headers:h})).json();
  for(const x of r.documents||[]){const f=x.fields,ep=f.ep?.stringValue||'';if(HOSTS.test(ep)&&(vip?vip.has(f.uid?.stringValue):!m.only||f.uid?.stringValue==m.only))subs.set(ep,{ep,k:f.k?.stringValue,s:f.s?.stringValue,name:x.name})}
  next=r.nextPageToken||''}while(next);
 const passes={},list=[...subs.values()];let sent=0,failed=0;
 for(let i=0;i<list.length;i+=50)await Promise.all(list.slice(i,i+50).map(async x=>{try{
  const og=new URL(x.ep).origin,r=await fetch(x.ep,{method:'POST',redirect:'error',signal:AbortSignal.timeout(6000),headers:{authorization:passes[og]??=pass(og,pub,d),'content-encoding':'aes128gcm','content-type':'application/octet-stream',ttl,urgency:'high'},body:encrypt(text,x.k,x.s)});
  if(r.ok)sent++;else{failed++;if(r.status==404||r.status==410)await fetch('https://firestore.googleapis.com/v1/'+x.name,{method:'DELETE',headers:h})}}catch{failed++}}));
 return say(200,{sent,failed});
};
