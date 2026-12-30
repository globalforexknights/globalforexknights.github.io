// Shows GFK alerts, and opens the app when someone taps one
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(x){}
 let body=d.body||'There is something new in the app.';
 if(d.at&&/^New (VIP )?signal/.test(d.title||'')){const t=new Date(d.at).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});body=Date.now()-d.at>900000?`Late alert. Sent at ${t}. The price may have moved.`:`Sent at ${t}. ${body}`}
 // Chat alerts replace each other, so 20 messages do not fill the screen. Not shown while the person has GFK open (iPhone must always show one)
 const chat=d.tab=='talk',show=()=>self.registration.showNotification(d.title||'Global Forex Knights',{body,icon:'icon.png',badge:'icon.png',data:{tab:d.tab||''},...(chat?{tag:'gfk-chat',renotify:true}:{})});
 e.waitUntil(chat&&!/iPhone|iPad|Macintosh/.test(self.navigator.userAgent)?self.clients.matchAll({type:'window',includeUncontrolled:true}).then(w=>w.some(c=>c.visibilityState=='visible')?null:show()):show())});
self.addEventListener('notificationclick',e=>{e.notification.close();const tab=e.notification.data?.tab||'';
 e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(async w=>{if(w[0]){await w[0].focus();w[0].postMessage({tab})}else await self.clients.openWindow('./'+(tab?'#'+tab:''))}))});
