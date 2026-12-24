// Shows GFK alerts, and opens the app when someone taps one
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(x){}
 e.waitUntil(self.registration.showNotification(d.title||'Global Forex Knights',{body:d.body||'There is something new in the app.',icon:'icon.png',badge:'icon.png',data:{tab:d.tab||''}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const tab=e.notification.data?.tab||'';
 e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(async w=>{if(w[0]){await w[0].focus();w[0].postMessage({tab})}else await self.clients.openWindow('./'+(tab?'#'+tab:''))}))});
