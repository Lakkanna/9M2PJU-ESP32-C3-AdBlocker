#pragma once
// Dashboard HTML — served from PROGMEM with ETag/Cache-Control.
// Split into its own header so main.cpp stays readable.

const char PAGE[] PROGMEM = R"HTML(<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>C3 AdBlock</title><style>
*{box-sizing:border-box}
body{font:14px/1.5 system-ui,-apple-system,sans-serif;margin:0;background:#0d1117;color:#c9d1d9}
header{background:#161b22;padding:12px 20px;border-bottom:1px solid #30363d;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}
.brand{display:flex;align-items:center;gap:8px}
h1{margin:0;font-size:18px;font-weight:600}h1 span{color:#3fb950}
.badge{background:#21262d;border:1px solid #30363d;border-radius:12px;padding:2px 8px;font-size:11px;color:#8b949e}
.host-pill{color:#8b949e;font-size:12px;font-family:monospace;background:#21262d;padding:3px 8px;border-radius:6px;border:1px solid #30363d}
.wrap{padding:18px;max-width:1040px;margin:auto}

.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:20px}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 14px;display:flex;flex-direction:column;justify-content:center}
.card .v{font-size:20px;font-weight:700;line-height:1.2;word-break:break-word}
.card .l{color:#8b949e;font-size:11px;text-transform:uppercase;letter-spacing:0.5px;margin-top:4px}

.panel{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;margin-bottom:18px}
.panel-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:6px}
.panel-head h2{font-size:13px;font-weight:600;color:#f0f6fc;margin:0;text-transform:uppercase;letter-spacing:0.5px}

input,select{background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:6px;padding:8px 10px;font-size:13px;outline:none;transition:border-color .15s}
input:focus,select:focus{border-color:#58a6ff}
button{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:8px 14px;font-size:13px;font-weight:500;cursor:pointer;transition:background .15s,border-color .15s;white-space:nowrap}
button:hover{background:#30363d;border-color:#8b949e}
button.primary{background:#238636;border-color:#2ea043;color:#fff}
button.primary:hover{background:#2ea043}
button:disabled,select:disabled{opacity:.5;cursor:not-allowed}
button.busybtn{opacity:.8;cursor:progress}
button.busybtn::after{content:'';display:inline-block;width:10px;height:10px;margin-left:8px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:spin .7s linear infinite;vertical-align:-1px}
@keyframes spin{to{transform:rotate(360deg)}}

.b{color:#f85149}.a{color:#3fb950}.ban{color:#f85149}
.tag{background:#30363d;border-radius:4px;padding:2px 6px;font-size:11px;font-weight:600}
.hint{color:#8b949e;font-size:12px;margin-top:6px;line-height:1.4}
hr.div{border:none;border-top:1px solid #21262d;margin:14px 0}

.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px}
.row-full{display:flex;gap:8px;align-items:center;width:100%}
.flex-1{flex:1;min-width:140px}

.table-wrap{width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;border:1px solid #30363d;border-radius:6px;margin-bottom:6px}
table{width:100%;border-collapse:collapse;min-width:480px}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid #21262d;font-size:13px}
th{background:#1c2128;color:#8b949e;font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:0.5px}
tr:last-child td{border-bottom:none}
tr:hover td{background:#1c2128}

footer{text-align:center;color:#484f58;font-size:12px;margin-top:24px;padding-top:16px;border-top:1px solid #21262d}
footer a{color:#58a6ff;text-decoration:none}footer a:hover{text-decoration:underline}
.sponsor-bar{display:flex;gap:10px;justify-content:center;flex-wrap:wrap;margin-bottom:12px}
.sponsor-btn{display:inline-flex;align-items:center;gap:6px;padding:7px 14px;border-radius:6px;font-size:12px;text-decoration:none;font-weight:600}
.bmac-btn{background:#ffdd00;color:#000}.pp-btn{background:#0070ba;color:#fff}

.hl{color:#f0883e;font-weight:600}
.verdict{font-size:14px;line-height:1.6;margin-bottom:10px}
.verdict div{padding:6px 10px;border-radius:6px;margin-bottom:6px;background:#1c2128;border-left:3px solid #8b949e}
.verdict .ok{border-left-color:#3fb950}.verdict .warn{border-left-color:#f0883e}
.mini{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin-bottom:12px}
.mini div{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:8px 10px}
.mini b{display:block;font-size:15px}.mini span{color:#8b949e;font-size:11px}
.loglist{max-height:220px;overflow-y:auto;font-family:monospace;font-size:12px;border:1px solid #30363d;border-radius:6px;padding:6px 8px;margin-bottom:10px}
.loglist div{padding:2px 0;border-bottom:1px solid #21262d}.loglist .t{color:#8b949e;margin-right:8px}
@media(max-width:640px){
  header{padding:10px 14px}
  .wrap{padding:12px 10px}
  .cards{grid-template-columns:repeat(2,1fr);gap:8px}
  .card{padding:10px 12px}
  .card .v{font-size:18px}
  .panel{padding:12px;margin-bottom:14px}
  .row{flex-direction:column;align-items:stretch;gap:8px}
  .row input,.row select,.row button{width:100%}
  .row-full{flex-direction:column;align-items:stretch}
  .row-full input,.row-full button{width:100%}
  .inline-controls{display:flex;gap:8px;width:100%}
  .inline-controls>*{flex:1}
}
</style></head><body>
<header>
  <div class=brand>
    <h1><span>C3</span> AdBlock</h1>
    <span class=badge id=fwver>v1.2.0</span>
  </div>
  <span class=host-pill id=host></span>
</header>
<div class=wrap>
  <div class=cards id=sys></div>

  <div class=panel>
    <div class=panel-head><h2>Blocking</h2><span id=blkst class=tag></span></div>
    <div class=row>
      <button onclick=pauseBlock(300)>Pause 5 min</button>
      <button onclick=pauseBlock(3600)>Pause 1 hour</button>
      <button class=primary onclick=resumeBlock()>Resume</button>
    </div>
    <div class=hint>Pausing lets every site through (useful to check if the blocker is causing a problem). Banned devices stay blocked.</div>
  </div>

  <div class=panel>
    <div class=panel-head><h2>Health</h2>
      <span><button onclick=dlReport()>Download report</button> <button onclick=clearHealth()>Clear counters</button></span></div>
    <div class=verdict id=hverdict>checking...</div>
    <div class=mini id=hmini></div>
    <div style="font-weight:600;font-size:11px;color:#8b949e;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.5px">Events</div>
    <div class=loglist id=hev></div>
    <div style="font-weight:600;font-size:11px;color:#8b949e;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.5px">Lookups that failed</div>
    <div class=loglist id=hfail></div>
    <div style="font-weight:600;font-size:11px;color:#8b949e;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.5px">Recently blocked</div>
    <div class=loglist id=hblk></div>
    <details style="margin:10px 0"><summary style="cursor:pointer;color:#8b949e;font-size:13px">Recovery tests (prove the board heals itself)</summary>
      <div class=row style="margin-top:8px">
        <button onclick="recTest('blackhole')">Dead network</button>
        <button onclick="recTest('oom')">Out of memory</button>
        <button onclick="recTest('hang')">Frozen board</button>
      </div>
      <div class=hint id=rectest>Each test breaks the board on purpose. It should come back by itself within 1-3 minutes (blocking stops meanwhile), and Health then shows a "log saved" block explaining what happened.</div>
    </details>
    <div class=hint>Google and YouTube names are shown in <span class=hl>orange</span>. When a site misbehaves, open this panel right away, or tap <b>Download report</b> and share it.</div>
  </div>

  <div class=panel>
    <div class=panel-head><h2>Connected Clients</h2></div>
    <div class=table-wrap>
      <table id=ct><thead><tr><th>Client IP</th><th>MAC Address</th><th>Blocked</th><th>Allowed</th><th>Action</th></tr></thead><tbody></tbody></table>
    </div>
  </div>

  <div class=panel>
    <div class=panel-head><h2>Custom Blocked Domains</h2></div>
    <div class="row row-full" style="margin-bottom:10px">
      <input id=dom placeholder="ads.example.com  or a pattern like  ads.*" class=flex-1>
      <button class=primary onclick=addDom()>Block domain</button>
    </div>
    <div class=hint>A domain also blocks all its subdomains. Use <b>*</b> for patterns (e.g. <code>ads.*</code>, <code>*adserver*</code>); keep patterns specific, broad ones break normal sites.</div>
    <div class=table-wrap><table id=cl><tbody></tbody></table></div>
  </div>

  <div class=panel>
    <div class=panel-head><h2>Blocklist Management</h2></div>
    <div style="font-weight:600;font-size:11px;color:#8b949e;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.5px">Remote Auto-Update</div>
    <div class="row row-full" style="margin-bottom:6px">
      <input id=uurl placeholder="https://github.com/Lakkanna/9M2PJU-ESP32-C3-AdBlocker/releases/download/blocklist/blocklist.bin" class=flex-1>
      <div class=inline-controls>
        <select id=uauto><option value=1>Auto: On</option><option value=0>Auto: Off</option></select>
        <span style="display:inline-flex;align-items:center;gap:4px;color:#8b949e;font-size:13px">every <input id=uiv size=2 value=24 style="width:48px;text-align:center"> h</span>
        <span style="display:inline-flex;align-items:center;gap:4px;color:#8b949e;font-size:13px">from <select id=uhr></select></span>
        <button onclick=saveUpd()>Save</button>
        <button class=primary onclick=fetchNow()>Fetch now</button>
      </div>
    </div>
    <div class=hint>Auto Off: the list only changes when you press <b>Fetch now</b> or upload one. Daily updates run in a 3-hour window starting at the chosen hour (needs internet time; otherwise every N hours from power-on).</div>
    <div class=hint>Last update status: <span id=ustat style="color:#c9d1d9">&mdash;</span></div>
    <div class=hint>Signature: <span id=sigst style="color:#c9d1d9">&mdash;</span>
      <button onclick=toggleSigReq() style="margin-left:8px">Toggle require-signed</button></div>

    <hr class=div>

    <div style="font-weight:600;font-size:11px;color:#8b949e;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.5px">Manual Blocklist Upload</div>
    <form id=upf class="row row-full">
      <input type=file id=blf accept=.bin class=flex-1>
      <input type=file id=sgf accept=.sig class=flex-1>
      <button>Upload blocklist</button>
      <span id=upmsg style=color:#8b949e></span>
    </form>
    <div class=hint>Build <code>blocklist.bin</code> using <code>tools/build_blocklist.py</code> (+ optional <code>--sign-key</code> for a <code>.sig</code>) and upload directly without USB.</div>
  </div>

  <div class=panel>
    <div class=panel-head><h2>WiFi &amp; Thermal Control</h2></div>
    <div style="font-weight:600;font-size:11px;color:#8b949e;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.5px">Transmit Power (TX Power)</div>
    <div class="row row-full" style="margin-bottom:6px">
      <select id=txsel onchange=saveTxPower() class=flex-1>
        <option value="2">2 dBm (Coolest / Near router)</option>
        <option value="5">5 dBm (Low)</option>
        <option value="8.5">8.5 dBm (Recommended / Stable)</option>
        <option value="11">11 dBm</option>
        <option value="13">13 dBm (Medium)</option>
        <option value="15">15 dBm</option>
        <option value="17">17 dBm (Standard)</option>
        <option value="18.5">18.5 dBm (High)</option>
        <option value="19.5">19.5 dBm (Max / Hottest)</option>
      </select>
      <span id=txmsg style=color:#8b949e></span>
    </div>
    <div class=hint>Lower transmit power significantly reduces ESP32-C3 PCB temperature and prevents regulator overheating.</div>

    <hr class=div>

    <div style="font-weight:600;font-size:11px;color:#8b949e;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.5px">WiFi Network Credentials</div>
    <div style="margin-bottom:8px">Connected to: <span id=wifi style=color:#3fb950;font-weight:600></span></div>
    <div class="row row-full">
      <input id=wssid placeholder="New SSID" class=flex-1>
      <input id=wpass type=password placeholder="New password" class=flex-1>
      <button onclick=saveWifi()>Change WiFi</button>
      <span id=wmsg style=color:#8b949e></span>
    </div>
  </div>

  <div class=panel>
    <div class=panel-head>
      <h2>DHCP Server &amp; System</h2>
      <span id=dhcpst class=tag></span>
    </div>
    <div class="row row-full">
      <button onclick=toggleDhcp()>Toggle DHCP Server</button>
      <span class=hint style="margin:0">When enabled, C3 hands out its own IP as DNS to network clients.</span>
    </div>
    <div class="row row-full" style="margin-top:8px">
      <button onclick=toggleCname()>Toggle CNAME check</button>
      <span id=cnamest class=tag></span>
      <span class=hint style="margin:0">Also blocks allowed names that secretly point (CNAME) to a blocked ad/tracker host.</span>
    </div>

    <hr class=div>

    <div style="font-weight:600;font-size:11px;color:#8b949e;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.5px">Firmware Updates</div>
    <div class="row row-full" id=fwota>
      <button onclick=toggleFwAuto()>Toggle auto-update</button>
      <span id=fwautost class=tag></span>
      <select id=fwch onchange=setChannel()><option value=stable>Channel: Stable</option><option value=beta>Channel: Testing</option></select>
      <button class=primary onclick=fwCheck()>Check for update now</button>
      <button onclick=fwRollback()>Roll back to previous version</button>
    </div>
    <div class=hint id=fwinfo></div>
    <div class=hint><b>Stable</b>: the version released to everyone. <b>Testing</b>: every new build from main, for trying changes first (your own board). <b>Roll back</b>: installs the version released before the current one. New firmware installs itself at night (same window as the blocklist), is signature-checked, and switches back to the old version if it can't get online. Recovery or first install: <a href="https://lakkanna.github.io/9M2PJU-ESP32-C3-AdBlocker/" target="_blank" rel="noopener" style="color:#58a6ff">open the web flasher</a> on a laptop (Chrome/Edge, board on USB).</div>
    <div style="font-weight:600;font-size:11px;color:#8b949e;margin:10px 0 6px;text-transform:uppercase;letter-spacing:0.5px">Manual firmware upload</div>
    <form id=fwf class="row row-full">
      <input type=file id=fwb accept=.bin class=flex-1>
      <button class=primary>Flash firmware</button>
      <span id=fwmsg style=color:#8b949e></span>
    </form>
    <div class=hint>Upload <code>firmware.bin</code> &mdash; device validates the image and safely reboots into it. Single-app (max-blocklist) builds have no firmware OTA slot: reflash those over USB (web flasher / esptool).</div>
  </div>

  <footer>
    <div class=sponsor-bar>
      <a href="https://buymeacoffee.com/9m2pju" target="_blank" rel="noopener" class="sponsor-btn bmac-btn">☕ Buy Me a Coffee</a>
      <a href="https://paypal.me/9m2pju" target="_blank" rel="noopener" class="sponsor-btn pp-btn">Donate with PayPal</a>
    </div>
    <div>9M2PJU ESP32-C3 AdBlocker &middot; <a href="https://github.com/Lakkanna/9M2PJU-ESP32-C3-AdBlocker" target="_blank" rel="noopener">GitHub</a> &middot; <a href="https://lakkanna.github.io/9M2PJU-ESP32-C3-AdBlocker/" target="_blank" rel="noopener">Web Flasher</a></div>
  </footer>
</div><script>
let T='',BUSY=0,PN=0,ACT=0;
// Every button action sends the CSRF token. While one is waiting for the
// board (which handles one request at a time), the clicked button shows a
// spinner and all action buttons are disabled, so repeated clicks can't
// queue up more requests; the same request is never sent twice at once.
const _fetch=window.fetch.bind(window),INF={};
function actCtl(on){document.querySelectorAll('main button,main select,.wrap button,.wrap select').forEach(b=>{if(on)b.disabled=true;else b.disabled=false})}
window.fetch=function(u,o){
  let isAct=o&&o.headers&&('X-CSRF-Token' in o.headers);
  if(!isAct)return _fetch(u,o);
  let key=(o.method||'GET')+' '+u;
  if(INF[key])return INF[key];
  let el=document.activeElement;if(el&&el.tagName==='BUTTON')el.classList.add('busybtn');
  ACT++;actCtl(true);
  let p=_fetch(u,o).finally(()=>{delete INF[key];if(el)el.classList.remove('busybtn');if(--ACT<=0){ACT=0;actCtl(false)}});
  INF[key]=p;return p};
// The board serves one request at a time. Poll one request after the other
// (never a new one while the last is still waiting), give up on a poll
// after 8 s, and stop polling while a long action (flash, fetch, update
// check) runs, so requests don't pile up and hold the board's few sockets.
function busy(on){BUSY=Math.max(0,BUSY+(on?1:-1))}
function getJ(u){let c=new AbortController(),t=setTimeout(()=>c.abort(),8000);return fetch(u,{signal:c.signal}).then(r=>r.json()).finally(()=>clearTimeout(t))}
async function poll(){if(!BUSY&&!document.hidden){try{await load()}catch(_){}if(PN++%3==0){try{await loadHealth()}catch(_){}}}setTimeout(poll,3000)}
function fmt(n){return n.toLocaleString()}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function H(){if(!T)alert('Still connecting to the board. Wait until the numbers at the top appear, then try again.');return {'X-CSRF-Token':T}}
async function load(){let s=await getJ('/stats.json');
if(s.token)T=s.token;
host.textContent='@ '+s.ip;
if(s.version)fwver.textContent='v'+s.version;
sys.innerHTML=[['Total blocked',fmt(s.blocked),'b'],['Total allowed',fmt(s.allowed),'a'],['Blocklist',fmt(s.domains)+' domains',''],
['WiFi Signal',s.rssi+' dBm',''],['Temp',s.temp+' C',''],['TX Power',(s.txpower||'8.5')+' dBm',''],['Firmware','v'+(s.version||'1.4.6')+(s.single_app?' (single-app)':''),''],['Free RAM',Math.round(s.heap/1024)+' KB',''],['Uptime',s.uptime,''],
['FS',s.fstotal?Math.round(s.fsused/1024)+' / '+Math.round(s.fstotal/1024)+' KB':'—',''],
['Clients',s.clients.length,''],['Pending',s.pending||0,''],['Bloom',s.bloom||'off',''],
['Blocklist sig',(s.blsig||'unverified')+(s.sigreq?' (required)':''),''],
['CNAME blocked',fmt(s.cnameblocked||0),'b'],['Patterns',s.patterns||0,'']]
.map(c=>`<div class=card><div class="v ${c[2]}">${c[1]}</div><div class=l>${c[0]}</div></div>`).join('');
ct.tBodies[0].innerHTML=s.clients.sort((a,b)=>(b.blocked+b.allowed)-(a.blocked+a.allowed)).map(c=>
`<tr><td>${esc(c.ip)}${c.banned?' <span class=tag style=color:#f85149>BANNED</span>':''}</td><td>${esc(c.mac)}</td>
<td class=b>${fmt(c.blocked)}</td><td class=a>${fmt(c.allowed)}</td>
<td><button class=ban onclick="fetch('/ban?ip=${encodeURIComponent(c.ip)}',{headers:H()}).then(load)">${c.banned?'Unban':'Ban'}</button></td></tr>`).join('');
cl.tBodies[0].innerHTML=s.custom.map(d=>`<tr><td>${esc(d)}</td><td style=text-align:right><button onclick="fetch('/unblock?d=${encodeURIComponent(d)}',{headers:H()}).then(load)">remove</button></td></tr>`).join('')||'<tr><td style=color:#8b949e>none yet</td></tr>';
if(document.activeElement!=uurl)uurl.value=s.upurl||'';
if(document.activeElement!=uiv)uiv.value=s.upiv||24;
if(!uhr.options.length)for(let i=0;i<24;i++)uhr.add(new Option((i<10?'0':'')+i+':00',i));
if(document.activeElement!=uauto)uauto.value=s.upauto===false?'0':'1';
if(document.activeElement!=uhr)uhr.value=s.uphour!=null?s.uphour:2;
ustat.textContent=s.upstat||'—';
sigst.textContent=((s.blsig||'unverified')+(s.sigreq?' — required':' — optional')+(s.keyid?' ('+s.keyid+')':''))||'—';
dhcpst.textContent=s.dhcp?'ON':'OFF';
dhcpst.style.color=s.dhcp?'#3fb950':'#8b949e';
cnamest.textContent=s.cname?'ON':'OFF';cnamest.style.color=s.cname?'#3fb950':'#8b949e';
wifi.textContent=s.wifi||'—';
blkst.textContent=s.blocking===false?('PAUSED'+(s.resumeIn?' ('+Math.ceil(s.resumeIn/60)+' min left)':'')):'ON';blkst.style.color=s.blocking===false?'#f0883e':'#3fb950';
fwautost.textContent=s.single_app?'USB only':(s.fwauto?'ON':'OFF');fwautost.style.color=s.fwauto&&!s.single_app?'#3fb950':'#8b949e';
fwinfo.textContent=s.single_app?'This board uses the USB-only layout. Reflash it once with the web flasher (erase) to get updates over Wi-Fi.':('Installed v'+s.version+(s.build?' build '+s.build:'')+(s.fwavail?' · latest v'+s.fwavail:'')+' · '+(s.fwstat||''));
if(document.activeElement!=fwch)fwch.value=s.fwchan||'stable';
fwota.style.display=s.single_app?'none':'';fwf.style.display=s.single_app?'none':'';
if(document.activeElement!=txsel && s.txpower)txsel.value=s.txpower;}
function addDom(){let d=dom.value.trim();if(d){fetch('/addblock?d='+encodeURIComponent(d),{headers:H()}).then(()=>{dom.value='';load()})}}
function saveUpd(){let u=uurl.value.trim();if(u&&u.indexOf('://')<0)u='https://'+u;fetch('/setupdate?u='+encodeURIComponent(u)+'&h='+(parseInt(uiv.value)||24)+'&a='+uauto.value+'&hr='+uhr.value,{headers:H()}).then(load)}
function fetchNow(){busy(1);ustat.textContent='fetching... (up to a minute)';fetch('/fetchnow',{headers:H()}).then(r=>r.text()).then(t=>{ustat.textContent=t}).catch(()=>{ustat.textContent='no answer from the board'}).finally(()=>busy(0))}
function toggleDhcp(){fetch('/dhcp',{headers:H()}).then(r=>r.text()).then(t=>{alert(t);load()})}
function toggleCname(){fetch('/cname',{headers:H()}).then(r=>r.text()).then(t=>{alert(t);load()})}
function pauseBlock(s){fetch('/pause?s='+s,{headers:H()}).then(load)}
function resumeBlock(){fetch('/resume',{headers:H()}).then(load)}
function toggleFwAuto(){fetch('/fwauto',{headers:H()}).then(r=>r.text()).then(t=>{alert(t);load()})}
function setChannel(){fetch('/fwchannel?c='+fwch.value,{headers:H()}).then(r=>r.text()).then(t=>{fwinfo.textContent=t})}
function recTest(k){if(!confirm('Run the "'+k+'" recovery test? Blocking stops until the board recovers (1-3 minutes).'))return;fetch('/selftest?kind='+k,{headers:H()}).then(r=>r.text()).then(t=>{rectest.textContent=t}).catch(()=>{rectest.textContent='test started; the board is recovering...'})}
function fwRollback(){if(!confirm('Install the previous released version on this board? It restarts afterwards. Settings stay.'))return;busy(1);fwinfo.textContent='rolling back... (about a minute, the board restarts)';fetch('/fwrollback',{headers:H()}).then(r=>r.text()).then(t=>{fwinfo.textContent=t;busy(0)}).catch(()=>{fwinfo.textContent='board is restarting with the previous version... this page reconnects by itself';setTimeout(()=>busy(0),20000)})}
function fwCheck(){busy(1);fwinfo.textContent='checking... (if a new version installs, the board restarts in about a minute)';fetch('/fwcheck',{headers:H()}).then(r=>r.text()).then(t=>{fwinfo.textContent=t;busy(0)}).catch(()=>{fwinfo.textContent='board is restarting with the new firmware... this page reconnects by itself';setTimeout(()=>busy(0),20000)})}
function toggleSigReq(){fetch('/sigrequire',{headers:H()}).then(r=>r.text()).then(t=>{alert(t);load()})}
function saveWifi(){let s=wssid.value.trim(),p=wpass.value.trim();if(!s){wmsg.textContent='enter SSID';return}
wmsg.textContent='saving...';fetch('/setwifi',{method:'POST',headers:Object.assign({'Content-Type':'application/x-www-form-urlencoded'},H()),body:'ssid='+encodeURIComponent(s)+'&pass='+encodeURIComponent(p)}).then(r=>r.text()).then(t=>{wmsg.textContent=t;})}
function saveTxPower(){let p=txsel.value;txmsg.textContent='saving...';fetch('/settxpower?p='+encodeURIComponent(p),{headers:H()}).then(r=>r.text()).then(t=>{txmsg.textContent=t;setTimeout(()=>{txmsg.textContent='';load()},1000)})}
fwf.onsubmit=async e=>{e.preventDefault();let f=fwb.files[0];if(!f)return;busy(1);fwmsg.textContent='flashing '+(f.size/1048576).toFixed(2)+' MB... (about 30-60 s, keep this page open)';
let fd=new FormData();fd.append('f',f);
try{let r=await fetch('/update',{method:'POST',headers:H(),body:fd});let txt=await r.text();fwmsg.textContent=r.ok?txt+' (page reconnects in ~20 s)':'failed: '+txt;}
catch(err){fwmsg.textContent='err: '+err.message;}
setTimeout(()=>busy(0),20000)};
upf.onsubmit=async e=>{e.preventDefault();let f=blf.files[0];if(!f)return;busy(1);
upmsg.textContent='uploading '+(f.size/1048576).toFixed(2)+' MB...';
let fd=new FormData();fd.append('f',f);let g=sgf.files[0];if(g)fd.append('g',g);
try{let r=await fetch('/upload',{method:'POST',headers:H(),body:fd});upmsg.textContent=r.ok?await r.text():'failed: '+await r.text();}
catch(_){upmsg.textContent='upload failed';}
blf.value='';sgf.value='';busy(0);};
let HJ=null;
const GY=/google|youtube|gstatic|ggpht|ytimg|googlevideo|googleapis|gvt1|gvt2|doubleclick|youtu\.be/;
function nm(d){return GY.test(d)?`<span class=hl>${esc(d)}</span>`:esc(d)}
function dur(s){s=Math.floor(s);let d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return (d?d+'d ':'')+(h?h+'h ':'')+m+'m'}
function loadHealth(){return getJ('/health.json').then(h=>{HJ=h;
let w=[];
if(h.reset&&h.reset!='power on'&&h.reset!='software restart'&&h.reset!='USB reset')w.push(`The board restarted by itself (${esc(h.reset)}). The first event below says what it was doing.`);
if(h.wifiDrops)w.push(`Wi-Fi dropped ${h.wifiDrops} time(s), last because: ${esc(h.wifiReason)}. Every site fails until it reconnects. Move the board nearer the router or raise TX power.`);
if(h.droppedFull)w.push(`The board ran out of RAM ${fmt(h.droppedFull)} time(s) with ${h.pendingMax}+ lookups waiting, and had to drop some.`);
if(h.heapMin<20000)w.push(`Free RAM dropped to ${Math.round(h.heapMin/1024)} KB at some point. Below ~45 KB the board can't download updates.`);
if(h.timeouts)w.push(`${fmt(h.timeouts)} lookup(s) got no answer from Quad9 or Cloudflare. That usually means the internet line or the board's Wi-Fi lost packets.`);
if(h.stallMax>=1000)w.push(`The board stopped answering for ${(h.stallMax/1000).toFixed(1)} s while doing: ${esc(h.stallWhat)} (${esc(h.stallAt)}).`);
if(h.rttAvg>300)w.push(`Internet lookups are slow: ${h.rttAvg} ms on average (Quad9 ${h.upMs?h.upMs[0]:'?'} ms, Cloudflare ${h.upMs?h.upMs[1]:'?'} ms). The board asks the faster one first.`);
hverdict.innerHTML=w.length?w.map(x=>`<div class=warn>${x}</div>`).join(''):`<div class=ok>No problems seen in the last ${dur(h.upS)}. ${fmt(h.queries)} lookups handled.</div>`;
hmini.innerHTML=[['Lookups',fmt(h.queries)],['Answered by Quad9 / Cloudflare',fmt(h.answered[0])+' / '+fmt(h.answered[1])],
['Re-asked Cloudflare',fmt(h.retried)],['No answer',fmt(h.timeouts)],['Waited in line / dropped',fmt(h.queued||0)+' / '+fmt(h.droppedFull)],['Longest line',h.waitPeak||0],
['Answer time avg / max',h.rttAvg+' / '+h.rttMax+' ms'],['Asked first',h.upFirst?esc(h.upFirst)+' (Quad9 '+h.upMs[0]+' ms, Cloudflare '+h.upMs[1]+' ms)':'—'],['Busiest moment',h.pendingPeak+' of '+h.pendingMax+' slots'],
['Longest pause',h.stallMax?(h.stallMax/1000).toFixed(1)+' s ('+esc(h.stallWhat)+')':'none'],['Wi-Fi drops',h.wifiDrops],
['Signal',h.rssi+' dBm'],['Lowest free RAM',Math.round(h.heapMin/1024)+' KB'],['Last restart',esc(h.reset)],
['Clock',esc(h.now)],['Last blocklist update',esc(h.lastUpdate)]]
.map(c=>`<div><b>${c[1]}</b><span>${c[0]}</span></div>`).join('');
hev.innerHTML=h.events.map(e=>`<div><span class=t>${esc(e.t)}</span>${GY.test(e.m)?`<span class=hl>${esc(e.m)}</span>`:esc(e.m)}</div>`).join('')||'<div>none</div>';
hfail.innerHTML=h.failed.map(e=>`<div><span class=t>${esc(e.t)}</span>${nm(e.d)} <span class=t>${esc(e.ip)}</span></div>`).join('')||'<div>none</div>';
hblk.innerHTML=h.blockedRecent.map(e=>`<div><span class=t>${esc(e.t)}</span>${nm(e.d)} <span class=t>${esc(e.ip)}</span></div>`).join('')||'<div>none</div>';
}).catch(()=>{hverdict.innerHTML='<div class=warn>Could not read health data.</div>'})}
function dlReport(){if(!HJ)return;let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(HJ,null,1)],{type:'application/json'}));a.download='c3adblock-health.json';document.body.appendChild(a);a.click();a.remove()}
function clearHealth(){if(confirm('Clear the health counters and logs?'))fetch('/healthreset',{headers:H()}).then(loadHealth)}
poll();
</script></body></html>)HTML";

const char PORTAL_HTML[] PROGMEM = R"HTML(<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>C3 AdBlock Setup</title><style>
*{box-sizing:border-box}
body{font:14px/1.5 system-ui,-apple-system,sans-serif;margin:0;background:#0d1117;color:#c9d1d9}
.wrap{padding:24px 20px;max-width:380px;margin:40px auto}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:22px}
input{width:100%;margin:6px 0 14px;padding:10px 12px;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:6px;font-size:14px}
input:focus{border-color:#58a6ff;outline:none}
button{width:100%;padding:11px;background:#238636;color:#fff;border:none;border-radius:6px;cursor:pointer;font-size:15px;font-weight:600}
button:hover{background:#2ea043}
h1{font-size:19px;margin:0 0 6px;color:#f0f6fc}h1 span{color:#3fb950}p{color:#8b949e;font-size:13px;margin:0 0 16px}
</style></head><body><div class=wrap><div class=card>
<h1><span>C3</span> AdBlock Setup</h1>
<p>Connect this device to your WiFi network.</p>
<form action=/save-wifi method=post autocomplete=off>
<label style="font-size:12px;color:#8b949e">Pick your Wi-Fi</label>
<select name=pick onchange="ssid.value=''" style="width:100%;margin:6px 0 8px;padding:10px 12px;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:6px;font-size:14px">
<option value="">-- choose --</option><!--OPTS-->
</select>
<label style="font-size:12px;color:#8b949e">or type the name (only if it isn't listed)</label>
<input name=ssid id=ssid placeholder="Wi-Fi name" autocomplete=off autocorrect=off autocapitalize=none spellcheck=false>
<label style="font-size:12px;color:#8b949e">Wi-Fi password</label>
<input name=pass id=pw type=password placeholder="Password" autocomplete=new-password autocorrect=off autocapitalize=none spellcheck=false>
<label style="font-size:13px;color:#8b949e;display:flex;gap:6px;align-items:center;margin:-6px 0 14px"><input type=checkbox style="width:auto;margin:0" onchange="pw.type=this.checked?'text':'password'"> show password</label>
<button>Connect to Wi-Fi</button>
</form>
<p style="margin-top:14px">Use your 2.4 GHz Wi-Fi. Tip: holding the BOOT button for 5 s later brings this page back.</p></div></div></body></html>)HTML";
