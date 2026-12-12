/* Isolated native 3x-ui fixture. Public pinned binary, synthetic DB/UUID only. */
const fs=require('node:fs'), cp=require('node:child_process'), net=require('node:net');
const http=require('node:http');
const path=require('node:path'), crypto=require('node:crypto'), assert=require('node:assert/strict');
const ROOT=path.resolve(__dirname,'../..'), HOME=process.env.WM_INCY_FIXTURE_HOME;
if(!HOME || !HOME.startsWith('/tmp/wm-incy-fixture.')) throw Error('ISOLATED_FIXTURE_HOME_REQUIRED');
const BIN=path.join(HOME,'x-ui/x-ui');
assert.equal(crypto.createHash('sha256').update(fs.readFileSync(BIN)).digest('hex'),'278d1ff2cb2db18863217c329b21a03abbaa0976700ec3696a84c67a067dbd89');
const UUID='00000000-0000-4000-8000-000000000001';
const SOURCE='https://publisher.example.com/images/wm-incy/current/incy.json';
const UAS={incy:'INCY/2.7.8/iOS',happ:'Happ/1.0',ordinary:'FixtureGeneric/1.0'};
const env={...process.env,XUI_DB_FOLDER:path.join(HOME,'db'),XUI_LOG_FOLDER:path.join(HOME,'logs'),XUI_BIN_FOLDER:path.join(HOME,'x-ui/bin'),HOME};
for(const p of [env.XUI_DB_FOLDER,env.XUI_LOG_FOLDER])fs.mkdirSync(p,{mode:0o700});
let panel,host,cookie=new Map(),csrf='',phase='INIT',lastCall,lastSubscription;
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function ingest(r){for(const x of r.headers.getSetCookie()){const s=x.split(';')[0],i=s.indexOf('=');cookie.set(s.slice(0,i),s.slice(i+1));}}
async function call(route,body){
 const headers={Accept:'application/json','X-Requested-With':'XMLHttpRequest',Origin:host,Referer:host+'/',Cookie:[...cookie].map(([k,v])=>k+'='+v).join('; ')};
 if(body!==undefined){headers['Content-Type']='application/json';headers['X-CSRF-Token']=csrf;}
 const r=await fetch(host+route,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(15000)});ingest(r);
 lastCall={route,status:r.status};assert.equal(r.status,200);const j=await r.json();
 if(j.success===false){const m=String(j.msg||'').toLowerCase();lastCall.categories=['csrf','login','port','listen','config','geo','valid'].filter(x=>m.includes(x));}
 assert.notEqual(j.success,false);return j;
}
async function login(){cookie.clear();csrf=(await call('/csrf-token')).obj;await call('/login',{username:'SyntheticFixtureUser',password:'SyntheticFixtureOnly20261212'});csrf=(await call('/csrf-token')).obj;}
async function freePort(){const s=net.createServer();await new Promise((ok,no)=>s.once('error',no).listen(0,'127.0.0.1',ok));const n=s.address().port;await new Promise(r=>s.close(r));return n;}
async function start(){
 const fd=fs.openSync(path.join(HOME,'panel.private.log'),'a',0o600);
 panel=cp.spawn(BIN,['run'],{env,cwd:path.join(HOME,'x-ui'),detached:true,stdio:['ignore',fd,fd]});fs.closeSync(fd);
 for(let i=0;i<120;i++){
  if(panel.exitCode!==null)throw Error('PANEL_EXIT');
  try{const r=await fetch(host+'/csrf-token',{signal:AbortSignal.timeout(500)});if(r.status===200){await login();return;}}catch{}
  await sleep(250);
 }
 throw Error('PANEL_START_TIMEOUT');
}
async function stop(){
 if(!panel)return;
 const p=panel;
 try{process.kill(-p.pid,'SIGTERM');}catch(e){if(e.code!=='ESRCH')throw e;}
 for(let i=0;i<100&&p.exitCode===null&&p.signalCode===null;i++)await sleep(100);
 if(p.exitCode===null&&p.signalCode===null){process.kill(-p.pid,'SIGKILL');throw Error('PANEL_STOP_TIMEOUT');}
 // Own detached group also contains the fixture's Xray child.
 try{process.kill(-p.pid,'SIGTERM');}catch(e){if(e.code!=='ESRCH')throw e;}
 panel=undefined;
}
async function restart(){await stop();await start();}
async function settings(){return (await call('/panel/api/setting/all',{})).obj;}
async function update(s){await call('/panel/api/setting/update',s);}
async function subscription(ua){
 // http.request explicitly preserves Host for the native domain guard. Fetch
 // implementations can replace it with the loopback authority.
 const r=await new Promise((resolve,reject)=>{
  const q=http.get({hostname:'127.0.0.1',port:2096,path:'/fixture-sub/fixture-native-routing',headers:{'User-Agent':ua,Host:'entry.example.com'}},res=>{
   let body='';res.setEncoding('utf8');res.on('data',x=>body+=x);res.on('end',()=>resolve({status:res.statusCode,body,headers:res.headers}));
  });q.setTimeout(15000,()=>q.destroy(Error('FIXTURE_SUB_TIMEOUT')));q.on('error',reject);
 });
 lastSubscription={status:r.status,bodyBytes:r.body.length};assert.equal(r.status,200);
 const body=r.body,lines=Buffer.from(body.trim(),'base64').toString('utf8').trim().split(/\r?\n/);
 const servers=lines.filter(x=>x.startsWith('vless://'));lastSubscription.serverCount=servers.length;
 assert.equal(servers.length,1);assert.equal(new URL(servers[0]).username,UUID);
 return {body,lines,servers,routing:r.headers.routing??null};
}
(async()=>{
 let result={status:'FAIL_NATIVE_INCY_FIXTURE',syntheticOnly:true};
 try{
  phase='INIT_DB_CLI';const port=await freePort();host='http://127.0.0.1:'+port;
  const init=cp.spawnSync(BIN,['setting','-port',String(port),'-listenIP','127.0.0.1','-webBasePath','/','-username','SyntheticFixtureUser','-password','SyntheticFixtureOnly20261212'],{env,cwd:path.join(HOME,'x-ui'),encoding:'utf8',timeout:60000});assert.equal(init.status,0);
  await start();
  phase='CONFIGURE_BASELINE';const current=await settings();
  const base={...current,publicIpv4Override:'192.0.2.1',publicIpv6Detect:false,subEnable:true,subListen:'127.0.0.1',subPort:2096,subPath:'/fixture-sub/',subDomain:'entry.example.com',subEncrypt:true,subJsonEnable:false,subClashEnable:false,subJsonAutoDetect:false,subHappAutoDetect:false,subEnableRouting:false,subRoutingRules:'',subIncyEnableRouting:false,subIncyRoutingRules:'',subJsonRoutingRules:'',remarkTemplate:'{{INBOUND}}'};
  phase='UPDATE_BASELINE';await update(base);phase='RESTART_BASELINE';await restart();phase='ADD_SYNTHETIC_INBOUND';
  await call('/panel/api/inbounds/add',{up:0,down:0,total:0,remark:'Synthetic fixture',enable:true,expiryTime:0,listen:'127.0.0.1',port:23456,protocol:'vless',tag:'fixture-vless',settings:JSON.stringify({clients:[{id:UUID,email:'fixture@example.invalid',enable:true,flow:'',limitIp:1,totalGB:0,expiryTime:0,subId:'fixture-native-routing',reset:0}],decryption:'none',fallbacks:[]}),streamSettings:JSON.stringify({network:'tcp',security:'none',tcpSettings:{acceptProxyProtocol:false,header:{type:'none'}}}),sniffing:JSON.stringify({enabled:false,destOverride:[]})});
  const baseline={};for(const [k,ua] of Object.entries(UAS)){phase='BASELINE_'+k.toUpperCase();baseline[k]=await subscription(ua);}
  phase='BUILD_THROUGH_NATIVE_HELPER';
  const input=path.join(HOME,'current.private.json'),cfg=path.join(HOME,'config.private.json'),output=path.join(HOME,'candidate.private.json');
  fs.writeFileSync(input,JSON.stringify(await settings()),{mode:0o600});
  fs.writeFileSync(cfg,JSON.stringify({node:{role:'entry'},server:{domain:'entry.example.com'},network:{subscription:{backend:'xui-native',mode:'xui-native',path:'/fixture-sub/'}}}),{mode:0o600});
  cp.execFileSync('python3',[path.join(ROOT,'scripts/lib/native_subscription.py'),'settings','--config',cfg,'--current',input,'--output',output,'--incy-install-source',SOURCE]);
  const candidate=JSON.parse(fs.readFileSync(output,'utf8'));await update(candidate);await restart();
  phase='VERIFY_AUTOROUTING_AND_OTHER_CLIENTS';
  const after=await settings();assert.equal(after.subIncyEnableRouting,true);assert.equal(after.subIncyRoutingRules,SOURCE);
  for(const [k,ua] of Object.entries(UAS)){
   const actual=await subscription(ua);assert.deepEqual(actual.servers,baseline[k].servers);
   if(k==='incy'){assert.deepEqual(actual.lines.filter(x=>!x.startsWith('vless://')),['incy://autorouting/onadd/'+SOURCE]);assert.equal(actual.routing,null);}
   else assert.equal(actual.body,baseline[k].body,'OTHER_CLIENT_BODY_CHANGED');
  }
  result={status:'PASS_NATIVE_INCY_AUTOROUTING_AND_OTHER_CLIENTS',syntheticOnly:true,incyAutoroutingSource:true,sameFixtureVpnIdentity:true,otherBodiesUnchanged:true,panelBinaryPinned:true};
 }catch(e){result.failurePhase=phase;result.errorType=e.name;result.errorCode=e.code||(/^FIXTURE_[A-Z_]+$/.test(e.message)?e.message:undefined);result.lastCall=lastCall;result.lastSubscription=lastSubscription;process.exitCode=1;}
 finally{try{await stop();result.ownedPanelStopped=true;}catch{result.ownedPanelStopped=false;process.exitCode=1;}console.log(JSON.stringify(result));}
})();
