import {createServer} from 'node:http'
import {verify,createPublicKey} from 'node:crypto'
import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'

const config=()=>JSON.parse(readFileSync('private/server.json'))
const initial=process.env.SC_TEST==='1' && !import.meta.main ? {site:'localhost'} : config(), local=initial.site==='localhost'
const db=new DatabaseSync(process.env.SC_TEST==='1' && !import.meta.main ? ':memory:' : 'private/state.sqlite')
db.exec('CREATE TABLE IF NOT EXISTS used(n TEXT PRIMARY KEY,t INTEGER); CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY,v TEXT)')
let s=JSON.parse(db.prepare('SELECT v FROM state WHERE id=1').get()?.v??'null')??{at:Date.now(),total:0,until:0,leases:{}}
function tick(now){
  // Integrate in milliseconds, splitting at lease expiry and threshold.
  while(s.at<now){
    const ends=Object.values(s.leases)
    const rate=Math.min(5,ends.length)
    const end=Math.min(now,...ends,s.at+(rate?(1200000-s.total)/rate:Infinity))
    s.total+=(end-s.at)*rate
    s.at=end
    for(const [k,v] of Object.entries(s.leases)) if(v<=end) delete s.leases[k]
    if(!s.until && s.total>=1200000){
      s.total=1200000
      s.until=end+300000
      s.leases={}
    }
    if(s.until && end>=s.until){s.total=0;s.until=0}
  }
}
function snapshot(){
  db.prepare('INSERT OR REPLACE INTO state VALUES(1,?)').run(JSON.stringify(s))
  return {total:Math.floor(s.total/10),rps:100*Math.min(5,Object.keys(s.leases).length),until:s.until}
}
function deny(reason,status=403){throw Object.assign(Error(reason),{status})}
let keys=[],refresh=0
export function checkJWT(token,c,list,now){
  const [h,p,sig,...extra]=token.split('.')
  const decode=x=>JSON.parse(Buffer.from(x,'base64url'))
  const header=decode(h),key=list.find(k=>k.kid===header.kid && k.kty==='RSA')
  if(extra.length||!key||header.alg!=='RS256'||!verify('RSA-SHA256',Buffer.from(h+'.'+p),createPublicKey({key,format:'jwk'}),Buffer.from(sig,'base64url'))) deny('Invalid Service Credentials')
  const a=decode(p)
  if(a.iss!==c.issuer||!Array.isArray(a.aud)||!a.aud.includes(c.aud)||!Number.isFinite(a.exp)||a.exp<=now||!(a.iat<=now)||a.nbf>now||!a.common_name) deny('Invalid Service Credentials')
  return a.common_name
}
async function access(req,c){
  if(local) return 'local'
  if(!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(c.issuer)||!c.aud||req.headers.host!==c.site) deny('Invalid configuration or host')
  const token=req.headers['cf-access-jwt-assertion']
  if(!token) deny('Invalid Service Credentials')
  if(Date.now()>=refresh){
    const r=await fetch(c.issuer+'/cdn-cgi/access/certs',{redirect:'error',signal:AbortSignal.timeout(5000)})
    if(!r.ok) deny('JWKS unavailable',503)
    keys=(await r.json()).keys
    refresh=Date.now()+300000
  }
  try{return checkJWT(token,c,keys,Date.now()/1000)}catch{deny('Invalid Service Credentials')}
}
let minute=0,count=0
export function authorize(raw,signature,service,c,now){
  let m
  try{m=JSON.parse(raw)}catch{deny('Malformed request',400)}
  const client=c.clients.find(x=>x.scid===m?.scid)
  if(!client) deny('Unknown SCID')
  if(service!==client.service||m.site!==c.site||m.service!==service) deny('Invalid Service Credentials')
  if(!client.enabled) deny('Revoked SCID')
  if(!client.permissions.includes('simulate')) deny('Permission denied')
  if(client.sid!==m.sid||!m.sid) deny('Invalid session')
  if(!(client.expires>now)) deny('Expired Session')
  const key=createPublicKey(client.key)
  if(key.asymmetricKeyType!=='ed25519'||!verify(null,raw,key,Buffer.from(signature||'','base64'))) deny('Invalid signature')
  if(!['verify','pulse'].includes(m.action)||!Number.isSafeInteger(m.time)||Math.abs(now-m.time)>30000||typeof m.nonce!=='string'||!/^[a-f0-9-]{36}$/.test(m.nonce)) deny('Invalid or stale request')
  db.prepare('DELETE FROM used WHERE t<?').run(now-61000)
  if(!db.prepare('INSERT OR IGNORE INTO used VALUES(?,?)').run(m.nonce,now).changes) deny('Replay')
  tick(now)
  if(m.action==='pulse'&&!s.until) s.leases[m.sid]=Math.min(now+15000,client.expires)
  return {verified:true,cloudflare:!local,...snapshot()}
}
const api=createServer({requestTimeout:10000},async(req,res)=>{
  let status=200,result
  try{
    if(req.method!=='POST'||req.url!=='/control') deny('Unknown route',404)
    const bucket=Math.floor(Date.now()/60000)
    if(bucket!==minute){minute=bucket;count=0}
    if(++count>120) deny('Control rate limit',429)
    const service=await access(req,config())
    let raw=Buffer.alloc(0)
    for await(const chunk of req){
      if(raw.length+chunk.length>2048) deny('Request too large',413)
      raw=Buffer.concat([raw,chunk])
    }
    result=authorize(raw,req.headers['x-signature'],service,config(),Date.now())
  }catch(e){status=e.status||503;result={error:e.status?e.message:'Control dependency unavailable'}}
  console.log(JSON.stringify({time:new Date(),status,event:result.error||'Authorized'}))
  res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify(result))
})
const page=createServer((req,res)=>{
  if(req.url!=='/')return res.writeHead(404).end()
  tick(Date.now())
  const {total,rps,until}=snapshot()
  res.writeHead(until?503:200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'})
  setTimeout(()=>res.end('<meta http-equiv="refresh" content="3"><style>body{background:#101920;color:#9cecd7;font:20px monospace;margin:15%}</style>SPIDER / TRAINING<h1>'+(until?'503 / Offline':'Online')+'</h1>'+total+' / 120000 &middot; '+rps+' virtual RPS<br>'+(until?'Recovery '+Math.ceil((until-Date.now())/1000)+' s':'<script>document.body.animate([{opacity:0},{opacity:1}],'+Math.round(total/50)+')</script>')),until?0:Math.round(total/60))
})
if(import.meta.main){
  api.listen(8787,'127.0.0.1')
  page.listen(8788,'127.0.0.1')
}



