import {sign,randomUUID,generateKeyPairSync} from 'node:crypto'
import assert from 'node:assert/strict'
process.env.SC_TEST='1'
const {authorize,checkJWT}=await import('./server.mjs')
const pair=generateKeyPairSync('ed25519')
let t=Date.now()
const x={site:'localhost',service:'local',scid:randomUUID(),sid:randomUUID(),enabled:true,permissions:['simulate'],expires:t+3600000,key:pair.publicKey.export({type:'spki',format:'pem'})}
const c={site:x.site,clients:[x]}
function send(client=x,nonce=randomUUID(),bad=false){
  const raw=Buffer.from(JSON.stringify({...client,action:'pulse',time:t,nonce}))
  return authorize(raw,bad?'bad':sign(null,raw,pair.privateKey).toString('base64'),'local',c,t)
}
const n=randomUUID()
assert.equal(send(x,n).rps,100)
assert.throws(()=>send(x,n),/Replay/)
assert.throws(()=>send(x,n,true),/signature/)
x.enabled=false
assert.throws(()=>send(),/Revoked/)
x.enabled=true
for(let i=1;i<6;i++) c.clients.push({...x,scid:randomUUID(),sid:randomUUID()})
for(let i=0;i<48;i++){
  const a=c.clients.map(client=>send(client)).at(-1)
  assert.equal(a.rps,500)
  assert.equal(a.total,i*2500)
  t+=5000
}
assert.equal(send().until,t+300000)
t+=299999
assert.equal(send().rps,0)
t++
assert.equal(send().total,0)
t+=30000
assert.equal(send().total,1500)
const rsa=generateKeyPairSync('rsa',{modulusLength:2048})
const keys=[{...rsa.publicKey.export({format:'jwk'}),kid:'a'}]
const enc=o=>Buffer.from(JSON.stringify(o)).toString('base64url')
const data=enc({alg:'RS256',kid:'a'})+'.'+enc({iss:'team',aud:['control'],iat:1,exp:100,common_name:'client.access'})
const token=data+'.'+sign('sha256',Buffer.from(data),rsa.privateKey).toString('base64url')
const cfg={issuer:'team',aud:'control'}
assert.equal(checkJWT(token,cfg,keys,50),'client.access')
assert.throws(()=>checkJWT(token,cfg,keys,101))
assert.throws(()=>checkJWT(token,{...cfg,aud:'wrong'},keys,50))
console.log('Integration OK')
