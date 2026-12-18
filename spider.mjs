import {readFileSync} from 'node:fs'
import {sign,randomUUID} from 'node:crypto'
import {setTimeout as sleep} from 'node:timers/promises'
const c=JSON.parse(readFileSync('private/client.json'))
const local=c.site==='localhost'
async function call(action){
  const {site,scid,sid,service}=c
  if(!local&&(!/^[a-z0-9.-]+$/.test(site)||!process.env.CF_SECRET||process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0')) throw Error('Check host, TLS and service credentials')
  const body=JSON.stringify({site,scid,sid,service,action,time:Date.now(),nonce:randomUUID()})
  const headers={'X-Signature':sign(null,Buffer.from(body),c.key).toString('base64')}
  if(!local) Object.assign(headers,{'CF-Access-Client-Id':service,'CF-Access-Client-Secret':process.env.CF_SECRET})
  const r=await fetch((local?'http://127.0.0.1:8787':'https://'+site)+'/control',{method:'POST',headers,body,redirect:'manual',signal:AbortSignal.timeout(9000)})
  if(r.headers.get('cf-mitigated')==='challenge') throw Error('Cloudflare Challenge HTTP '+r.status)
  const data=await r.json().catch(()=>null)
  if(!r.ok) throw Error('HTTP '+r.status+' '+(data?.error||({403:'Access denied',429:'Rate limited',503:'Unavailable'}[r.status]||'Unexpected response')))
  if(data?.verified!==true||data.cloudflare!==!local) throw Error('Unexpected Control API response')
  return data
}
try{
  console.log('Starting Spider-Crack\n\nInitiating Cloudflare authentication')
  await call('verify')
  console.log('Service authentication: '+(local?'Skipped (local)':'Passed')+'\n\nInitiating client verification')
  await call('verify')
  console.log('SCID verification: Passed\nSignature verification: Passed\nSession authorization: Granted\n\nCONTROL API          AVAILABLE\nCLOUDFLARE           '+(local?'LOCAL ONLY':'ACTIVE')+'\nCLIENT IDENTITY      VERIFIED\nTLS                  '+(local?'LOCAL HTTP':'VERIFIED')+'\nEXECUTION MODE       SIMULATED\n\nInitiating simulation session')
  while(true){
    const state=await call('pulse')
    console.log(state.total,'virtual requests |',state.rps,'virtual RPS')
    if(state.until){console.log('Recovery:',new Date(state.until).toISOString());break}
    await sleep(5000)
  }
}catch(e){
  console.error(e.name==='TimeoutError'?'Connection Timeout':e.cause?.code||e.message)
  process.exitCode=1
}
