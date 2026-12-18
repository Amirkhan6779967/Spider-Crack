import {generateKeyPairSync,randomUUID} from 'node:crypto'
import {mkdirSync,writeFileSync} from 'node:fs'
const [site='localhost',issuer='',aud='',service='local']=process.argv.slice(2)
if(site!=='localhost' && (!/^[a-z0-9.-]+$/.test(site)||!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer)||!aud||!service.endsWith('.access'))) throw Error('Check setup arguments')
const {publicKey,privateKey}=generateKeyPairSync('ed25519')
const id={site,scid:randomUUID(),sid:randomUUID(),service}
mkdirSync('private',{mode:0o700})
function save(name,o){
  writeFileSync('private/'+name+'.json',JSON.stringify(o,null,2),{flag:'wx',mode:0o600})
}
save('client',{...id,key:privateKey.export({format:'pem',type:'pkcs8'})})
save('server',{site,issuer,aud,clients:[{...id,enabled:true,permissions:['simulate'],expires:Date.now()+3600000,key:publicKey.export({format:'pem',type:'spki'})}]})
