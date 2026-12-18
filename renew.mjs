import {readFileSync,writeFileSync} from 'node:fs'
import {randomUUID} from 'node:crypto'
const load=name=>JSON.parse(readFileSync('private/'+name+'.json'))
const c=load('client'),s=load('server')
if(s.site!=='localhost'||c.site!==s.site) throw Error('Local only')
const x=s.clients.find(v=>v.scid===c.scid && v.enabled)
x.sid=c.sid=randomUUID()
x.expires=Date.now()+3600000
for(const [name,data] of Object.entries({client:c,server:s})) writeFileSync('private/'+name+'.json',JSON.stringify(data,null,2))
