"""Local credentials and bounded, signed requests to the classroom API."""
import base64
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = Path(os.environ.get('SC_CONFIG_DIR', str(Path(os.environ.get('XDG_CONFIG_HOME', Path.home()/'.config'))/'spider-crack')))
SCID = re.compile(r'SCID-[A-F0-9]{32}')
SID = re.compile(r'SID-[A-F0-9]{32}')
MAX_RESPONSE = 65536


class ControlError(ValueError):
    def __init__(self, status, message):
        self.status = status
        super().__init__(f'Control API {status}: {message}')


def private_root():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Configuration directory must be owned by you, not a symlink, and mode 0700.')
    return ROOT


def read_private(name):
    path = private_root()/name
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError(f'Unsafe permissions or file type for {name}; use a regular file with mode 0600.')
        data = f.read(MAX_RESPONSE+1)
    if len(data)>MAX_RESPONSE:
        raise ValueError(f'{name} exceeds size limit.')
    try:
        obj=json.loads(data)
        if not isinstance(obj,dict): raise ValueError()
        return obj
    except (ValueError, UnicodeError):
        raise ValueError(f'Invalid {name} format.') from None


def save(path: Path, value: bytes, exclusive=False):
    """Atomic publication; concurrent readers never observe partially written keys."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.sc-', dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        if exclusive:
            os.link(tmp,path,follow_symlinks=False)
        else:
            os.replace(tmp,path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def config_url(url):
    if not isinstance(url,str) or any(c.isspace() or ord(c)<32 or ord(c)==127 for c in url) or '\\' in url:
        raise ValueError('Invalid control origin.')
    p=urlsplit(url)
    if p.scheme not in ('https','http') or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment or p.path not in ('','/'):
        raise ValueError('Expected HTTPS control origin without a path.')
    if p.port is not None and not 1<=p.port<=65535:
        raise ValueError('Invalid control port.')
    if p.scheme=='http' and p.hostname not in ('127.0.0.1','::1'):
        raise ValueError('HTTP is only permitted for numeric loopback development addresses.')
    try: return str(httpx.URL(url)).rstrip('/')
    except httpx.InvalidURL: raise ValueError('Invalid control origin.') from None


def configure(url):
    url=config_url(url)
    root=private_root()
    save(root/'config.json',json.dumps({'server':url},indent=2).encode())



def configure_access(client_id, client_secret):
    """Store the service credential separately, bound to the selected HTTPS origin."""
    origin = config_url(read_private('config.json').get('server'))
    if not origin.startswith('https://'):
        raise ValueError('Cloudflare Service Auth requires HTTPS.')
    if not isinstance(client_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}\.access',client_id):
        raise ValueError('Invalid Cloudflare Client ID.')
    if not isinstance(client_secret,str) or not re.fullmatch(r'[A-Za-z0-9_-]{16,256}',client_secret):
        raise ValueError('Invalid Cloudflare Client Secret format.')
    save(private_root()/'cloudflare.json',json.dumps({'origin':origin,'client_id':client_id,'client_secret':client_secret}).encode())


def access_headers(origin):
    try: d=read_private('cloudflare.json')
    except FileNotFoundError: return {}
    if d.get('origin') != origin or not origin.startswith('https://'):
        raise ValueError('Service credentials belong to another origin. Reconfigure or remove them.')
    cid, secret = d.get('client_id'), d.get('client_secret')
    if not isinstance(cid,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}\.access',cid) or not isinstance(secret,str) or not re.fullmatch(r'[A-Za-z0-9_-]{16,256}',secret):
        raise ValueError('Invalid stored service credentials.')
    return {'CF-Access-Client-Id':cid,'CF-Access-Client-Secret':secret}


def clear_access():
    (private_root()/'cloudflare.json').unlink(missing_ok=True)


def control_error(status, headers):
    if headers.get('cf-mitigated','').lower() == 'challenge':
        return ControlError(status,'Cloudflare challenge received. Operation stopped; contact the lab administrator.')
    if 300 <= status < 400:
        return ControlError(status,'Unexpected redirect or Access login. No redirect followed; check Service Auth configuration.')
    detail={400:'Invalid request.',401:'Authentication rejected; check key registration, revocation and clock.',403:'Access, target or operation denied; check service credentials and permissions.',404:'Session expired or unavailable.',409:'Lab not available, replay rejected or request conflict.',429:'Rate limit reached. Operation stopped; wait before retrying manually.',503:'Service unavailable. Operation stopped; check Control API health.'}.get(status,'Request rejected.')
    return ControlError(status,detail)

def load_identity():
    d=read_private('identity.json')
    try:
        scid=d['scid']
        if not isinstance(scid,str) or not SCID.fullmatch(scid): raise ValueError()
        key=Ed25519PrivateKey.from_private_bytes(base64.b64decode(d['private_key'],validate=True))
    except (KeyError, TypeError, ValueError):
        raise ValueError('Invalid identity file. Restore from a trusted backup.') from None
    return scid,key


def protected_output(path):
    """Never allow reports or registration exports to overwrite local credentials."""
    path=Path(path)
    root=ROOT.resolve()
    if path.resolve().is_relative_to(root):
        raise ValueError('Output must be outside the private configuration directory.')
    if path.is_symlink():
        raise ValueError('Refusing symlink output.')
    if path.exists() and not path.is_file():
        raise ValueError('Output must be a regular file.')
    return path


def register(out):
    out=protected_output(out)
    root=private_root()
    try: scid,key=load_identity()
    except FileNotFoundError:
        scid='SCID-'+secrets.token_hex(16).upper()
        key=Ed25519PrivateKey.generate()
        raw=key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
        try: save(root/'identity.json',json.dumps({'scid':scid,'private_key':base64.b64encode(raw).decode()}).encode(),True)
        except FileExistsError: scid,key=load_identity()
    public=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    value={'scid':scid,'public_key':base64.b64encode(public).decode()}
    if out.exists():
        # Only allow an identical existing public export; avoid destroying other files.
        if out.stat().st_size>MAX_RESPONSE or json.loads(out.read_text())!=value:
            raise ValueError('Public export already exists and differs; choose a new file.')
    else:
        save(out,json.dumps(value,indent=2).encode(),True)
    return scid


def validate_status(result, scid, action, payload):
    if not isinstance(result,dict) or result.get('scid')!=scid or result.get('mode')!='SIMULATION':
        raise ValueError('Invalid control response identity or mode.')
    for field, low, high in [('virtual_requests',0,120000),('threshold',120000,120000),('active_sessions',0,100),('contributing_sessions',0,5),('standby_sessions',0,100),('virtual_rps',0,500),('session_virtual_rps',0,100)]:
        n=result.get(field)
        if type(n) is not int or not low<=n<=high: raise ValueError('Invalid control response: '+field)
    if result['virtual_rps']!=result['contributing_sessions']*100 or result['active_sessions']!=result['contributing_sessions']+result['standby_sessions']:
        raise ValueError('Inconsistent session counters.')
    if result.get('session_state') not in ('ACTIVE','STANDBY','NONE') or result.get('simulation_state') not in ('ONLINE','ELEVATED','OVERLOADED','CRITICAL','UNSTABLE','COMPLETED','DISARMED') or result.get('demo_http_status') not in (200,503):
        raise ValueError('Invalid control response state.')
    if result['session_virtual_rps']!=(100 if result['session_state']=='ACTIVE' else 0): raise ValueError('Invalid session contribution.')
    if (result['simulation_state']=='COMPLETED')!=(result['virtual_requests']==120000):
        raise ValueError('Inconsistent completion state.')
    progress=result.get('progress_percent')
    if type(progress) not in (int,float) or not 0<=progress<=100 or abs(progress-round(result['virtual_requests']/1200,2))>.011:
        raise ValueError('Invalid control response progress.')
    eta=result.get('estimated_remaining_seconds')
    if eta is not None and (type(eta) is not int or not 0<=eta<=1200): raise ValueError('Invalid ETA.')
    if action in ('start','heartbeat','stop'):
        if not isinstance(result.get('sid'),str) or not SID.fullmatch(result['sid']): raise ValueError('Invalid session ID in response.')
        if action!='start' and result['sid']!=payload['sid']: raise ValueError('Session mismatch.')
        if action=='start' and result['session_state'] not in ('ACTIVE','STANDBY'): raise ValueError('Start did not return an active or standby session.')
    if action=='start' and result.get('target')!=payload['target']: raise ValueError('Target mismatch.')
    if not isinstance(result.get('exercise_id'),str) or not re.fullmatch(r'[a-f0-9]{16}',result['exercise_id']): raise ValueError('Invalid exercise ID.')
    return result


def cached_status():
    d=read_private('last_status.json')
    scid,_=load_identity()
    url=config_url(read_private('config.json').get('server'))
    if d.get('origin')!=url or d.get('scid')!=scid:
        raise ValueError('Cached status belongs to another identity or control origin.')
    if type(d.get('cached_at_unix')) not in (int,float): raise ValueError('Invalid cache timestamp.')
    validate_status(d.get('status'),scid,'status',{})
    return d


class Control:
    def __init__(self,timeout=10,transport=None):
        self.url=config_url(read_private('config.json').get('server'))
        self.scid,self.key=load_identity()
        self.service_headers=access_headers(self.url)
        self.http=httpx.Client(timeout=timeout,trust_env=False,follow_redirects=False,transport=transport)
        self.cache_warning=False

    def close(self): self.http.close()

    def call(self,action,**data):
        if action not in ('start','heartbeat','stop','status'):
            raise ValueError('Unsupported classroom operation.')
        raw=json.dumps({'action':action,**data},separators=(',',':'),sort_keys=True).encode()
        stamp=str(int(time.time())); nonce=secrets.token_hex(16)
        msg=('SC1\nPOST\n/v1/control\n'+self.scid+'\n'+stamp+'\n'+nonce+'\n'+hashlib.sha256(raw).hexdigest()).encode('ascii')
        headers={'X-SCID':self.scid,'X-SC-Time':stamp,'X-SC-Nonce':nonce,'X-SC-Signature':base64.b64encode(self.key.sign(msg)).decode(),'Content-Type':'application/json','Accept-Encoding':'identity'}
        headers.update(self.service_headers)
        deadline=time.monotonic()+max(1,self.http.timeout.read or 10)
        with self.http.stream('POST',self.url+'/v1/control',content=raw,headers=headers) as r:
            if r.status_code!=200 or r.headers.get('cf-mitigated','').lower()=='challenge':
                raise control_error(r.status_code,r.headers)
            if r.headers.get('Content-Encoding','identity').lower()!='identity': raise ValueError('Compressed control response not supported.')
            body=bytearray()
            for chunk in r.iter_bytes(chunk_size=4096):
                if time.monotonic()>deadline: raise ValueError('Control response deadline exceeded.')
                body.extend(chunk)
                if len(body)>MAX_RESPONSE: raise ValueError('Control response too large.')
            status=r.status_code
        try: result=json.loads(body)
        except (ValueError,UnicodeError): raise ValueError('Control response is not valid JSON.') from None
        result=validate_status(result,self.scid,action,data)
        if self.service_headers and result.get('service_auth')!='VERIFIED':
            raise ValueError('Control server did not confirm Cloudflare Service Auth.')
        if result.get('service_auth','NOT_REQUIRED') not in ('VERIFIED','NOT_REQUIRED'):
            raise ValueError('Invalid service authentication state.')
        # A local cache failure must not cause a successfully started session to be lost.
        try:
            save(private_root()/'last_status.json',json.dumps({'origin':self.url,'scid':self.scid,'cached_at_unix':time.time(),'status':result},indent=2).encode())
        except (OSError,ValueError): self.cache_warning=True
        return result
