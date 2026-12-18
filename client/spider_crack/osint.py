"""Bounded public metadata lookups. No port probing or exploit execution."""
import ipaddress, re, socket, ssl, time, json, http.client
from contextlib import contextmanager
from urllib.parse import quote, urlsplit, urljoin, urlencode
import dns.resolver
import dns.reversename
from cryptography import x509
from cryptography.hazmat.primitives import hashes

DOMAIN=re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',re.I)
SECURITY_HEADERS=('strict-transport-security','content-security-policy','x-frame-options','x-content-type-options','permissions-policy','referrer-policy')
MODULES={'D':'Domain information','I':'IP information','W':'Public RDAP information','N':'DNS records','S':'TLS certificate','H':'HTTP headers','B':'Public certificate transparency names','V':'Technology hints','P':'Public DNS service hints','C':'CDN hints','F':'WAF hints','M':'Mail infrastructure','X':'Security headers','K':'Public metadata file status'}


def target_name(value):
    if not isinstance(value,str) or not value or len(value)>254 or any(c.isspace() or ord(c)<32 or ord(c)==127 for c in value) or '%' in value:
        raise ValueError('Invalid domain or IP address.')
    try: return str(ipaddress.ip_address(value))
    except ValueError: pass
    s=value.removesuffix('.').encode('idna').decode('ascii').lower()
    if not DOMAIN.fullmatch(s): raise ValueError('Invalid domain or IP address.')
    return s


def public_ips(host):
    try: addresses={str(ipaddress.ip_address(host))}
    except ValueError: addresses={r[4][0] for r in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)}
    if not addresses or any(not ipaddress.ip_address(a).is_global or ipaddress.ip_address(a).is_multicast or ipaddress.ip_address(a).is_reserved for a in addresses): raise ValueError('Only publicly routable destinations are supported by OSINT modules.')
    return sorted(addresses)


class PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to a previously checked public address, retaining TLS hostname validation."""
    def __init__(self, host, ip, timeout):
        super().__init__(host,port=443,timeout=timeout,context=ssl.create_default_context())
        self.ip=ip

    def connect(self):
        sock=socket.create_connection((self.ip,443),timeout=self.timeout)
        try:
            self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


@contextmanager
def request(url, method, timeout):
    p=urlsplit(url)
    if p.scheme!='https' or not p.hostname or p.username is not None or p.password is not None or p.port not in (None,443) or p.fragment:
        raise ValueError('Only HTTPS metadata requests on port 443 are supported.')
    host=target_name(p.hostname)
    ip=public_ips(host)[0]
    connection=PinnedHTTPS(host,ip,timeout)
    try:
        path=(p.path or '/')+('?' + p.query if p.query else '')
        connection.request(method,path,headers={'User-Agent':'Spider-Crack/1.1 public metadata','Accept-Encoding':'identity','Connection':'close'})
        response=connection.getresponse()
        try: yield response
        finally: response.close()
    finally: connection.close()


def read_json(response,limit,timeout):
    if response.status!=200: raise ValueError(f'Public provider returned HTTP {response.status}.')
    if response.getheader('Content-Encoding','identity').lower()!='identity':
        raise ValueError('Compressed provider response not supported.')
    started=time.monotonic(); data=bytearray()
    while True:
        if time.monotonic()-started>timeout: raise ValueError('Provider read deadline exceeded.')
        chunk=response.read1(min(16384,limit+1-len(data)))
        if not chunk: break
        data.extend(chunk)
        if len(data)>limit: raise ValueError('Provider response exceeds local size limit.')
    return json.loads(data)


class Scanner:
    def __init__(self,target,timeout):
        self.target=target_name(target); self.timeout=timeout; self.resolver=dns.resolver.Resolver(); self.resolver.lifetime=timeout; self.resolver.timeout=min(3,timeout); self.cache={}; self.dkim_selector=None
    def close(self): pass
    def dns(self,name,kind):
        key=(name,kind)
        if key not in self.cache:
            try:
                answer=self.resolver.resolve(name,kind,search=False)
                values=list(answer)
                self.cache[key]={'status':'OK','values':[r.to_text()[:4096] for r in values[:128]],'ttl':answer.rrset.ttl if answer.rrset else None,'truncated':len(values)>128}
            except dns.resolver.NXDOMAIN: self.cache[key]={'status':'NXDOMAIN','values':[]}
            except dns.resolver.NoAnswer: self.cache[key]={'status':'NO_ANSWER','values':[]}
            except Exception as e: self.cache[key]={'status':type(e).__name__,'values':[]}
            self.cache[key].update(source='Configured DNS resolver',record_type=kind,query=name)
        return self.cache[key]
    def headers(self,path='/'):
        if path not in self.cache:
            started=time.monotonic()
            url='https://'+('['+self.target+']' if ':' in self.target else self.target)+path
            with request(url,'HEAD',self.timeout) as r:
                values={k.lower():v[:4096] for k,v in r.getheaders() if k.lower() in SECURITY_HEADERS or k.lower() in ('server','content-type','content-length','cache-control','via','x-powered-by','cf-ray','x-cache','x-amz-cf-id')}
                cookies=[]
                for item in r.headers.get_all('set-cookie',[])[:100]:
                    attrs=[x.strip().lower() for x in item.split(';')[1:]]
                    same=next((a.split('=',1)[1] for a in attrs if a.startswith('samesite=')),None)
                    cookies.append({'secure':'secure' in attrs,'http_only':'httponly' in attrs,'same_site':same if same in ('lax','strict','none') else None})
                self.cache[path]={'http_status':r.status,'http_version':{10:'HTTP/1.0',11:'HTTP/1.1'}.get(r.version,'Unknown'),'headers':values,'cookie_attributes':cookies,'elapsed_ms':round((time.monotonic()-started)*1000,2),'source':url,'redirect_followed':False}
        return self.cache[path]

    def rdap(self,kind,value):
        url=f'https://rdap.org/{kind}/{quote(value,safe="")}'
        for _ in range(4):
            with request(url,'GET',self.timeout) as r:
                if r.status in (301,302,303,307,308):
                    loc=r.getheader('Location')
                    if not loc: raise ValueError('RDAP redirect has no location.')
                    url=urljoin(url,loc); continue
                d=read_json(r,1_000_000,self.timeout)
                if not isinstance(d,dict): raise ValueError('Invalid RDAP result.')
                return {'source':url,**{k:d[k] for k in ('ldhName','handle','status','events','startAddress','endAddress','ipVersion','name','country','type') if k in d}}
        raise ValueError('RDAP redirect limit reached.')
    def module(self,code):
        t=self.target
        if code in ('N','M','P','B'):
            try: ipaddress.ip_address(t)
            except ValueError: pass
            else: raise ValueError('This module requires a domain name.')
        if code=='D': return {'target':t,'addresses':public_ips(t),'source':'System DNS resolver'}
        if code=='N': return {k:self.dns(t,k) for k in ('A','AAAA','MX','TXT','NS','CNAME','SOA','CAA','SRV','DS','DNSKEY')}
        if code=='M': return {'MX':self.dns(t,'MX'),'SPF':[v for v in self.dns(t,'TXT')['values'] if 'v=spf1' in v.lower()],'DMARC':self.dns('_dmarc.'+t,'TXT'),'DKIM':self.dns(self.dkim_selector+'._domainkey.'+t,'TXT') if self.dkim_selector else 'Requires known selector'}
        if code=='P': return {'note':'DNS metadata only; no port scan','MX':self.dns(t,'MX'),'SRV':self.dns(t,'SRV')}
        if code=='I':
            addrs=public_ips(t); return {'addresses':[{'ip':a,'PTR':self.dns(dns.reversename.from_address(a).to_text(),'PTR')} for a in addrs[:8]],'registry':self.rdap('ip',addrs[0])}
        if code=='W':
            try: ipaddress.ip_address(t); kind='ip'
            except ValueError: kind='domain'
            return self.rdap(kind,t)
        if code=='S':
            ip=public_ips(t)[0]; ctx=ssl.create_default_context()
            with socket.create_connection((ip,443),timeout=self.timeout) as s:
                with ctx.wrap_socket(s,server_hostname=t) as tls:
                    cert=x509.load_der_x509_certificate(tls.getpeercert(binary_form=True)); ver=tls.version()
            try: san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound: san=[]
            return {'issuer':cert.issuer.rfc4514_string(),'subject':cert.subject.rfc4514_string(),'dns_names':san,'serial':hex(cert.serial_number),'valid_from':cert.not_valid_before_utc.isoformat(),'valid_until':cert.not_valid_after_utc.isoformat(),'signature_algorithm':cert.signature_algorithm_oid.dotted_string,'public_key_type':type(cert.public_key()).__name__,'sha256':cert.fingerprint(hashes.SHA256()).hex(),'tls_version':ver,'verified':True}
        if code=='H': return self.headers()
        if code=='X': return {k:('Present' if k in self.headers()['headers'] else 'Not detected') for k in SECURITY_HEADERS}
        if code in ('V','C','F'):
            h=self.headers()['headers']; keys={'V':('server','x-powered-by'),'C':('via','cf-ray','x-cache','x-amz-cf-id'),'F':('cf-ray','server')}[code]
            return {'observed_headers':{k:h[k] for k in keys if k in h},'assessment':'Hints only; not proof of a product or protection.'}
        if code=='K': return {p:self.headers(p)['http_status'] for p in ('/robots.txt','/sitemap.xml')}
        if code=='B':
            # Single passive certificate-transparency query; never contact discovered hosts.
            url='https://crt.sh/?'+urlencode({'q':'%.'+t,'output':'json'})
            with request(url,'GET',self.timeout) as r:
                rows=read_json(r,2_000_000,self.timeout)
            if not isinstance(rows,list): raise ValueError('Invalid CT result.')
            names=set()
            for row in rows:
                if not isinstance(row,dict) or not isinstance(row.get('name_value'),str): continue
                for n in row.get('name_value','').splitlines():
                    n=n.lower().rstrip('.')
                    if n.endswith('.'+t) and DOMAIN.fullmatch(n): names.add(n)
            return {'source':'crt.sh (historical CT records)','names':sorted(names)[:500],'truncated':len(names)>500}
        raise ValueError('Unknown module.')
