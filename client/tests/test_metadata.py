"""Offline fixtures for metadata parsing. No external requests."""
from contextlib import contextmanager
from email.message import Message
from unittest.mock import Mock
import io
import json
import pytest
from spider_crack import osint
from spider_crack.cli import main


class FakeResponse:
    def __init__(self, data=None, headers=(), status=200):
        self.status=status; self.version=11; self.headers=Message()
        for k,v in headers: self.headers[k]=v
        self.body=io.BytesIO(json.dumps(data).encode())
    def getheaders(self): return list(self.headers.items())
    def getheader(self,k,default=None): return self.headers.get(k,default)
    def read1(self,n): return self.body.read(n)


def test_metadata_modules(monkeypatch):
    monkeypatch.setattr(osint,'public_ips',lambda host:['8.8.8.8'])
    calls=[]
    @contextmanager
    def request(url,method,timeout):
        calls.append((url,method))
        if 'crt.sh' in url:
            yield FakeResponse([{'name_value':'www.example.com\n*.example.com\nother.test'},None]); return
        if 'rdap.org' in url:
            yield FakeResponse({'handle':'FIXTURE','country':'ZZ','entities':[{'private':'not retained'}]}); return
        yield FakeResponse(headers=[('server','fixture'),('strict-transport-security','max-age=3600'),('set-cookie','session=secret; Secure; HttpOnly; SameSite=Lax'),('location','https://other.test/private')])
    monkeypatch.setattr(osint,'request',request)
    scanner=osint.Scanner('example.com',2)
    def dns(name,kind): return {'status':'OK','values':['v=spf1 -all'] if kind=='TXT' else [],'source':'fixture','query':name}
    scanner.dns=dns; scanner.dkim_selector='selector1'
    for k in osint.MODULES:
        if k=='S': continue
        result=scanner.module(k); assert isinstance(result,dict)
    assert scanner.module('B')['names']==['www.example.com']
    assert scanner.module('M')['DKIM']['query']=='selector1._domainkey.example.com'
    assert scanner.module('W')['handle']=='FIXTURE'
    assert 'entities' not in scanner.module('W')
    h=scanner.module('H'); assert h['cookie_attributes']==[{'secure':True,'http_only':True,'same_site':'lax'}]
    assert 'secret' not in str(h) and 'location' not in h['headers']
    assert sum(u=='https://example.com/' for u,m in calls)==1


def test_dns_status_and_cache(monkeypatch):
    scanner=osint.Scanner('example.com',2)
    class Answer(list): rrset=type('RR',(),{'ttl':60})()
    r=Mock(); r.to_text.return_value='8.8.8.8'
    scanner.resolver.resolve=Mock(return_value=Answer([r]))
    assert scanner.dns('example.com','A')['ttl']==60
    assert scanner.dns('example.com','A')['values']==['8.8.8.8']
    scanner.resolver.resolve.assert_called_once_with('example.com','A',search=False)


def test_provider_bounds():
    with pytest.raises(ValueError): osint.read_json(FakeResponse({'x':'x'*100}),10,2)
    with pytest.raises(ValueError): osint.read_json(FakeResponse(status=429),100,2)
    with pytest.raises(ValueError): osint.read_json(FakeResponse(headers=[('Content-Encoding','gzip')]),100,2)


def test_invalid_dkim_selector():
    for args in [['-sN','example.com','--dkim-selector','x'],['-sM','example.com','--dkim-selector','x.y']]:
        with pytest.raises(SystemExit): main(args)
