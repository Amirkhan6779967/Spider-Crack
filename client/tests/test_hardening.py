import base64
import concurrent.futures
import hashlib
import json
import socket
from pathlib import Path
from unittest.mock import Mock

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from spider_crack import identity, osint
from spider_crack.cli import main
from spider_crack.reports import clean, export


@pytest.fixture
def registered(tmp_path, monkeypatch):
    monkeypatch.setattr(identity, 'ROOT', tmp_path/'config')
    identity.configure('https://control.example.test')
    public=tmp_path/'public.json'
    scid=identity.register(public)
    return scid, public


def status(scid):
    return dict(scid=scid,mode='SIMULATION',virtual_requests=100,threshold=120000,
        active_sessions=1,contributing_sessions=1,standby_sessions=0,virtual_rps=100,
        session_virtual_rps=0,session_state='NONE',simulation_state='ONLINE',
        demo_http_status=200,progress_percent=.08,estimated_remaining_seconds=1199,
        exercise_id='a'*16,target='example.test')


@pytest.mark.parametrize('url',['http://localhost:8000','http://example.com','https://a.test/path','https://user@a.test','https://a.test?x=1','https://a.test#x','https://a.test:0','https://a.test:65536','https://a.test\n','https://a.test\\x'])
def test_reject_bad_control_url(url):
    with pytest.raises(ValueError): identity.config_url(url)


def test_private_files_and_exports(registered,tmp_path):
    scid,public=registered
    secret=identity.ROOT/'identity.json'
    original=secret.read_bytes()
    with pytest.raises(ValueError): identity.register(secret)
    with pytest.raises(ValueError): export({'x':1},'J',secret)
    link=tmp_path/'link'; link.symlink_to(secret)
    with pytest.raises(ValueError): export({'x':1},'J',link)
    assert secret.read_bytes()==original
    secret.chmod(0o644)
    with pytest.raises(ValueError): identity.load_identity()
    secret.chmod(0o600)
    assert identity.load_identity()[0]==scid
    public.write_text('unrelated')
    with pytest.raises(ValueError): identity.register(public)
    assert public.read_text()=='unrelated'


def test_concurrent_identity(tmp_path,monkeypatch):
    monkeypatch.setattr(identity,'ROOT',tmp_path/'config')
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        ids=list(pool.map(lambda i:identity.register(tmp_path/f'pub-{i}.json'),range(16)))
    assert len(set(ids))==1
    assert all(json.loads(p.read_text())['scid']==ids[0] for p in tmp_path.glob('pub-*.json'))


def test_signed_request_and_cache(registered):
    scid,public=registered
    key=Ed25519PublicKey.from_public_bytes(base64.b64decode(json.loads(public.read_text())['public_key']))
    nonces=[]
    def handler(req):
        assert req.url.path=='/v1/control'; h=req.headers; raw=req.read()
        assert h['X-SCID']==scid
        nonces.append(h['X-SC-Nonce'])
        msg=('SC1\nPOST\n/v1/control\n'+scid+'\n'+h['X-SC-Time']+'\n'+nonces[-1]+'\n'+hashlib.sha256(raw).hexdigest()).encode('ascii')
        key.verify(base64.b64decode(h['X-SC-Signature']),msg)
        assert json.loads(raw)=={'action':'status'}
        return httpx.Response(200,json=status(scid))
    c=identity.Control(transport=httpx.MockTransport(handler))
    try: c.call('status'); c.call('status')
    finally: c.close()
    assert len(set(nonces))==2
    assert identity.cached_status()['status']['virtual_requests']==100
    identity.configure('https://other.example.test')
    with pytest.raises(ValueError): identity.cached_status()


@pytest.mark.parametrize('field,value',[('virtual_rps',600),('virtual_requests',120001),('scid','fake'),('progress_percent',float('nan')),('session_state','UNKNOWN'),('exercise_id','wrong'),('contributing_sessions',True)])
def test_invalid_status(registered,field,value):
    scid,_=registered; data=status(scid); data[field]=value
    c=identity.Control(transport=httpx.MockTransport(lambda r:httpx.Response(200,json=data)))
    try:
        with pytest.raises(ValueError): c.call('status')
    finally: c.close()


def test_reject_redirect_and_oversize(registered):
    for response in (httpx.Response(302,headers={'location':'https://other.example.test/'}),httpx.Response(200,content=b'x'*70000)):
        calls=[]
        def handler(req): calls.append(req); return response
        c=identity.Control(transport=httpx.MockTransport(handler))
        try:
            with pytest.raises(ValueError): c.call('status')
            assert len(calls)==1
        finally: c.close()


def test_cache_failure_does_not_discard_session(registered,monkeypatch):
    scid,_=registered; data=status(scid); data.update(sid='SID-'+'A'*32,session_state='ACTIVE',session_virtual_rps=100)
    c=identity.Control(transport=httpx.MockTransport(lambda r:httpx.Response(200,json=data)))
    monkeypatch.setattr(identity,'save',Mock(side_effect=OSError('disk full')))
    try:
        assert c.call('start',target='example.test',method='HTTP')['sid']==data['sid']
        assert c.cache_warning
    finally: c.close()


@pytest.mark.parametrize('target',['127.0.0.1','::1','10.0.0.1','169.254.169.254','224.0.0.1','::ffff:127.0.0.1','192.0.2.1'])
def test_nonpublic_addresses(target):
    with pytest.raises(ValueError): osint.public_ips(target)


def test_mixed_dns_denied(monkeypatch):
    monkeypatch.setattr(socket,'getaddrinfo',lambda *a,**k:[(None,None,None,None,('8.8.8.8',0)),(None,None,None,None,('127.0.0.1',0))])
    with pytest.raises(ValueError): osint.public_ips('example.com')


def test_pinned_connection(monkeypatch):
    # No network: demonstrate that the checked IP, not the hostname, is connected.
    raw=Mock(); create=Mock(return_value=raw)
    monkeypatch.setattr(socket,'create_connection',create)
    context=Mock(); monkeypatch.setattr(osint.ssl,'create_default_context',lambda:context)
    c=osint.PinnedHTTPS('example.com','8.8.8.8',3); c.connect()
    create.assert_called_once_with(('8.8.8.8',443),timeout=3)
    context.wrap_socket.assert_called_once_with(raw,server_hostname='example.com')


def test_sanitization(tmp_path):
    assert clean('x\x1b[2J\u202ey\r')=='x[2Jy'
    export({'x':'<script>\u202e\x00'},'H',tmp_path/'report.html')
    body=(tmp_path/'report.html').read_text()
    assert '<script>' not in body and 'Content-Security-Policy' in body and '\u202e' not in body


def test_doctor(registered,capsys):
    assert main(['--doctor'])==0
    assert 'Network: Not checked' in capsys.readouterr().out
    (identity.ROOT/'identity.json').write_text('{invalid')
    assert main(['--doctor'])==2
