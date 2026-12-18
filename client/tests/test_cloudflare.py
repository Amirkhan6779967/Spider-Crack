import json
import stat
import httpx
import pytest
from spider_crack import identity
from test_hardening import status

CID='client-test.access'
SECRET='fake-secret-for-tests-only'

@pytest.fixture
def configured(tmp_path,monkeypatch):
    monkeypatch.setattr(identity,'ROOT',tmp_path/'config')
    identity.configure('https://control.example.test')
    scid=identity.register(tmp_path/'public.json')
    identity.configure_access(CID,SECRET)
    return scid


def test_headers_and_origin_binding(configured):
    file=identity.ROOT/'cloudflare.json'
    assert stat.S_IMODE(file.stat().st_mode)==0o600
    calls=[]
    def handler(req):
        calls.append(req)
        assert req.headers['CF-Access-Client-Id']==CID
        assert req.headers['CF-Access-Client-Secret']==SECRET
        assert req.url.host=='control.example.test'
        return httpx.Response(200,json=dict(status(configured),service_auth='VERIFIED'))
    c=identity.Control(transport=httpx.MockTransport(handler))
    try: assert c.call('status')['service_auth']=='VERIFIED'
    finally: c.close()
    identity.configure('https://other.example.test')
    with pytest.raises(ValueError): identity.Control(transport=httpx.MockTransport(handler))
    assert len(calls)==1
    identity.clear_access()
    assert not file.exists()


@pytest.mark.parametrize('code,headers,phrase',[(403,{},'denied'),(429,{},'Rate limit'),(503,{},'Service unavailable'),(302,{'location':'https://other.example.test'},'redirect'),(403,{'cf-mitigated':'challenge'},'challenge'),(200,{'cf-mitigated':'challenge'},'challenge')])
def test_no_retry_no_secret_leak(configured,code,headers,phrase):
    calls=[]
    def handler(req):
        calls.append(req)
        return httpx.Response(code,headers=headers,content=SECRET.encode())
    c=identity.Control(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(identity.ControlError,match=phrase) as e: c.call('status')
        assert SECRET not in str(e.value)
    finally: c.close()
    assert len(calls)==1


def test_service_auth_confirmation_required(configured):
    c=identity.Control(transport=httpx.MockTransport(lambda req:httpx.Response(200,json=status(configured))))
    try:
        with pytest.raises(ValueError,match='did not confirm'): c.call('status')
    finally: c.close()


def test_plain_http_and_unsafe_file(configured):
    f=identity.ROOT/'cloudflare.json'; f.chmod(0o644)
    with pytest.raises(ValueError): identity.access_headers('https://control.example.test')
    identity.configure('http://127.0.0.1:8000')
    with pytest.raises(ValueError): identity.configure_access(CID,SECRET)
