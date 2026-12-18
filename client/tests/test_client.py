import json, pytest
from spider_crack import identity
from spider_crack.cli import parser, main
from spider_crack.osint import target_name,public_ips
from spider_crack.reports import export


def test_cli():
    a=parser().parse_args(['-dH','example.test','-vv']); assert a.method=='HTTP' and a.v==2
    a=parser().parse_args(['-sN','-sS','example.com','-T5']); assert a.scans==['N','S'] and a.T=='5'
    assert main(['-dMethods'])==0
    with pytest.raises(SystemExit): main(['-A','-dH','example.test'])


def test_identity(tmp_path,monkeypatch):
    monkeypatch.setattr(identity,'ROOT',tmp_path/'config')
    identity.configure('https://control.example.test'); public=tmp_path/'public.json'
    a=identity.register(public); b=identity.register(public); assert a==b
    assert 'private_key' not in json.loads(public.read_text()); assert (identity.ROOT/'identity.json').stat().st_mode&0o777==0o600
    with pytest.raises(ValueError): identity.config_url('http://example.com')
    assert identity.config_url('http://127.0.0.1:8000')=='http://127.0.0.1:8000'


def test_scope_and_export(tmp_path):
    assert target_name('Example.COM.')=='example.com'
    with pytest.raises(ValueError): target_name('https://example.com/')
    with pytest.raises(ValueError): public_ips('127.0.0.1')
    for k in 'NJXH': export({'x':'<script>alert(1)</script>'},k,tmp_path/k)
    assert '<script>' not in (tmp_path/'H').read_text()
