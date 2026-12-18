"""Safe, atomic report exports. All external strings are untrusted."""
import json
import html
import unicodedata
from xml.etree.ElementTree import Element, SubElement, tostring
from .identity import protected_output, save


def clean(value):
    # Preserve newline/tab; remove terminal escapes, bidi controls and unpaired surrogates.
    return ''.join(c for c in str(value) if c in '\n\t' or unicodedata.category(c) not in ('Cc','Cf','Cs'))


def text(data):
    return '\n'.join(f'{clean(k).upper():<25} '+clean(json.dumps(v,ensure_ascii=False,indent=2) if isinstance(v,(dict,list)) else v) for k,v in data.items())+'\n'


def export(data,fmt,path):
    p=protected_output(path)
    if fmt=='J': output=json.dumps(data,ensure_ascii=True,indent=2,allow_nan=False)+'\n'
    elif fmt=='N': output=text(data)
    elif fmt=='X':
        root=Element('spider-crack-report')
        for k,v in data.items(): SubElement(root,'field',name=clean(k)).text=json.dumps(v,ensure_ascii=True,allow_nan=False)
        output=tostring(root,encoding='unicode',xml_declaration=True)
    elif fmt=='H':
        rows=''.join('<tr><th scope="row">'+html.escape(clean(k))+'</th><td><pre>'+html.escape(clean(json.dumps(v,ensure_ascii=False,indent=2) if isinstance(v,(dict,list)) else v))+'</pre></td></tr>' for k,v in data.items())
        output='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>Spider-Crack report</title><style>body{background:#13141a;color:#eee;font:16px system-ui;max-width:1000px;margin:2rem auto;padding:1rem}table{width:100%;border-collapse:collapse}th,td{border:1px solid #41424d;padding:.7rem;text-align:left;vertical-align:top}th{width:25%;color:#c9c2f4}pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0}</style></head><body><h1>Spider-Crack report</h1><table>'+rows+'</table></body></html>'
    else: raise ValueError('Invalid export format.')
    save(p,output.encode('utf-8'))
