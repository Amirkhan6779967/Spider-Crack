import getpass
import argparse, datetime as dt, json, platform, re, signal, sys, time, uuid
import httpx
from . import __version__
from . import identity
from .identity import Control, configure, load_identity, register, cached_status, protected_output, SID
from .osint import MODULES, Scanner, target_name
from .reports import export, text, clean

METHODS={'H':'HTTP','S':'HTTPS','T':'TCP','U':'UDP','L':'SLOWLORIS','M':'MIXED','A':'ALL'}


def print_line(value='',**kwargs): print(clean(value),flush=True,**kwargs)


def parser():
    p=argparse.ArgumentParser(prog='spider-crack',description='Spider-Crack public metadata and isolated classroom simulator',allow_abbrev=False)
    p.add_argument('target',nargs='?'); scans=p.add_argument_group('OSINT')
    for k,v in MODULES.items(): scans.add_argument('-s'+k,dest='scans',action='append_const',const=k,help=v)
    scans.add_argument('-A',dest='all_scans',action='store_true',help='Comprehensive implemented OSINT modules')
    scans.add_argument('--dkim-selector',help='Known DKIM selector for the mail module; no guessing')
    modes=p.add_argument_group('Classroom simulation (synthetic counters only)'); group=modes.add_mutually_exclusive_group()
    for k,v in METHODS.items(): group.add_argument('-d'+k,dest='method',action='store_const',const=v,help=v+' simulation')
    group.add_argument('-dStatus','-dInfo','--connection','--server-status','--verify','--sync',dest='status',action='store_true',help='Read authenticated lab status')
    group.add_argument('-dStop',metavar='SID',help='Stop a session owned by this identity')
    group.add_argument('-dMethods',action='store_true',help='List simulation labels')
    group.add_argument('--configure',metavar='HTTPS_URL'); group.add_argument('--register',nargs='?',const='spider-crack-public.json',metavar='PUBLIC_FILE',help='Generate identity or export its public key for local owner registration')
    group.add_argument('--scid','--identity',dest='identity',action='store_true'); group.add_argument('--offline',action='store_true',help='Read last saved lab state without network')
    group.add_argument('--configure-cloudflare',action='store_true',help='Prompt for service credentials for the selected HTTPS origin'); group.add_argument('--clear-cloudflare',action='store_true',help='Remove stored service credentials');
    group.add_argument('--doctor',action='store_true'); p.add_argument('-v',action='count',default=0); p.add_argument('-d',dest='debug',action='store_true',help='Debug exceptions'); p.add_argument('--no-color',action='store_true',help='Output is always plain text')
    p.add_argument('--timeout',type=float,default=10); p.add_argument('--stats-every',type=float,default=5); p.add_argument('-T',choices=list('012345'),default='3',help='OSINT timing profile; does not change virtual rate')
    for k in ('N','J','X','H','A'): p.add_argument('-o'+k,metavar='FILE' if k!='A' else 'PREFIX',help='Export '+{'N':'TXT','J':'JSON','X':'XML','H':'HTML','A':'all formats'}[k])
    p.add_argument('-V',action='version',version='Spider-Crack '+__version__); return p


def validate_exports(args):
    paths=[]
    for k in ('N','J','X','H'):
        if getattr(args,'o'+k): paths.append(protected_output(getattr(args,'o'+k)).resolve())
        if args.oA: paths.append(protected_output(args.oA+{'N':'.txt','J':'.json','X':'.xml','H':'.html'}[k]).resolve())
    if len(paths)!=len(set(paths)): raise ValueError('Export paths must be distinct.')


def exports(args,report):
    validate_exports(args)
    for k in ('N','J','X','H'):
        path=getattr(args,'o'+k)
        if path: export(report,k,path)
        if args.oA: export(report,k,args.oA+{'N':'.txt','J':'.json','X':'.xml','H':'.html'}[k])


def banner(): print_line(f'Starting Spider-Crack {__version__} at {dt.datetime.now().astimezone():%Y-%m-%d %H:%M:%S %z}')


def status_line(s,elapsed):
    print_line(f'Stats: {dt.timedelta(seconds=int(elapsed))} elapsed; {s["active_sessions"]} active session(s)')
    eta=s['estimated_remaining_seconds']; remaining=str(dt.timedelta(seconds=eta)) if eta is not None else 'Unknown'
    print_line(f'Simulation Timing: About {s["progress_percent"]:.2f}% done; remaining: {remaining}')
    print_line(f'SIMULATED counters:')
    print_line(f'Virtual requests: {s["virtual_requests"]}/{s["threshold"]}; global virtual rate: {s["virtual_rps"]} req/s; session state: {s["session_state"]}; isolated demo HTTP: {s["demo_http_status"]}')


def scan(args):
    codes=list(MODULES) if args.all_scans else list(dict.fromkeys(args.scans)); target=target_name(args.target)
    # Public metadata requests stay sequential at every timing setting.
    delay={'0':1,'1':.7,'2':.4,'3':.2,'4':.1,'5':.1}[args.T]
    scanner=Scanner(target,args.timeout); scanner.dkim_selector=args.dkim_selector; start=time.monotonic(); started_at=dt.datetime.now(dt.timezone.utc).isoformat(); results={}; errors=0
    try:
        for idx,k in enumerate(codes):
            t=time.monotonic(); name=MODULES[k]
            if args.v: print_line('Initiating '+name)
            try:
                data=scanner.module(k)
                failed=[v for v in data.values() if isinstance(v,dict) and 'status' in v and v['status'] not in ('OK','NO_ANSWER','NXDOMAIN')]
                result={'status':'Partial' if failed else 'OK','data':data}
                if failed: errors+=1
            except Exception as e:
                if args.debug: raise
                errors+=1; result={'status':'Unavailable','error':type(e).__name__,'detail':clean(str(e))[:300]}
            result['elapsed_seconds']=round(time.monotonic()-t,3); result['observed_at']=dt.datetime.now(dt.timezone.utc).isoformat(); results[name]=result
            if args.v: print_line(f'Completed {name}, {result["elapsed_seconds"]:.2f}s elapsed; {result["status"]}')
            if args.v>1: print_line(json.dumps(result,ensure_ascii=False))
            if idx<len(codes)-1: time.sleep(delay)
    finally: scanner.close()
    report={'version':__version__,'operation_id':str(uuid.uuid4()),'target':target,'mode':'PUBLIC_METADATA','started_at':started_at,'finished_at':dt.datetime.now(dt.timezone.utc).isoformat(),'results':results,'elapsed_seconds':round(time.monotonic()-start,3),'unavailable_modules':errors}
    print_line('\nSpider-Crack scan report for '+target); print_line(text(report)); print_line(f'Spider-Crack done: 1 target analyzed in {report["elapsed_seconds"]:.2f} seconds.'); exports(args,report)
    return 2 if errors==len(codes) else 3 if errors else 0


def verified_log(control, result, elapsed):
    print_line(f'Completed server connection, {elapsed:.3f}s elapsed')
    print_line('Service authentication: '+('Passed' if control.service_headers and result.get('service_auth')=='VERIFIED' else 'Not configured'))
    print_line('Initiating client verification')
    print_line('SCID verification: Passed')
    print_line('Signature verification: Passed')
    print_line('CONTROL API          AVAILABLE')
    print_line('CLOUDFLARE ACCESS    '+('VERIFIED' if control.service_headers and result.get('service_auth')=='VERIFIED' else 'NOT CONFIGURED'))
    print_line('CLIENT IDENTITY      VERIFIED')
    print_line('TLS                  '+('VERIFIED' if control.url.startswith('https://') else 'LOCAL HTTP'))
    print_line('EXECUTION MODE       SIMULATED')


def run_control(args):
    print_line('Initiating control server connection'); start=time.monotonic(); control=Control(min(args.timeout,5) if args.method else args.timeout); sid=None; last=None; blocked=False
    try:
        if control.service_headers: print_line('Initiating Cloudflare authentication')
        if args.method:
            target=target_name(args.target)
            last=control.call('start',target=target,method=args.method); sid=last['sid']; exercise_id=last['exercise_id']
            verified_log(control,last,time.monotonic()-start); print_line('Target authorization: Passed'); print_line('Session authorization: Granted'); print_line('Initiating simulation session')
            print_line(f'SCID: {control.scid}\nSession ID: {sid}\nTarget: {target}\nSimulation type: {args.method}\nMode: SIMULATION (no attack traffic)')
            while True:
                status_line(last,time.monotonic()-start)
                if args.v>1: print_line(text(last))
                if last['simulation_state']=='COMPLETED':
                    print_line('Virtual request threshold reached.'); print_line('Isolated demo maintenance status: '+str(last['demo_http_status'])); break
                if last['session_state']=='NONE' or last['simulation_state']=='DISARMED':
                    raise ValueError('Session no longer active. Start a new session only after owner authorization.')
                time.sleep(args.stats_every)
                # Never automatically repeat start; a lost response might have created a session.
                last=control.call('heartbeat',sid=sid)
                if last['exercise_id']!=exercise_id: raise ValueError('Exercise changed; ending local session.')
        elif args.dStop:
            last=control.call('stop',sid=args.dStop); print_line(text(last))
        else:
            last=control.call('status'); verified_log(control,last,time.monotonic()-start); print_line(text(last))
        if control.cache_warning: print_line('WARNING: Local status cache could not be saved.',file=sys.stderr)
        if last: exports(args,{'version':__version__,'observed_at':dt.datetime.now(dt.timezone.utc).isoformat(),'mode':'SIMULATION','status':last})
        print_line('Spider-Crack done.'); return 0
    except KeyboardInterrupt:
        print_line('\nReceived SIGINT. Closing current session.'); return 130
    except (httpx.RequestError,ValueError) as e:
        blocked=True
        if args.debug: raise
        print_line('ERROR: '+(type(e).__name__ if isinstance(e,httpx.RequestError) else str(e)),file=sys.stderr)
        if sid: print_line('WARNING: Session closure not confirmed; server lease will expire.',file=sys.stderr)
        if isinstance(e,httpx.RequestError):
            print_line('Operating mode: OFFLINE. No virtual requests are queued.')
            if args.method and not sid: print_line('WARNING: Start result unknown; any unconfirmed server session expires automatically.')
        return 2
    finally:
        if sid and not blocked and not (last and last.get('simulation_state')=='COMPLETED'):
            try: control.call('stop',sid=sid)
            except (httpx.RequestError,ValueError,OSError): print_line('WARNING: Session closure not confirmed; server lease will expire.',file=sys.stderr)
        control.close()


def _terminate(signum, frame):
    raise KeyboardInterrupt()


def main(argv=None):
    p=parser(); args=p.parse_args(argv)
    if not 1<=args.timeout<=30: p.error('--timeout must be between 1 and 30 seconds.')
    if not 5<=args.stats_every<=10: p.error('--stats-every must be between 5 and 10 seconds (lease safety).')
    if args.dStop and not SID.fullmatch(args.dStop): p.error('Invalid session ID.')
    if args.dkim_selector and (not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?',args.dkim_selector) or not (args.all_scans or 'M' in (args.scans or []))): p.error('--dkim-selector requires a valid selector and -sM or -A.')
    is_scan=bool(args.all_scans or args.scans)
    has_control=bool(args.method or args.status or args.dStop or args.dMethods or args.configure or args.register or args.identity or args.offline or args.doctor or args.configure_cloudflare or args.clear_cloudflare)
    if is_scan and has_control: p.error('Choose OSINT or a control action, not both.')
    if (is_scan or args.method) and not args.target: p.error('Target required.')
    if args.target and not (is_scan or args.method): p.error('Target is not used by this action.')
    if not is_scan and not has_control: p.print_help(); return 0
    banner()
    try:
        validate_exports(args)
        if is_scan: return scan(args)
        if args.configure: configure(args.configure); print_line('Control origin saved.'); return 0
        if args.configure_cloudflare:
            if not sys.stdin.isatty(): raise ValueError('Interactive terminal required for credential setup.')
            identity.configure_access(input('Cloudflare Client ID: ').strip(),getpass.getpass('Cloudflare Client Secret: ')); print_line('Service credentials saved for the configured origin.'); return 0
        if args.clear_cloudflare: identity.clear_access(); print_line('Local service credentials removed. Revoke the token in Cloudflare to disable it remotely.'); return 0
        if args.register: print_line('SCID: '+register(args.register)); print_line('Public identity exported. Send only this public file to the lab owner.'); return 0
        if args.identity: print_line('SCID: '+load_identity()[0]); return 0
        if args.dMethods: print_line('\n'.join(f'-d{k}  {v} simulation' for k,v in METHODS.items())); return 0
        if args.offline:
            d=cached_status(); print_line('Operating mode: OFFLINE; cached data, not current.'); print_line(text(d)); exports(args,d); return 0
        if args.doctor:
            print_line(f'Python: {platform.python_version()}\nConfig directory: {identity.ROOT}')
            failures=0
            for label,check in [('Control origin',lambda: identity.config_url(identity.read_private('config.json').get('server'))),('Local identity',lambda: load_identity()[0])]:
                try: print_line(f'{label}: {check()}')
                except (OSError,ValueError): failures+=1; print_line(f'{label}: Missing or invalid')
            try:
                print_line('Cloudflare credentials: '+('Configured' if identity.access_headers(identity.config_url(identity.read_private('config.json').get('server'))) else 'Not configured'))
            except (ValueError,OSError): failures+=1; print_line('Cloudflare credentials: Missing configuration or invalid binding')
            print_line('Network: Not checked (local diagnostics only)')
            return 2 if failures else 0
        return run_control(args)
    except KeyboardInterrupt: print_line('\nReceived SIGINT.'); return 130
    except (OSError,ValueError,httpx.RequestError) as e:
        if args.debug: raise
        print_line('ERROR: '+(type(e).__name__ if isinstance(e,httpx.RequestError) else str(e)),file=sys.stderr); return 2

def entrypoint():
    signal.signal(signal.SIGTERM,_terminate)
    return main()


if __name__=='__main__': raise SystemExit(entrypoint())
