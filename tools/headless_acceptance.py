"""Opt-in real-network acceptance of the release executable using only its API.

Creates two RAM-only instances, uses distinct pinned entries/exits, sends HTTP
and concurrent HTTPS through one proxy, reads metrics and shuts down cleanly.
Downloads Tor directory data and requests example.com. Never prints the token.
"""
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
binary = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/'target/release'/('veilpath.exe' if os.name=='nt' else 'veilpath')
def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        return sock.getsockname()[1]
proxy_port, api_port = free_port(), free_port()
while api_port == proxy_port: api_port = free_port()
token = secrets.token_hex(32)
env = dict(os.environ, VEILPATH_API_TOKEN=token)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def api(path, method='GET', body=None, timeout=90):
    request = urllib.request.Request(f'http://127.0.0.1:{api_port}/v1/{path}',data=None if body is None else json.dumps(body).encode(),method=method,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    with opener.open(request,timeout=timeout) as response:
        raw = response.read()
        return json.loads(raw) if raw else None
def http_get(instance):
    conn = http.client.HTTPConnection('127.0.0.1',proxy_port,timeout=120)
    try:
        conn.request('GET','http://example.com/',headers={'X-Route-Instance-ID':str(instance),'Connection':'close'})
        response = conn.getresponse()
        body = response.read(65536)
        assert response.status == 200 and b'Example Domain' in body, (response.status,body[:120])
        return len(body)
    finally: conn.close()
def https_get(instance):
    conn = http.client.HTTPSConnection('127.0.0.1',proxy_port,timeout=120)
    conn.set_tunnel('example.com',443,headers={'X-Route-Instance-ID':str(instance)})
    try:
        conn.request('GET','/',headers={'Host':'example.com','Connection':'close'})
        response = conn.getresponse()
        body = response.read(65536)
        assert response.status == 200 and b'Example Domain' in body, (response.status,body[:120])
        return len(body)
    finally: conn.close()
def file_inventory():
    files = set()
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in ('target','tor-source','.git','__pycache__')]
        files.update(str(Path(folder,name).relative_to(ROOT)) for name in names)
    return files

before = file_inventory()
start = time.monotonic()
proc = subprocess.Popen([str(binary),'--headless','--proxy-bind',f'127.0.0.1:{proxy_port}','--api-bind',f'127.0.0.1:{api_port}','--max-connections','16','--log-level','off'],env=env,cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
    deadline = time.monotonic()+300
    while time.monotonic()<deadline:
        assert proc.poll() is None, 'headless process exited during bootstrap'
        try:
            status=api('status',timeout=3)
            if status['directory_usable']: break
        except (OSError,urllib.error.URLError): pass
        time.sleep(1)
    else: raise TimeoutError('directory bootstrap')
    print('Authenticated directory:',json.dumps(api('directory/consensus')),flush=True)
    guards=api('relays?flag=Guard&sort=bandwidth&limit=64')['relays']
    exits=api('relays?flag=Exit&supports_port=443&sort=bandwidth&limit=64')['relays']
    used_guards,used_exits=set(),set()
    instances=[]
    for label in ['Headless A','Headless B']:
        instance=api('instances','POST',{'label':label,'min_ready_circuits':0})['id']
        built=None
        attempts=0
        for guard in guards:
            if guard['fingerprint'] in used_guards or guard['descriptor'] is None: continue
            for exit in exits:
                if exit['fingerprint'] in used_exits: continue
                api(f'instances/{instance}','PATCH',{'entry':{'mode':'pinned','fingerprint':guard['fingerprint']},'exit':{'mode':'pinned','fingerprint':exit['fingerprint']}})
                try:
                    api(f'instances/{instance}/validate-route','POST',{'host':'example.com','port':80})
                except urllib.error.HTTPError as e:
                    if e.code == 422: continue
                    raise
                attempts += 1
                try: built=api(f'instances/{instance}/circuits','POST',{'host':'example.com','port':443})
                except urllib.error.HTTPError:
                    if attempts >= 3: raise
                    break
                assert built['path'][0]['fingerprint']==guard['fingerprint']
                assert built['path'][2]['fingerprint']==exit['fingerprint']
                used_guards.add(guard['fingerprint']);used_exits.add(exit['fingerprint'])
                break
            if built: break
        assert built is not None, 'no compatible reachable pinned path'
        instances.append(instance)
        print(label,'circuit',built['id'],'->',' / '.join(h['nickname'] for h in built['path']),flush=True)
    assert len(used_guards)==len(used_exits)==2
    print('Plain HTTP bytes:',http_get(instances[0]),flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        received=list(pool.map(https_get,[instances[0],instances[1],instances[0],instances[1]]))
    print('Concurrent HTTPS A/B/A/B bytes:',received,flush=True)
    metrics=api('metrics')
    assert metrics['connect_tunnels']==4 and metrics['circuits_built']>=2
    assert metrics['bytes_received']>0
    print('Metrics:',json.dumps(metrics),flush=True)
    print('Memory locking:',json.dumps(api('diagnostics')['memory_lock']),flush=True)
    for instance in instances: api(f'instances/{instance}','DELETE')
    assert api('instances') == []
    print('PASS: entirely headless API workflow in',round(time.monotonic()-start,2),'seconds',flush=True)
finally:
    if proc.poll() is None:
        try: api('shutdown','POST')
        except (OSError,urllib.error.URLError): pass
        try: proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait()
            print('Process required forced termination',file=sys.stderr)
    additions=file_inventory()-before
    assert not additions, f'Unexpected workspace files: {sorted(additions)}'
    print('No new application/cache files in audited workspace (build/reference trees excluded).',flush=True)
