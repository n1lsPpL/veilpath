"""Run on Windows with Python, psutil and cryptography. See PERFORMANCE.md."""
import argparse
import concurrent.futures
import contextlib
import hashlib
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time

import psutil
from lab import Lab, make_fixture

ROOT = Path(__file__).resolve().parents[2]
PERF = ROOT/'perf'
CLOCK = time.perf_counter


def build(source, label, heap=False, tuning=False):
    # Isolated lab package. Only this copy embeds alternate, loopback trust roots.
    stage = PERF/'build'/label
    stage.mkdir(parents=True, exist_ok=True)
    for name in ('src', 'benches', 'docs'):
        shutil.copytree(source/name, stage/name, dirs_exist_ok=True)
    for name in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy2(source/name, stage/name)
    manifest = stage/'Cargo.toml'
    manifest.write_text(manifest.read_text().replace('[package]', '[package]\nautobins = false') +
                        '\n[[bin]]\nname = "veilpath-lab"\npath = "src/main.rs"\n')
    directory = stage/'src/directory.rs'
    code = directory.read_text(encoding='utf8')
    fixture = json.loads((PERF/'local-fixture/fixture.json').read_text())
    entries = ','.join('Authority { name:"fixture", identity:"'+fp+'", address:"127.0.0.1:1" }'
                       for fp in fixture['roots'])
    code, count = re.subn(r'(pub const AUTHORITIES: \[Authority; 9\] = )\[.*?\];',
                          lambda m:m[1]+'['+entries+'];', code, count=1, flags=re.S)
    assert count == 1 and 'self.bootstrap_from(source.address)' in code
    code = code.replace('self.bootstrap_from(source.address)', 'self.bootstrap_from(&std::env::var("LAB_DIR").unwrap())')
    # Same forced refresh schedule and frame probe on both clients, lab binaries only.
    code = code.replace('let next = snapshot.next_refresh();',
                        'let next = Utc::now().timestamp() + std::env::var("LAB_REFRESH").unwrap().parse::<i64>().unwrap();')
    code = code.replace('(next - Utc::now().timestamp()).max(60)', '(next - Utc::now().timestamp()).max(1)')
    directory.write_text(code, encoding='utf8')
    gui = stage/'src/gui.rs'
    code = gui.read_text(encoding='utf8').replace('page: 0,','page: 3,')
    marker = 'if self.app.cancel.is_cancelled()'
    code = code.replace(marker, '''let frame_start = std::time::Instant::now();
        if let Ok(filter) = std::fs::read_to_string(std::env::var("LAB_FILTER").unwrap()) {
            self.filter = filter.trim().parse().unwrap_or(0);
        }
        '''+marker, 1)
    end = code.rindex('\n    }')
    gui.write_text(code[:end]+'\n        eprintln!("FRAME_US {}",frame_start.elapsed().as_micros());'+code[end:], encoding='utf8')
    if heap:
        shutil.copy2(Path(__file__).with_name('heap.rs'),stage/'src/heap.rs')
        with (stage/'src/lib.rs').open('a',encoding='utf8') as lib:
            lib.write('\npub mod heap;\n')
        app = stage/'src/app.rs'
        code = app.read_text(encoding='utf8').replace('pub struct SystemView {','pub struct SystemView {\n    pub heap: [usize;2],')
        app.write_text(code.replace('name: "Veilpath",','heap: crate::heap::bytes(), name: "Veilpath",'),encoding='utf8')
    if tuning:
        app = stage/'src/app.rs'
        code = app.read_text(encoding='utf8')
        for cap,key in [(2,'LAB_INSTANCE'),(16,'LAB_PROCESS')]:
            marker=f'Semaphore::new({cap})'
            assert code.count(marker)==1
            code=code.replace(marker,f'Semaphore::new(std::env::var("{key}").unwrap().parse().unwrap())')
        app.write_text(code,encoding='utf8')
    for gui_mode in ([False] if heap or tuning else [False,True]):
        args = [] if gui_mode else ['--no-default-features']
        target = ROOT/'target'
        subprocess.run(['cargo','build','--locked','--release','--target-dir',str(target),*args],
                       cwd=stage,check=True)
        shutil.copy2(target/'release/veilpath-lab.exe', stage/('gui.exe' if gui_mode else 'headless.exe'))
    return stage


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        return sock.getsockname()[1]


class Client:
    def __init__(self, binary, lab, gui=False, refresh=3600):
        self.token = secrets.token_hex(32)
        self.proxy, self.port = free_port(), free_port()
        while self.proxy == self.port:
            self.port = free_port()
        self.filter = PERF/'results/filter.txt'
        self.filter.write_text('0')
        self.log = (PERF/'results'/f'{binary.parent.name}-{binary.stem}-stderr.txt').open('w')
        env = dict(os.environ, VEILPATH_API_TOKEN=self.token, LAB_DIR=lab.addr,
                   LAB_FILTER=str(self.filter), LAB_REFRESH=str(refresh))
        self.start = CLOCK()
        self.proc = subprocess.Popen([binary, *([] if gui else ['--headless']),
            '--api-bind', f'127.0.0.1:{self.port}', '--proxy-bind',f'127.0.0.1:{self.proxy}',
            '--log-level','off'], env=env,stdout=subprocess.DEVNULL,stderr=self.log)
        self.ps = psutil.Process(self.proc.pid)
        self.samples = []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.sample, daemon=True)
        self.thread.start()

    def mem(self):
        m = self.ps.memory_info()
        t = self.ps.cpu_times()
        return dict(t=CLOCK()-self.start, ws=m.wset, private=m.private, peak_ws=m.peak_wset,
                    peak_private=m.peak_pagefile, cpu=t.user+t.system)
    def sample(self):
        while not self.stop.is_set():
            try:
                self.samples.append(self.mem())
            except psutil.NoSuchProcess:
                break
            self.stop.wait(.025)

    def api(self, path, method='GET', body=None):
        conn = http.client.HTTPConnection('127.0.0.1',self.port,timeout=95)
        try:
            conn.request(method,'/v1/'+path,body=json.dumps(body) if body is not None else None,
                         headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json'})
            response = conn.getresponse()
            raw = response.read()
            if response.status >= 400:
                raise RuntimeError(f'{response.status} {raw.decode()}')
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    def ready(self):
        stages = []
        deadline = CLOCK()+35
        while CLOCK() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError('client exited')
            try:
                with socket.create_connection(('127.0.0.1',self.port),.02):
                    pass
                status = self.api('status')
                stage = status['bootstrap']['stage']
                if not stages or stages[-1][0] != stage:
                    stages.append([stage,CLOCK()-self.start])
                if status['directory_usable']:
                    return dict(seconds=CLOCK()-self.start,stages=stages,bootstrap=status['bootstrap'])
            except OSError:
                pass
            time.sleep(.01)
        raise TimeoutError(stages)

    def create(self, slots=32):
        return self.api('instances','POST',dict(min_ready_circuits=0,max_circuits=16,
                                                max_streams_per_circuit=slots))['id']
    def build(self, instance):
        return self.api(f'instances/{instance}/circuits','POST',{'host':'echo.invalid','port':443})
    def tunnel(self, instance):
        start = CLOCK()
        conn = socket.create_connection(('127.0.0.1',self.proxy),90)
        try:
            conn.sendall(f'CONNECT echo.invalid:443 HTTP/1.1\r\nHost: echo.invalid:443\r\nX-Route-Instance-ID: {instance}\r\n\r\n'.encode())
            header = b''
            while b'\r\n\r\n' not in header and len(header)<8192:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                header += chunk
            if b' 200 ' not in header.partition(b'\r\n')[0]:
                raise RuntimeError(header.partition(b'\r\n')[0].decode())
            connected = CLOCK()-start
            conn.sendall(b'!')
            if conn.recv(1) != b'!':
                raise ValueError('echo mismatch')
            return conn, dict(connected=connected,first_byte=CLOCK()-start)
        except BaseException:
            conn.close()
            raise
    def small(self, instance):
        sock, metrics = self.tunnel(instance)
        sock.close()
        return metrics
    def close(self):
        try:
            with contextlib.suppress(OSError,RuntimeError):
                self.api('shutdown','POST')
            try:
                self.proc.wait(6)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        finally:
            self.stop.set()
            self.thread.join()
            self.log.close()


def wave(client, lab, jobs):
    cpu = client.mem()['cpu']
    starts = lab.starts
    gate = threading.Barrier(len(jobs))
    def timed(job):
        gate.wait()
        start = CLOCK()
        try:
            value = job()
            return dict(ok=True,s=CLOCK()-start,value=value)
        except Exception as e:
            return dict(ok=False,s=CLOCK()-start,error=str(e))
    start = CLOCK()
    with concurrent.futures.ThreadPoolExecutor(len(jobs)) as pool:
        rows = list(pool.map(timed,jobs))
    return dict(rows=rows,s=CLOCK()-start,builds=lab.starts-starts,cpu=client.mem()['cpu']-cpu)


def transfer(client, instance, slow, in_flight=None):
    sock, timings = client.tunnel(instance)
    block = bytes(range(256))*128
    if in_flight is not None and slow:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,16384)
    size = 2*1024*1024
    expected = hashlib.sha256(block*(size//len(block))).digest()
    def send():
        for _ in range(size//len(block)):
            sock.sendall(block)
            if slow:
                time.sleep(.002)
    try:
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            sender = pool.submit(send)
            digest = hashlib.sha256()
            read = 0
            while read < size:
                chunk = sock.recv(min(size-read,4096 if in_flight is not None and slow else len(block)))
                if not chunk:
                    raise ValueError('truncated transfer')
                read += len(chunk)
                if in_flight is not None and read >= 256*1024:
                    in_flight.set()
                digest.update(chunk)
                if slow:
                    time.sleep(.004)
            sender.result()
            assert digest.digest()==expected
        return dict(**timings,bytes_each_direction=size,sha256=digest.hexdigest())
    finally:
        sock.close()


def measure(stage, lab, repeat):
    result = {'sha256_consensus':lab.hash,'waves':{},'memory':{},'cold':[]}
    def add(name, jobs):
        w = wave(client, lab, jobs)
        result['waves'].setdefault(name,[]).append(w)
        return w
    def checkpoint(name):
        result['memory'].setdefault(name,[]).append(dict(**client.mem(),lock=client.api('status')['memory_lock']))
    lab.descriptor_tail = 2
    for run in range(repeat):
        client = Client(stage/'headless.exe', lab)
        try:
            cold = client.ready()
            result['cold'].append(cold)
            i = client.create()
            cold['first_circuit'] = client.build(i)['build_ms']
            cold['first_circuit_since_start'] = CLOCK()-client.start
            cold['stream'] = client.small(i)
            cold['first_stream_since_start'] = CLOCK()-client.start
            deadline = CLOCK()+12
            while client.api('status')['bootstrap']['stage'] != 'directory_ready':
                if CLOCK()>deadline:
                    raise TimeoutError('full local directory')
                time.sleep(.02)
            cold['metrics'] = client.api('metrics')
            cold['timing'] = client.api('status').get('directory_timing')
            checkpoint('bootstrap_one_circuit')
            client.api(f'instances/{i}','DELETE')
            checkpoint('idle')
            # Separate already-warm reuse from the pool-miss case.
            for warm in [False,True]:
                i = client.create()
                if warm:
                    client.build(i)
                before = lab.starts
                lab.delays.append(30 if run==0 else 1)
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    delayed = pool.submit(client.build,i)
                    limit = CLOCK()+5
                    while lab.starts == before and CLOCK()<limit:
                        time.sleep(.002)
                    assert lab.starts == before+1
                    suffix = ('warm' if warm else 'empty')+('_30s' if run==0 else '_1s')
                    jobs = [lambda:client.small(i)]*6+[lambda:client.build(i)]*2
                    add('mixed_'+suffix,jobs)
                    delayed.result()
                client.api(f'instances/{i}','DELETE')
            i = client.create()
            lab.delays.append(1.5)
            add('slow_demand', [lambda:client.small(i)] * 8)
            client.api(f'instances/{i}','DELETE')
            i = client.create(1)
            client.api(f'instances/{i}','PATCH',{'max_circuits':1})
            held, _ = client.tunnel(i)
            with concurrent.futures.ThreadPoolExecutor(1) as timer:
                closing = timer.submit(lambda:(time.sleep(.25),held.close()))
                add('full_pool_release',[lambda:client.small(i)]*8)
                closing.result()
            client.api(f'instances/{i}','DELETE')
            for kind in ['warm','empty','partial','saturated','additional','across','failed']:
                i = client.create(4 if kind in ('partial','saturated') else 32)
                ids, held = [i], []
                if kind in ('warm','partial','saturated'):
                    client.build(i)
                if kind in ('partial','saturated'):
                    held = [client.tunnel(i)[0] for _ in range(2 if kind=='partial' else 4)]
                if kind == 'across':
                    ids += [client.create() for _ in range(15)]
                if kind == 'failed':
                    lab.delays.extend([-.04,.10,.06])
                if kind in ('additional','failed'):
                    jobs = [lambda:client.build(i)]*8
                elif kind=='across':
                    jobs = [lambda n=n:client.build(n) for n in ids]
                else:
                    jobs = [lambda:client.small(i)]*16
                add(kind,jobs)
                for sock in held:
                    sock.close()
                for n in ids:
                    client.api(f'instances/{n}','DELETE')
            i = client.create()
            client.build(i)
            for slow in (False,True):
                add('transfer_slow' if slow else 'transfer_fast',
                    [lambda:transfer(client,i,slow), lambda:client.small(i)])
            client.api(f'instances/{i}','DELETE')
            time.sleep(.1)
            checkpoint('before_80_instances')
            ids = [client.create() for _ in range(80)]
            checkpoint('80_instances')
            add('memory_build',[lambda n=n:client.build(n) for n in ids[:16]])
            checkpoint('16_circuits')
            sockets = [client.tunnel(n)[0] for n in ids[:16] for _ in range(4)]
            checkpoint('64_streams')
            for sock in sockets:
                sock.close()
            for n in ids:
                client.api(f'instances/{n}','DELETE')
            time.sleep(2)
            checkpoint('quiet_2s')
            for _ in range(12):
                n=client.create()
                view=client.build(n)
                client.small(n)
                client.api(f"circuits/{view['id']}/retire",'POST')
                client.api(f'instances/{n}','DELETE')
            time.sleep(2)
            checkpoint('churn_quiet_2s')
        finally:
            client.close()
            result.setdefault('headless_samples',[]).append(client.samples)
        print(stage.name,'headless round',run+1,flush=True)
    client = Client(stage/'gui.exe',lab,gui=True,refresh=8)
    try:
        result['gui_start'] = client.ready()
        for f in (0,1,2,0):
            client.filter.write_text(str(f))
            start = client.mem()
            time.sleep(3)
            checkpoint('gui_filter_'+str(f))
            result.setdefault('gui_intervals',[]).append([f,start,client.mem()])
    finally:
        client.close()
        result['gui_samples'] = client.samples
        result['frame_us'] = [int(s[9:]) for s in Path(client.log.name).read_text().splitlines() if s.startswith('FRAME_US ')]
    result['peer_errors'] = list(lab.errors)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--versions',nargs='+',choices=['baseline','candidate'],default=['baseline','candidate'])
    parser.add_argument('--repeat',type=int,default=3)
    args=parser.parse_args()
    folder=PERF/'local-fixture'
    folder.mkdir(parents=True,exist_ok=True)
    (PERF/'results').mkdir(exist_ok=True)
    file = folder/'fixture.json'
    if file.exists():
        consensus = json.loads(file.read_text())['consensus']
        end = re.search(r'^valid-until (.+)$',consensus,re.M)[1]
        valid = datetime.fromisoformat(end).replace(tzinfo=timezone.utc).timestamp() > time.time()+3600
    else:
        valid = False
    if not valid:
        make_fixture(folder)
    lab=Lab(folder)
    try:
        for version in args.versions:
            source=PERF/'baseline/source' if version=='baseline' else ROOT
            stage=build(source,version)
            result=measure(stage,lab,args.repeat)
            result['environment']=dict(platform=platform.platform(),cpu=platform.processor(),
                logical_cpus=os.cpu_count(),ram=psutil.virtual_memory().total,
                rustc=subprocess.check_output(['rustc','-Vv'],text=True),lock_sha256=hashlib.sha256((source/'Cargo.lock').read_bytes()).hexdigest())
            (PERF/'results'/f'{version}.json').write_text(json.dumps(result,indent=2))
    finally:
        lab.close()


if __name__=='__main__':
    main()

