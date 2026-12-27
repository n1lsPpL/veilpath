"""Separate allocator-instrumented profile. Run compare.py first."""
import json
from pathlib import Path
import time
import threading
from compare import PERF, ROOT, CLOCK, Client, Lab, build, wave, transfer


def main():
    lab=Lab(PERF/'local-fixture')
    lab.consensus_delay=.4
    lab.descriptor_tail=.5
    try:
        for name in ['baseline','candidate']:
            stage=build(PERF/'baseline/source' if name=='baseline' else ROOT, name+'-heap', heap=True)
            rounds=[]
            for _ in range(3):
                client=Client(stage/'headless.exe',lab,refresh=6)
                rows=[]
                def point(label):
                    state=client.api('status')
                    rows.append(dict(label=label,**client.mem(),heap=state['heap'],
                                     locked=state['memory_lock']['locked_bytes'],
                                     phase=state['bootstrap']['stage'],usable=state['directory_usable']))
                finished=threading.Event()
                trace=[]
                def monitor():
                    while not finished.is_set():
                        try:
                            state=client.api('status')
                            trace.append(dict(**client.mem(),heap=state['heap'],stage=state['bootstrap']['stage']))
                        except OSError:
                            pass
                        finished.wait(.025)
                thread=threading.Thread(target=monitor,daemon=True)
                thread.start()
                try:
                    client.ready()
                    deadline=CLOCK()+15
                    while client.api('status')['bootstrap']['stage']!='directory_ready':
                        if CLOCK()>deadline:
                            raise TimeoutError('full directory')
                        time.sleep(.025)
                    point('idle')
                    ids=[client.create() for _ in range(80)]
                    point('80 instances')
                    w=wave(client,lab,[lambda i=i:client.build(i) for i in ids[:16]])
                    assert all(r['ok'] for r in w['rows'])
                    point('16 circuits')
                    held=[client.tunnel(i)[0] for i in ids[:16] for _ in range(4)]
                    point('64 streams')
                    for sock in held:
                        sock.close()
                    for i in ids:
                        client.api(f'instances/{i}','DELETE')
                    time.sleep(2)
                    point('quiet')
                    while client.api('metrics')['directory_downloads']<260 or client.api('status')['bootstrap']['stage']!='directory_ready':
                        if CLOCK()>deadline:
                            raise TimeoutError('refresh completion')
                        time.sleep(.025)
                    point('refreshed')
                finally:
                    finished.set()
                    thread.join()
                    client.close()
                rounds.append(dict(points=rows,trace=trace,samples=client.samples))
            (PERF/'results'/f'{name}-heap.json').write_text(json.dumps(rounds,indent=2))
            interactive=[]
            client=Client(PERF/'build'/name/'headless.exe',lab)
            try:
                client.ready()
                instance=client.create()
                client.build(instance)
                for slow in [False,True]*3:
                    in_flight=threading.Event()
                    def short():
                        if not in_flight.wait(6):
                            raise TimeoutError('large transfer made no progress')
                        return client.small(instance)
                    interactive.append(wave(client,lab,[lambda:transfer(client,instance,slow,in_flight),short]))
            finally:
                client.close()
            (PERF/'results'/f'{name}-interactive.json').write_text(json.dumps(interactive,indent=2))
            frames=[]
            for _ in range(3):
                client=Client(PERF/'build'/name/'gui.exe',lab,gui=True)
                try:
                    client.ready()
                    time.sleep(1)
                    for mode in (0,1,2,0):
                        log=Path(client.log.name)
                        offset=log.stat().st_size
                        client.filter.write_text(str(mode))
                        start=client.mem()
                        time.sleep(2)
                        end=client.mem()
                        with log.open('rb') as f:
                            f.seek(offset)
                            us=[int(line[9:]) for line in f if line.startswith(b'FRAME_US ')]
                        frames.append(dict(filter=mode,start=start,end=end,frame_us=us))
                finally:
                    client.close()
            (PERF/'results'/f'{name}-gui.json').write_text(json.dumps(frames,indent=2))
    finally:
        lab.close()


if __name__=='__main__':
    main()

