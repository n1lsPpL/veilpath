"""Compare admission caps with identical code, signed directory and delays."""
import concurrent.futures
import json
import os
import time

from compare import Client, Lab, PERF, ROOT, CLOCK, build, wave


def main():
    lab=Lab(PERF/'local-fixture')
    result={}
    try:
        stage=build(ROOT,'scheduler-options',tuning=True)
        lab.default_delay=.15
        for local,global_cap in [(1,8),(2,8),(2,16),(4,16)]:
            os.environ.update(LAB_INSTANCE=str(local),LAB_PROCESS=str(global_cap))
            client=Client(stage/'headless.exe',lab)
            rows=[]
            try:
                client.ready()
                for _ in range(3):
                    ids=[client.create() for _ in range(16)]
                    separate=wave(client,lab,[lambda i=i:client.build(i) for i in ids])
                    for i in ids:
                        client.api(f'instances/{i}','DELETE')
                    single=client.create()
                    additional=wave(client,lab,[lambda:client.build(single)]*8)
                    client.api(f'instances/{single}','DELETE')
                    busy=[client.create() for _ in range(4)]
                    quiet=client.create()
                    before=lab.starts
                    with concurrent.futures.ThreadPoolExecutor(1) as pool:
                        load=pool.submit(wave,client,lab,[lambda i=i:client.build(i) for i in busy for _ in range(8)])
                        deadline=CLOCK()+2
                        while lab.starts-before<min(4*local,global_cap):
                            if CLOCK()>deadline:
                                raise TimeoutError('noisy instances failed to fill admission slots')
                            time.sleep(.001)
                        independent=wave(client,lab,[lambda:client.small(quiet)])
                        noisy=load.result()
                    for i in [*busy,quiet]:
                        client.api(f'instances/{i}','DELETE')
                    rows.append(dict(separate=separate,additional=additional,independent=independent,noisy=noisy,
                                     memory=client.mem()))
            finally:
                client.close()
            result[f'{local}/{global_cap}']=rows
        (PERF/'results/tuning.json').write_text(json.dumps(result,indent=2))
        # Account for actor-owned work that finishes after the user is served.
        lab.default_delay=.06
        for version in ('baseline','candidate'):
            client=Client(PERF/'build'/version/'headless.exe',lab)
            costs=[]
            try:
                client.ready()
                for _ in range(3):
                    i=client.create()
                    start=lab.starts
                    lab.delays.append(1)
                    with concurrent.futures.ThreadPoolExecutor(1) as pool:
                        slow=pool.submit(client.build,i)
                        deadline=CLOCK()+3
                        while lab.starts==start:
                            if CLOCK()>deadline:
                                raise TimeoutError('slow build admission')
                            time.sleep(.001)
                        w=wave(client,lab,[lambda:client.small(i)]*6+[lambda:client.build(i)]*2)
                        slow.result()
                    deadline=CLOCK()+3
                    while any(c['state']!='ready' for c in client.api(f'instances/{i}/circuits')):
                        if CLOCK()>deadline:
                            raise TimeoutError('unsettled pool')
                        time.sleep(.005)
                    w['all_network_builds_including_slow']=lab.starts-start
                    w['admitted_including_slow']=len(client.api(f'instances/{i}/circuits'))
                    costs.append(w)
                    client.api(f'instances/{i}','DELETE')
                (PERF/'results'/f'{version}-settled.json').write_text(json.dumps(costs,indent=2))
            finally:
                client.close()
    finally:
        lab.close()


if __name__=='__main__':
    main()

