"""Fixed-cadence create/use/retire/delete load, with heap and OS checkpoints."""
import json
import time
from compare import PERF, CLOCK, Lab, Client, wave


def main():
    lab=Lab(PERF/'local-fixture')
    try:
        for name in ('baseline','candidate'):
            client=Client(PERF/'build'/(name+'-heap')/'headless.exe',lab)
            rows=[]
            try:
                client.ready()
                start=CLOCK()
                def cycle():
                    i=client.create()
                    try:
                        view=client.build(i)
                        timings=client.small(i)
                        client.api(f"circuits/{view['id']}/retire",'POST')
                        return timings
                    finally:
                        client.api(f'instances/{i}','DELETE')
                for tick in range(120):
                    time.sleep(max(0,start+tick*.5-CLOCK()))
                    w=wave(client,lab,[cycle]*4)
                    status=client.api('status')
                    assert status['instances']==0
                    rows.append(dict(**w,stamp=client.mem(),heap=status['heap'],
                                     locked=status['memory_lock']['locked_bytes']))
                time.sleep(3)
                status=client.api('status')
                result=dict(cycles=rows,after_3s=client.mem(),heap=status['heap'],locked=status['memory_lock'],
                            metrics=client.api('metrics'),peer_errors=lab.errors)
                assert all(r['ok'] for w in rows for r in w['rows'])
                assert status['memory_lock']['locked_bytes']==0 and not lab.errors
            finally:
                client.close()
            (PERF/'results'/f'{name}-soak.json').write_text(json.dumps(result,indent=2))
    finally:
        lab.close()


if __name__=='__main__':
    main()

