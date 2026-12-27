"""Black-box scheduler regression cases using the candidate lab build from compare.py."""
import concurrent.futures
import contextlib
import json
import socket
import time

from compare import CLOCK, PERF, Client, Lab, wave


def until(test, seconds=3):
    deadline = CLOCK() + seconds
    while CLOCK() < deadline:
        if test():
            return
        time.sleep(.005)
    raise AssertionError('condition did not become true')


def main():
    lab = Lab(PERF/'local-fixture')
    client = Client(PERF/'build/candidate/headless.exe',lab)
    records = {}
    try:
        client.ready()
        with concurrent.futures.ThreadPoolExecutor(24) as pool:
            for action in ['stop','restart','delete','change_policy']:
                instance = client.create()
                starts = lab.starts
                lab.delays.extend([1.2,1.2])
                futures = [pool.submit(client.build,instance) for _ in range(6)]
                until(lambda:lab.starts == starts+2)
                until(lambda:len(client.api(f'instances/{instance}/circuits')) == 6)
                if action=='delete':
                    client.api(f'instances/{instance}','DELETE')
                elif action=='change_policy':
                    client.api(f'instances/{instance}','PATCH',{'exit':{'mode':'pinned','fingerprint':'00'*20}})
                else:
                    client.api(f'instances/{instance}/{action}','POST')
                errors = []
                for f in futures:
                    try:
                        f.result(timeout=3)
                    except RuntimeError as e:
                        errors.append(str(e))
                assert len(errors)==6 and lab.starts==starts+2
                if action!='delete':
                    until(lambda:all(c['state'] in ('closed','failed') for c in client.api(f'instances/{instance}/circuits')))
                    if action=='change_policy':
                        failure = wave(client,lab,[lambda:client.small(instance)])
                        assert not failure['rows'][0]['ok'] and failure['builds']==0
                    if action=='restart':
                        assert client.small(instance)['connected']<2
                    client.api(f'instances/{instance}','DELETE')
                records[action]=errors
            # Disconnect after admission, then reuse capacity after the actor observes EOF.
            instance = client.create(1)
            client.api(f'instances/{instance}','PATCH',{'max_circuits':1})
            lab.delays.append(.2)
            abandoned = socket.create_connection(('127.0.0.1',client.proxy),1)
            abandoned.sendall(f'CONNECT echo.invalid:443 HTTP/1.1\r\nHost: echo.invalid:443\r\nX-Route-Instance-ID: {instance}\r\n\r\n'.encode())
            until(lambda:len(client.api(f'instances/{instance}/circuits'))==1)
            abandoned.close()
            records['after_disconnect']=client.small(instance)
            assert records['after_disconnect']['connected']<3
            client.api(f'instances/{instance}','DELETE')
            # One busy instance can submit 16 reservations but only two enter
            # network handshakes. A second instance must make progress immediately.
            busy, independent = client.create(), client.create()
            before=lab.starts
            lab.delays.extend([1,1])
            queued=[pool.submit(client.build,busy) for _ in range(16)]
            until(lambda:len(client.api(f'instances/{busy}/circuits'))==16)
            until(lambda:lab.starts==before+2)
            excess=wave(client,lab,[lambda:client.build(busy)])
            assert not excess['rows'][0]['ok'] and excess['builds']==0
            records['independent']=wave(client,lab,[lambda:client.small(independent)])
            assert records['independent']['rows'][0]['ok'] and records['independent']['s']<.8
            assert all(f.result(timeout=5)['state']=='ready' for f in queued)
            for i in (busy,independent):
                client.api(f'instances/{i}','DELETE')
            # Both handshakes time out inside real Tor link authentication.
            instance=client.create()
            lab.delays.extend([47,47])
            timeout=wave(client,lab,[lambda:client.build(instance)]*2)
            records['parallel_timeouts']=timeout
            for row in timeout['rows']:
                assert not row['ok'] and row['error'].startswith('504 ')
                error=json.loads(row['error'].partition(' ')[2])['build']
                assert error['kind']=='timeout' and error['phase']=='link_auth'
                assert 44000 <= error['phase_ms'] <= 46500
            assert client.small(instance)['connected']<2
            client.api(f'instances/{instance}','DELETE')
            instance=client.create()
            lab.delays.append(1)
            starts=lab.starts
            queued=pool.submit(client.build,instance)
            until(lambda:lab.starts>starts)
            records['shutdown']=client.api('shutdown','POST')
            with contextlib.suppress(RuntimeError, OSError):
                queued.result(3)
            client.proc.wait(5)
        assert not lab.errors, lab.errors
    finally:
        client.close()
        lab.close()
    (PERF/'results/regressions.json').write_text(json.dumps(records,indent=2))
    print('Passed lifecycle, abandoned request, pool cap, fairness, concurrent timeout and shutdown cases.')


if __name__=='__main__':
    main()

