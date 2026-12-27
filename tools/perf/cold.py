"""Submit 16 proxy requests before any verified directory exists."""
import json
import socket
import time
from compare import PERF, CLOCK, Lab, Client, wave


def main():
    lab=Lab(PERF/'local-fixture')
    lab.consensus_delay=.5
    lab.descriptor_tail=2
    try:
        for version in ['baseline','candidate']:
            runs=[]
            for _ in range(3):
                client=Client(PERF/'build'/version/'headless.exe',lab)
                try:
                    deadline=CLOCK()+3
                    while CLOCK()<deadline:
                        try:
                            with socket.create_connection(('127.0.0.1',client.port),.02):
                                break
                        except OSError:
                            time.sleep(.005)
                    i=client.create()
                    assert not client.api('status')['directory_usable']
                    w=wave(client,lab,[lambda:client.small(i)]*16)
                    w['sha256_consensus']=lab.hash
                    w['since_process_start']=CLOCK()-client.start
                    runs.append(w)
                    if version=='candidate':
                        assert all(row['ok'] for row in w['rows']) and w['builds']==1
                    client.ready()
                    # Finish this fixture's trailing response before resetting
                    # its batch counter for the next client.
                    deadline=CLOCK()+7
                    while client.api('status')['bootstrap']['stage']!='directory_ready':
                        if CLOCK()>deadline:
                            raise TimeoutError('full directory')
                        time.sleep(.02)
                finally:
                    client.close()
            (PERF/'results'/f'{version}-cold-requests.json').write_text(json.dumps(runs,indent=2))
    finally:
        lab.close()


if __name__=='__main__':
    main()

