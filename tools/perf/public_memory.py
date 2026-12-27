"""Opt-in directory-only comparison of the two unmodified production releases."""
import hashlib
import http.client
import json
import time
from types import SimpleNamespace
from compare import PERF, CLOCK, Client


def measure(version):
    client=Client(PERF/version/'headless.exe', SimpleNamespace(addr='unused'))
    result={'version':version}
    try:
        deadline=CLOCK()+240
        while CLOCK()<deadline:
            try:
                status=client.api('status')
                if status['directory_usable'] and 'usable_s' not in result:
                    result['usable_s']=CLOCK()-client.start
                if status['bootstrap']['stage']=='directory_ready':
                    result['full_s']=CLOCK()-client.start
                    break
            except OSError:
                pass
            time.sleep(.1)
        else:
            raise TimeoutError('public directory bootstrap')
        result['directory']=client.api('directory/consensus')
        connection=http.client.HTTPConnection('127.0.0.1',client.port,timeout=6)
        try:
            connection.request('GET','/v1/directory/consensus/raw',
                               headers={'Authorization':'Bearer '+client.token})
            response=connection.getresponse()
            assert response.status==200
            result['consensus_sha256']=hashlib.sha256(response.read()).hexdigest()
        finally:
            connection.close()
        time.sleep(3)
        result['idle']=client.mem()
        result['metrics']=client.api('metrics')
        result['timing']=client.api('status').get('directory_timing')
    finally:
        client.close()
        result['samples']=client.samples
        (PERF/'results'/f'{version}-public-directory.json').write_text(json.dumps(result,indent=2))
    return result


if __name__=='__main__':
    before, after=measure('baseline'),measure('candidate')
    print('Same signed consensus:',before['consensus_sha256']==after['consensus_sha256'])
    for result in (before,after):
        print(result['version'],result['directory'],result['idle'])

