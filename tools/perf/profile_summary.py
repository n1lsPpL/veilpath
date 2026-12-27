"""Summarize the separate allocator, GUI, and overlapping-transfer runs."""
import json

from summary import med, q, save, OUT, MIB


def summarize():
    rows=[]
    for version in ('baseline','candidate'):
        runs=json.loads((OUT/f'{version}-heap.json').read_text())
        def metric(name, values, unit):
            rows.append(dict(version=version,metric=name,n=len(values),unit=unit,
                             median=med(values),p95=q(values,.95)))
        for a,b,n,label in [('idle','80 instances',80,'instance'),('80 instances','16 circuits',16,'circuit'),
                              ('16 circuits','64 streams',64,'stream')]:
            samples=[{p['label']:p for p in run['points']} for run in runs]
            metric(label+'_heap',[(s[b]['heap'][0]-s[a]['heap'][0])/n for s in samples],'B/object')
            metric(label+'_private',[(s[b]['private']-s[a]['private'])/n for s in samples],'B/object')
        for point in ('idle','64 streams','quiet','refreshed'):
            samples=[next(p for p in r['points'] if p['label']==point) for r in runs]
            metric(point+'_live_heap',[p['heap'][0]/MIB for p in samples],'MiB')
            metric(point+'_peak_heap',[p['heap'][1]/MIB for p in samples],'MiB')
        for field in ('private','ws'):
            peaks=[]
            for run in runs:
                trace=run['trace']
                first=next(i for i,p in enumerate(trace) if p['stage']=='directory_ready')
                refresh=next(i for i,p in enumerate(trace[first:],first) if p['stage']!='directory_ready')
                within=[p[field] for p in run['samples'] if p['t']>=trace[refresh-1]['t']]
                peaks.append(max(within)/MIB)
            metric('refresh_sampled_peak_'+field,peaks,'MiB')
        gui=json.loads((OUT/f'{version}-gui.json').read_text())
        for mode in (0,1,2):
            periods=[p for p in gui if p['filter']==mode]
            metric(f'gui_{mode}_cpu',[(p['end']['cpu']-p['start']['cpu'])/(p['end']['t']-p['start']['t'])*100 for p in periods],'% of one core')
            metric(f'gui_{mode}_private',[p['end']['private']/MIB for p in periods],'MiB')
            frames=[v/1000 for p in periods for v in p['frame_us']]
            metric(f'gui_{mode}_update',frames,'ms')
        transfers=json.loads((OUT/f'{version}-interactive.json').read_text())
        for name,waves in [('fast',transfers[::2]),('slow',transfers[1::2])]:
            for w in waves:
                assert all(row['ok'] for row in w['rows']),w
            metric(name+'_overlap_first_byte',[w['rows'][1]['value']['first_byte']*1000 for w in waves],'ms')
            metric(name+'_bidirectional_transfer',[w['rows'][0]['s']*1000 for w in waves],'ms')
    save(rows,'profile.csv')
    return rows


if __name__=='__main__':
    summarize()

