"""Produce tables from every submitted request, including failures and timeouts."""
import csv
import json
import math
import statistics
from pathlib import Path

OUT = Path(__file__).resolve().parents[2]/'perf/results'
MIB = 1024**2


def q(data, fraction):
    if not data:
        return None
    return sorted(data)[max(0, math.ceil(fraction*len(data))-1)]


def med(data):
    return statistics.median(data) if data else None


def save(rows, name):
    with (OUT/name).open('w', newline='',encoding='utf8') as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


def samples(name, rows):
    if name.startswith('mixed'):
        return [('stream',rows[:6]),('explicit',rows[6:])]
    if name.startswith('transfer_'):
        return [('transfer',rows[:1]),('stream',rows[1:])]
    return [('explicit' if name in ('additional','across','failed','memory_build') else 'stream',rows)]


def aggregate(version, doc):
    metrics=[]
    for scenario, waves in doc['waves'].items():
        grouped={}
        for w in waves:
            for kind, rows in samples(scenario,w['rows']):
                grouped.setdefault(kind,[]).extend(rows)
        for kind, rows in grouped.items():
            ok=[r for r in rows if r['ok']]
            times=[r['s'] for r in ok]
            elapsed=sum(w['s'] for w in waves)
            connected=[r['value']['connected'] for r in ok if 'connected' in r['value']]
            ttfb=[r['value']['first_byte'] for r in ok if 'first_byte' in r['value']]
            ms=lambda v:round(1000*v,3) if v is not None else None
            metrics.append(dict(version=version,scenario=scenario,kind=kind,n=len(rows),
                success=len(ok),fail=len(rows)-len(ok),error_pct=100*(len(rows)-len(ok))/len(rows),
                median_ms=ms(med(times)),p95_ms=ms(q(times,.95)),p99_ms=ms(q(times,.99)) if len(ok)>=100 else None,
                connected_median_ms=ms(med(connected)),connected_p95_ms=ms(q(connected,.95)),
                first_byte_median_ms=ms(med(ttfb)),first_byte_p95_ms=ms(q(ttfb,.95)),
                within_1_pct=100*sum(t<=1 for t in times)/len(rows),
                within_5_pct=100*sum(t<=5 for t in times)/len(rows),
                within_30_pct=100*sum(t<=30 for t in times)/len(rows),
                successful_streams_s=len(ok)/elapsed if kind!='explicit' else None,
                wave_cpu_s=sum(w['cpu'] for w in waves),wave_builds=sum(w['builds'] for w in waves),
                wave_elapsed_s=elapsed))
    return metrics


def main():
    data={v:json.loads((OUT/(v+'.json')).read_text()) for v in ['baseline','candidate']}
    assert data['baseline']['sha256_consensus']==data['candidate']['sha256_consensus']
    for version,doc in data.items():
        cold=OUT/(version+'-cold-requests.json')
        if cold.exists():
            waves=json.loads(cold.read_text())
            if all(w['sha256_consensus']==doc['sha256_consensus'] for w in waves):
                doc['waves']['before_directory']=waves
    rows=[r for v,d in data.items() for r in aggregate(v,d)]
    save(rows,'requests.csv')
    memory=[]
    for v,d in data.items():
        for label, samples_ in d['memory'].items():
            memory.append(dict(version=v,point=label,n=len(samples_),
                **{field+'_mib':med([x[field]/MIB for x in samples_]) for field in ('ws','private','peak_ws','peak_private')},
                locked_bytes=med([x['lock']['locked_bytes'] for x in samples_])))
    save(memory,'process-memory.csv')
    def fmt(value):
        return '–' if value is None else f'{value:.2f}'
    def diff(a,b):
        return fmt((b/a-1)*100) if a and b is not None else '–'
    lines=['# Messwerte des lokalen Vergleichs','',
           'Latenzen in Millisekunden für erfolgreiche Aufträge. Die Fehlerquote und die Erfolgsfristen verwenden alle eingereichten Aufträge. Median und p95 sind deskriptive Stichprobenwerte. p95 verwendet den nächsthöheren Rang. Die Einzelgruppen sind für p99 zu klein.','',
           '| Szenario | Art | n je Version | Median vorher → nachher | p95 vorher → nachher | Δ p95 % | Fehler vorher → nachher |',
           '|---|---|---:|---:|---:|---:|---:|']
    base=[r for r in rows if r['version']=='baseline']
    cand=[r for r in rows if r['version']=='candidate']
    for a,b in zip(base,cand,strict=True):
        assert (a['scenario'],a['kind'],a['n'])==(b['scenario'],b['kind'],b['n'])
        lines.append(f"| {a['scenario']} | {a['kind']} | {a['n']} | {fmt(a['median_ms'])} → {fmt(b['median_ms'])} | {fmt(a['p95_ms'])} → {fmt(b['p95_ms'])} | {diff(a['p95_ms'],b['p95_ms'])} | {a['fail']} → {b['fail']} |")
    lines+=['','## Prozessspeicher','','MiB, Median am jeweiligen Messpunkt. Die Spitzenwerte des Betriebssystems und die tatsächlich gesperrten Bytes stehen zusätzlich in [process-memory.csv](process-memory.csv).','',
            '| Messpunkt | n je Version | Private Bytes vorher → nachher | Δ % | Working Set vorher → nachher |','|---|---:|---:|---:|---:|']
    for label in data['baseline']['memory']:
        a,b=[next(r for r in memory if r['point']==label and r['version']==v) for v in data]
        lines.append(f"| {label} | {a['n']} | {fmt(a['private_mib'])} → {fmt(b['private_mib'])} | {diff(a['private_mib'],b['private_mib'])} | {fmt(a['ws_mib'])} → {fmt(b['ws_mib'])} |")
    lines+=['','## Kaltstart','','Millisekunden seit Prozessstart, Median aus je drei frischen Prozessen bei Standardaufruf. Der erste Stream schließt ein bestätigtes Echo ein.','',
            '| Ereignis | Vorher | Nachher | Δ % |','|---|---:|---:|---:|']
    for key in ['seconds','first_circuit_since_start','first_stream_since_start']:
        a,b=[1000*med([r[key] for r in d['cold']]) for d in data.values()]
        lines.append(f'| {key} | {fmt(a)} | {fmt(b)} | {diff(a,b)} |')
    lines+=['','## Erfolgsfristen und Last','','Anteile in Prozent aller Anfragen, Reihenfolge 1 / 5 / 30 Sekunden. Build-Zahl und CPU-Zeit beziehen sich auf die gesamte Welle. Bei gemischten Wellen erscheinen sie in beiden Untergruppen. Die Streamrate verwendet die gesamte Laufzeit der jeweiligen Wellen.','',
            '| Szenario | Art | Fristen vorher | Fristen nachher | Streams/s vorher → nachher | Builds vorher → nachher | CPU-s vorher → nachher |','|---|---|---:|---:|---:|---:|---:|']
    for a,b in zip(base,cand):
        rate=lambda r:' / '.join(f"{r['within_'+str(n)+'_pct']:.0f}" for n in [1,5,30])
        lines.append(f"| {a['scenario']} | {a['kind']} | {rate(a)} | {rate(b)} | {fmt(a['successful_streams_s'])} → {fmt(b['successful_streams_s'])} | {a['wave_builds']} → {b['wave_builds']} | {fmt(a['wave_cpu_s'])} → {fmt(b['wave_cpu_s'])} |")
    (OUT/'MESSWERTE.md').write_text('\n'.join(lines)+'\n',encoding='utf8')
    print('Wrote MESSWERTE.md, requests.csv and process-memory.csv')


if __name__=='__main__':
    main()

