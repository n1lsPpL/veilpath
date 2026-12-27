"""Generate the checked-in, embedded OpenAPI document (Python standard library)."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
S = {}
def ref(name): return {'$ref': '#/components/schemas/' + name}
def array(item): return {'type':'array','items': item}
def obj(properties, required=None):
    return {'type':'object','properties':properties,'required':list(properties) if required is None else required,'additionalProperties':False}
def integer(lo=0,hi=None):
    return {'type':'integer','minimum':lo,**({'maximum':hi} if hi is not None else {})}
def nullable(schema): return {'anyOf':[schema,{'type':'null'}]}
string = {'type':'string'}
boolean = {'type':'boolean'}
S['Fingerprint'] = {'type':'string','pattern':'^[A-Fa-f0-9]{40}$'}
S['RelayChoice'] = {'oneOf':[obj({'mode':{'const':'automatic'}}),obj({'mode':{'const':'pinned'},'fingerprint':ref('Fingerprint')})]}
config = dict(label={'type':'string','maxLength':128},entry=ref('RelayChoice'),exit=ref('RelayChoice'),max_circuits=integer(1,16),min_ready_circuits=integer(0,16),max_streams_per_circuit=integer(1,64),max_circuit_age_secs=integer(30,3600))
S['InstanceConfig'] = obj(config,[])
S['InstanceConfig']['description'] = 'Omitted fields use defaults: label New route, automatic entry/exit, max circuits 4, min ready 1, streams/circuit 32, age 600s. min_ready_circuits must not exceed max_circuits. Label limit is UTF-8 bytes.'
S['InstancePatch'] = obj(config,[])
S['InstancePatch']['description'] = 'Only supplied fields change atomically; route changes retire existing circuits.'
S['Instance'] = obj(dict(id=integer(1),config=ref('InstanceConfig'),enabled=boolean,guard=nullable(ref('Fingerprint')),circuits=integer(),streams=integer(),bytes_sent=integer(),bytes_received=integer()))
S['BuildRequest'] = obj({'host':{'type':'string','default':'example.com'},'port':{**integer(1,65535),'default':443}},[])
S['RouteValidation'] = obj({'valid':boolean,'path':array(ref('Fingerprint'))})
S['Hop'] = obj(dict(role={'enum':['entry','middle','exit']},nickname=string,fingerprint=ref('Fingerprint'),address=string))
S['BuildFailure'] = obj(dict(kind=string,phase=string,elapsed_ms=integer(),phase_ms=integer(),detail=string))
S['DirectoryTimings'] = obj({**{k:integer() for k in ['download_us','decode_us','certificate_us','consensus_verify_us','consensus_parse_us','descriptor_parse_us']},**{k:nullable(integer()) for k in ['first_publish_ms','complete_ms']}})
S['Circuit'] = obj(dict(id=integer(1),instance_id=integer(1),state={'enum':['connecting_entry','creating_first_hop','extending_middle','extending_exit','ready','retiring','closed','failed']},path=array(ref('Hop')),age_secs=integer(),build_ms=integer(),streams=integer(),bytes_sent=integer(),bytes_received=integer(),failure=nullable(string),build_failure=nullable(ref('BuildFailure')),phase=string,phase_ms={'type':'object','additionalProperties':integer()}))
S['Stream'] = obj(dict(id=integer(1,65535),instance_id=integer(1),circuit_id=integer(1),state={'enum':['opening','open']},port=integer(1,65535),host=string,opened_at=integer(),open_ms=nullable(integer()),bytes_sent=integer(),bytes_received=integer()))
S['Bootstrap'] = obj(dict(stage=string,progress=integer(0,100),relays=integer(),descriptors=integer(),error=nullable(string),valid_until=nullable(integer())))
S['MemoryLock'] = obj(dict(mode={'const':'best_effort'},locked_bytes=integer(),failed_attempts=integer(),coverage=string))
S['System'] = obj(dict(name=string,version=string,uptime_secs=integer(),proxy_address=string,api_address=string,bootstrap=ref('Bootstrap'),instances=integer(),circuits=integer(),streams=integer(),proxy_requests=integer(),directory_usable=boolean,directory_timing=ref('DirectoryTimings'),memory_lock=ref('MemoryLock')))
S['Version'] = obj(dict(name=string,version=string))
S['Metrics'] = obj({k:integer() for k in ['bytes_sent','bytes_received','active_circuits','active_streams','circuits_built','circuit_build_failures','directory_downloads','directory_bytes','proxy_requests','connect_tunnels']})
S['Diagnostics'] = obj(dict(directory=ref('Bootstrap'),memory_lock=ref('MemoryLock'),circuits=array(ref('Circuit')),max_proxy_connections=integer(),circuit_command_capacity=integer(),stream_receive_capacity=integer(),stream_buffer_bytes=integer()))
S['Authority'] = obj(dict(name=string,identity=ref('Fingerprint'),address=string))
S['Consensus'] = obj({k:integer() for k in ['valid_after','fresh_until','valid_until','verified_signatures','relays','descriptors']})
byte32 = {**array(integer(0,255)),'minItems':32,'maxItems':32}
S['ExitPolicy'] = obj(dict(accept=boolean,ports=array({**array(integer(1,65535)),'minItems':2,'maxItems':2})))
S['Microdescriptor'] = obj(dict(ntor_key=byte32,ed25519=byte32,family=array(ref('Fingerprint')),family_ids=array(string),policy=ref('ExitPolicy'),ipv6_policy=ref('ExitPolicy')))
S['Relay'] = obj(dict(fingerprint=ref('Fingerprint'),nickname=string,address=string,ipv6=nullable(string),dir_port=integer(0,65535),flags=array(string),bandwidth=integer(),unmeasured=boolean,guard_fraction=nullable(integer(0,100)),protocols={'type':'object','additionalProperties':array(integer(0,255))},microdescriptor_digest=byte32,descriptor=nullable(ref('Microdescriptor'))))
S['RelayPage'] = obj(dict(total=integer(),offset=integer(),relays=array(ref('Relay'))))
S['Event'] = obj(dict(sequence=integer(1),timestamp=integer(),severity={'enum':['info','error']},type={'enum':['instance_created','instance_updated','instance_stopped','instance_deleted','circuit_build_started','circuit_ready','circuit_failed','circuit_closed','directory_changed']},instance=integer(1),circuit=integer(1),stage=string),['sequence','timestamp','severity','type'])
S['Error'] = obj(dict(error=string,message=string,build=ref('BuildFailure')), ['error','message'])
paths = {}
def endpoint(path, method, response=None, body=None, status=200, description='', media='application/json', query=None):
    params = []
    for component in path.split('/'):
        if component.startswith('{'):
            name = component[1:-1]
            params.append(dict(name=name,**{'in':'path'},required=True,schema=ref('Fingerprint') if name=='fingerprint' else integer(1)))
    for name,schema in (query or {}).items(): params.append(dict(name=name,**{'in':'query'},required=False,schema=schema))
    success = {'description':description or 'Operation completed'}
    if response is not None: success['content'] = {media:{'schema':response}}
    op = dict(operationId=method+'_'+path.removeprefix('/v1/').replace('/','_').replace('{','').replace('}','').replace('-','_').replace('.','_'),description=description,parameters=params,responses={str(status):success})
    for code,note in [(400,'Invalid request'),(401,'Bearer token required'),(403,'Origin header forbidden'),(404,'Unknown instance'),(409,'Instance stopped'),(422,'Unsatisfiable route'),(429,'Resource limit'),(501,'Unsupported capability'),(503,'Unavailable'),(504,'Timeout')]:
        op['responses'][str(code)] = {'description':note,'content':{'application/json':{'schema':ref('Error')},'text/plain':{'schema':string}}}
    if body: op['requestBody'] = {'required':True,'content':{'application/json':{'schema':ref(body)}}}
    paths.setdefault(path,{})[method] = op
for path in ['system','status','health']: endpoint('/v1/'+path,'get',ref('System'),description='Process liveness and readiness fields; health returns 200 while bootstrap is pending. Inspect directory_usable.')
for path,typ in [('version','Version'),('bootstrap','Bootstrap'),('metrics','Metrics'),('diagnostics','Diagnostics')]: endpoint('/v1/'+path,'get',ref(typ))
endpoint('/v1/instances','get',array(ref('Instance')))
endpoint('/v1/shutdown','post',status=204,description='Gracefully close this process, its GUI, listeners and all circuits.')
endpoint('/v1/instances','post',ref('Instance'),'InstanceConfig',201)
endpoint('/v1/instances/{id}','get',ref('Instance'))
endpoint('/v1/instances/{id}','patch',ref('Instance'),'InstancePatch')
endpoint('/v1/instances/{id}','delete',status=204)
for action in ['start','stop','restart']: endpoint('/v1/instances/{id}/'+action,'post',ref('Instance'))
for role in ['entry','exit']: endpoint('/v1/instances/{id}/'+role,'put',ref('Instance'),'RelayChoice')
endpoint('/v1/instances/{id}/validate-route','post',ref('RouteValidation'),'BuildRequest',description='Validate against the current session guard and directory without a network handshake. Automatic middle/exit selection can differ on a later build.')
endpoint('/v1/instances/{id}/circuits','get',array(ref('Circuit')))
endpoint('/v1/instances/{id}/circuits','post',ref('Circuit'),'BuildRequest',description='Wait for a new three-hop circuit. Capacity limits apply; no traffic reaches the target during this operation.')
endpoint('/v1/instances/{id}/streams','get',array(ref('Stream')))
endpoint('/v1/circuits','get',array(ref('Circuit')))
endpoint('/v1/circuits/{id}','get',ref('Circuit'))
endpoint('/v1/circuits/{id}','delete',status=204)
endpoint('/v1/circuits/{id}/retire','post',status=204)
endpoint('/v1/streams','get',array(ref('Stream')))
endpoint('/v1/streams/{circuit}/{stream}','get',ref('Stream'),description='Stream IDs are circuit-local, so both IDs are required.')
endpoint('/v1/relays','get',ref('RelayPage'),query=dict(offset=integer(),limit=integer(0,1000),flag=string,nickname=string,fingerprint=string,min_bandwidth=integer(),supports_port=integer(1,65535),running=boolean,sort={'enum':['fingerprint','bandwidth']}))
endpoint('/v1/relays/{fingerprint}','get',ref('Relay'))
endpoint('/v1/directory/status','get',ref('Bootstrap'))
endpoint('/v1/directory/consensus','get',ref('Consensus'))
endpoint('/v1/directory/consensus/raw','get',string,media='text/plain; charset=utf-8',description='Explicit large response: authenticated original consensus, bounded to 32 MiB.')
endpoint('/v1/directory/authorities','get',array(ref('Authority')))
event_query = dict(instance=integer(1),circuit=integer(1),severity={'enum':['info','error']},event_type=string)
endpoint('/v1/events','get',string,media='text/event-stream',query=event_query,description='SSE: veilpath events contain Event JSON. lagged requests a resync. Heartbeat 15s; no Last-Event-ID replay. Filtered streams still receive lag notifications.')
endpoint('/v1/events/recent','get',array(ref('Event')),query=event_query,description='Last 512 events at most, then filtered.')
endpoint('/v1/openapi.json','get',{'type':'object','additionalProperties':True})
document = dict(openapi='3.1.0',info=dict(title='Veilpath Control API',version='0.1.0',description='Bearer-authenticated control listener. Runtime configuration and Tor directory state are RAM-only. No browser Origin is accepted. Body limit 16 KiB.'),servers=[{'url':'http://127.0.0.1:8181'}],security=[{'bearerAuth':[]}],paths=paths,components=dict(securitySchemes={'bearerAuth':{'type':'http','scheme':'bearer'}},schemas=S))
(ROOT/'docs/openapi.json').write_text(json.dumps(document,indent=2)+'\n',encoding='utf-8')
print(f'Generated {sum(len(v) for v in paths.values())} operations and {len(S)} schemas')
