"""Pure installed-unit specification and metadata validation; no OS mutations.

The including runtime owner must perform real root/file/process/socket checks.
A rendered unit or parsed snapshot is never a runtime grant or kernel proof.
"""
import hashlib
import importlib.util
from pathlib import Path, PurePosixPath
import re

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('unit_public_policy',HERE/'private_admin_panel_settings.py')
policy_core=importlib.util.module_from_spec(s);s.loader.exec_module(policy_core)
UNIT='x-ui.service'
FRAGMENT='/etc/systemd/system/x-ui.service'
PANEL='/usr/local/x-ui/x-ui'
PANEL_SHA='40f0cdbb62ddd957c351ccb58730b90e5aaceee65e7d90ebc30139bc8573ddef'
PROPERTIES=('Id','LoadState','ActiveState','SubState','MainPID','InvocationID','NRestarts',
            'FragmentPath','DropInPaths','NeedDaemonReload','UnitFileState')


class UnitStop(RuntimeError):pass
def need(condition,reason='PRIVATE_PANEL_UNIT_REFUSED'):
    if not condition:raise UnitStop(reason)


def specification(mode,policy):
    policy=policy_core.validate_policy(policy);operation=policy['operationSha256']
    need(mode in ('synthetic-offline','edis-component'),'FIXED_PANEL_MODE_REQUIRED')
    parent=(PurePosixPath('/tmp')/('wm-edis-private-seed-'+operation) if mode=='synthetic-offline'
            else PurePosixPath('/etc/wavemesh/x-ui'))
    database=(parent/'database' if mode=='synthetic-offline' else PurePosixPath('/etc/x-ui'))
    environment=dict(PATH='/usr/bin:/bin',HOME='/root',LANG='C',LC_ALL='C',XUI_DB_TYPE='sqlite',
        XUI_DB_FOLDER=str(database),XUI_DEBUG='false',XUI_DB_JOURNAL_MODE='WAL',XUI_DB_SYNCHRONOUS='FULL',
        XUI_LOG_FOLDER=str(parent/'logs'),XUI_LOG_LEVEL='error')
    return dict(schema=1,mode=mode,operationSha256=operation,policySha256=policy_core.policy_sha(policy),
                unit=UNIT,fragment=FRAGMENT,panel=PANEL,panelSha256=PANEL_SHA,
                databaseDirectory=str(database),logDirectory=str(parent/'logs'),environment=environment)


def render(mode,policy):
    spec=specification(mode,policy)
    # No shell, inherited manager env, user-supplied path, credential or token.
    # env execs the pinned panel in the same PID; runtime must verify /proc/exe.
    argv=['/usr/bin/env','-i']+[key+'='+value for key,value in spec['environment'].items()]+[PANEL]
    need(all(re.fullmatch(r'[A-Za-z0-9_=/.:\-]+',part) is not None for part in argv),'CANONICAL_PUBLIC_UNIT_ARGUMENTS')
    value='\n'.join(['[Unit]','Description=WaveMesh private panel '+spec['policySha256'],
        'After=network.target nss-lookup.target','','[Service]','Type=simple','User=root','Group=root',
        'UMask=0077','WorkingDirectory=/usr/local/x-ui','ExecStart='+' '.join(argv),
        'Restart=on-failure','RestartSec=5s','LimitNOFILE=1048576','LimitCORE=0',
        'StandardOutput=null','StandardError=null','','[Install]','WantedBy=multi-user.target',''])
    return value.encode('ascii')


def unit_sha(mode,policy):return hashlib.sha256(render(mode,policy)).hexdigest()


def parse_show(raw):
    need(type(raw) is bytes and 0<len(raw)<=16384,'UNIT_METADATA_BOUNDS')
    try:text=raw.rstrip(b'\r\n').decode('ascii')
    except UnicodeDecodeError:raise UnitStop('UNIT_METADATA_ENCODING') from None
    result={}
    for line in text.splitlines():
        need('=' in line,'UNIT_METADATA_LINE')
        key,value=line.split('=',1)
        need(key in PROPERTIES and key not in result,'UNIT_METADATA_KEYS')
        need('\0' not in value and len(value)<=4096,'UNIT_METADATA_VALUE')
        result[key]=value
    need(set(result)==set(PROPERTIES),'COMPLETE_UNIT_METADATA_REQUIRED')
    return result


def _common(value):
    need(type(value) is dict and set(value)==set(PROPERTIES) and all(type(v) is str for v in value.values()),'PARSED_UNIT_METADATA_REQUIRED')
    need(value['Id']==UNIT and value['FragmentPath']==FRAGMENT and value['LoadState']=='loaded','INSTALLED_UNIT_BINDING')
    need(value['DropInPaths']=='' and value['NeedDaemonReload']=='no','EXACT_LOADED_UNIT_WITHOUT_DROPINS_REQUIRED')
    need(value['UnitFileState'] in ('disabled','enabled'),'KNOWN_UNIT_ENABLE_STATE_REQUIRED')
    need(re.fullmatch(r'0|[1-9][0-9]{0,9}',value['MainPID']) is not None,'UNIT_MAIN_PID')
    need(value['NRestarts']=='0','UNEXPECTED_AUTOMATIC_PANEL_RESTART')
    need(value['InvocationID']=='' or re.fullmatch('[a-f0-9]{32}',value['InvocationID']) is not None,'UNIT_INVOCATION_ID')


def stopped(value):
    _common(value)
    need(value['ActiveState']=='inactive' and value['SubState']=='dead' and value['MainPID']=='0','STOPPED_OWN_UNIT_REQUIRED')
    return dict(status='PANEL_UNIT_STOPPED_METADATA_VALIDATED',unit=UNIT,writeAuthority=False)


def active(value,process_reference,expected_unit_sha):
    _common(value)
    need(value['ActiveState']=='active' and value['SubState']=='running' and int(value['MainPID'])>0
         and re.fullmatch('[a-f0-9]{32}',value['InvocationID']) is not None
         and value['InvocationID']!='0'*32,'RUNNING_OWN_UNIT_REQUIRED')
    need(type(expected_unit_sha) is str and re.fullmatch('[a-f0-9]{64}',expected_unit_sha) is not None,'PINNED_UNIT_DIGEST_REQUIRED')
    need(type(process_reference) is dict and set(process_reference)=={'pid','bootId','startTicks'},'ACTUAL_PROCESS_REFERENCE_REQUIRED')
    need(type(process_reference['pid']) is int and process_reference['pid']==int(value['MainPID'])
         and type(process_reference['startTicks']) is int and process_reference['startTicks']>0
         and type(process_reference['bootId']) is str
         and re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',process_reference['bootId']) is not None,
         'UNIT_PROCESS_BINDING_REQUIRED')
    return dict(status='PANEL_UNIT_RUNNING_METADATA_VALIDATED',unit=UNIT,unitSha256=expected_unit_sha,
                invocationId=value['InvocationID'],process=dict(process_reference),writeAuthority=False)


def validate_runtime(value):
    """Validate only the public record shape; no kernel observation occurs."""
    need(type(value) is dict and set(value)=={'status','unit','unitSha256','invocationId','process','writeAuthority'}
             and value['status']=='PANEL_UNIT_RUNNING_METADATA_VALIDATED' and value['unit']==UNIT
             and value['writeAuthority'] is False,'TWO_VALIDATED_UNIT_RUNTIMES_REQUIRED')
    need(type(value['unitSha256']) is str and re.fullmatch('[a-f0-9]{64}',value['unitSha256']) is not None
             and type(value['invocationId']) is str and re.fullmatch('[a-f0-9]{32}',value['invocationId']) is not None
             and value['invocationId']!='0'*32,'RUNTIME_BINDING_FIELDS_REQUIRED')
    ref=value['process']
    need(type(ref) is dict and set(ref)=={'pid','bootId','startTicks'}
             and type(ref['pid']) is int and ref['pid']>0 and type(ref['startTicks']) is int and ref['startTicks']>0
             and type(ref['bootId']) is str
             and re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',ref['bootId']) is not None,
             'RUNTIME_PROCESS_REFERENCE_REQUIRED')
    return value


def restarted(before,after):
    for value in (before,after):validate_runtime(value)
    need(before['unit']==after['unit']==UNIT and before['unitSha256']==after['unitSha256'],'SAME_INSTALLED_UNIT_REQUIRED')
    need(before['invocationId']!=after['invocationId'] and before['process']!=after['process'],'NEW_CONTROLLED_RUNTIME_REQUIRED')
    need(before['process']['bootId']==after['process']['bootId'],'SAME_BOOT_RESTART_REQUIRED')
    if before['process']['pid']==after['process']['pid']:
        need(after['process']['startTicks']>before['process']['startTicks'],'LATER_REUSED_PID_BIRTH_REQUIRED')
    return dict(status='PANEL_RESTART_METADATA_CHANGED',writeAuthority=False)
