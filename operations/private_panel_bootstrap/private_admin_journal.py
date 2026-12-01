"""Private first-user journal, reusing pinned Linux file/process custody.

No CLI or default mutation. A future including operator must provide the owner
grant, environment/service admission and actual private protocol; none is inferred
from a state file. Public receipts never contain username/password/verifier.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import socket
import sys

HERE=Path(__file__).resolve().parent
SHARED=HERE/'custody-source/deploy-web-transactional.py'
SHARED_SHA='60837ddd72ec6d51d884530244ba1fe893ad5915130386c5b7485319a45ba9e3'
STATE_ROOT=Path('/var/lib/wavemesh-edis-component')
EDIS_HOST_SHA='7ff038818d1468d0c94ab26af54097e1e965744c0be3af7b31bbf69eed4e043d'
ACTIONS={'credential':'CREDENTIAL_CREATE','dbinit':'DATABASE_INITIALIZE','database':'DATABASE_SEED',
         'settings':'PANEL_CONFIGURE','service':'SERVICE_START'}
OUTCOMES={'ABSENT','EMPTY','BOUND_PRIVATE_RECORD','KNOWN_COMMITTED','KNOWN_NOT_COMMITTED','UNKNOWN','CLEANED'}
SQL_KINDS=('connection','result','reconciliation')
SQL_RECEIPTS=(*SQL_KINDS,'recovery')
SQL_ACTIONS=('database','settings')
SQL_BINDING=('ownerProcess','connectionSha256','directory','database')
SQL_FILES={'x-ui.db','x-ui.db-wal','x-ui.db-shm','x-ui.db-journal'}
SQL_OUTCOMES={'KNOWN_COMMITTED','KNOWN_NOT_COMMITTED','UNKNOWN'}
RECOVERY_STATES={'ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY','EMPTY_FRESH_USERS_READ_ONLY'}


class JournalStop(RuntimeError):pass


def need(value,reason='PRIVATE_ADMIN_JOURNAL_REFUSED'):
    if not value:raise JournalStop(reason)


def digest(value):
    need(type(value) is str and re.fullmatch('[a-f0-9]{64}',value))
    return value


def reference(value):
    need(type(value) is dict and set(value)=={'pid','bootId','startTicks'})
    need(type(value['pid']) is int and value['pid']>0 and type(value['startTicks']) is int and value['startTicks']>0)
    need(type(value['bootId']) is str and re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',value['bootId']))
    return value


def directory_reference(value):
    need(type(value) is dict and set(value)=={'device','inode'})
    need(type(value['device']) is int and value['device']>=0
         and type(value['inode']) is int and value['inode']>0)
    return value


def receipt_kinds(action):
    need(type(action) is str and action in ACTIONS)
    if action=='dbinit':return ('intent','directory','process','exit','observation')
    if action=='database':return ('intent','process','exit','observation',*SQL_RECEIPTS)
    if action=='settings':return ('intent',*SQL_KINDS)
    return ('intent','process','exit','observation')


def receipt_name(name):
    need(type(name) is str and re.fullmatch(r'(credential|dbinit|database|settings|service)\.(intent|directory|process|exit|observation|connection|result|reconciliation|recovery)\.json',name))
    action,kind,_=name.split('.')
    need(kind in receipt_kinds(action))
    return ACTIONS[action],kind.upper()


def recovery_observation(value):
    """Validate public evidence shape, never perform a native death/readback check."""
    original=reference(value['ownerProcess']);observer=reference(value['observerProcess'])
    need(type(value['observedState']) is str and value['observedState'] in RECOVERY_STATES)
    proof=value['ownerAbsence']
    need(type(proof) is dict and type(proof.get('kind')) is str)
    kind=proof['kind']
    if kind=='PID_ABSENT_SAME_BOOT':
        need(set(proof)=={'kind'} and observer['bootId']==original['bootId']
             and observer['pid']!=original['pid'],'ORIGINAL_OWNER_ABSENCE_BINDING_REFUSED')
    elif kind=='PREVIOUS_BOOT':
        need(set(proof)=={'kind'} and observer['bootId']!=original['bootId'],
             'ORIGINAL_OWNER_ABSENCE_BINDING_REFUSED')
    elif kind=='PID_REUSED_SAME_BOOT':
        need(set(proof)=={'kind','observedProcess'},'ORIGINAL_OWNER_ABSENCE_BINDING_REFUSED')
        current=reference(proof['observedProcess'])
        need(observer['bootId']==original['bootId']==current['bootId']
             and current['pid']==original['pid'] and current['startTicks']>original['startTicks'],
             'ORIGINAL_OWNER_ABSENCE_BINDING_REFUSED')
        if observer['pid']==current['pid']:
            need(observer==current,'CURRENT_OBSERVER_PROCESS_REFUSED')
    else:raise JournalStop('POSITIVE_ORIGINAL_OWNER_ABSENCE_REQUIRED')


def public_receipt(name,value,operation_sha,source_sha):
    action,kind=receipt_name(name)
    namespace=name.split('.')[0]
    expected={'schema','kind','action','operationSha256','sourceSha256'}
    if namespace=='settings':expected.add('policySha256')
    if kind in ('PROCESS','EXIT'):expected.add('process')
    if kind=='EXIT':expected.add('returncode')
    if kind=='OBSERVATION':expected.add('outcome')
    if kind=='DIRECTORY':expected.add('directory')
    if kind.lower() in SQL_KINDS:
        expected.update((*SQL_BINDING,'files'))
        if kind!='CONNECTION':expected.add('outcome')
    if kind=='RECOVERY':expected.update((*SQL_BINDING,'files','observerProcess','ownerAbsence','observedState'))
    need(type(value) is dict and set(value)==expected)
    need(type(value['schema']) is int and value['schema']==1 and value['kind']==kind and value['action']==action)
    need(digest(value['operationSha256'])==digest(operation_sha) and digest(value['sourceSha256'])==digest(source_sha))
    if namespace=='settings':digest(value['policySha256'])
    if kind in ('PROCESS','EXIT'):reference(value['process'])
    if kind=='EXIT':need(type(value['returncode']) is int)
    if kind=='OBSERVATION':need(type(value['outcome']) is str and value['outcome'] in OUTCOMES)
    if kind=='DIRECTORY':directory_reference(value['directory'])
    if kind.lower() in SQL_RECEIPTS:
        reference(value['ownerProcess']);digest(value['connectionSha256'])
        directory_reference(value['directory']);directory_reference(value['database'])
        need(type(value['files']) is dict and 'x-ui.db' in value['files'] and set(value['files'])<=SQL_FILES)
        for item in value['files'].values():directory_reference(item)
        need(value['files']['x-ui.db']==value['database'])
        if kind not in ('CONNECTION','RECOVERY'):
            need(type(value['outcome']) is str and value['outcome'] in SQL_OUTCOMES)
            if kind=='RECONCILIATION':need(value['outcome']!='UNKNOWN')
        if kind=='RECOVERY':recovery_observation(value)
    return value


def sql_records(receipts,action='database'):
    need(action in SQL_ACTIONS)
    prefix=action+'.';status='ORIGINAL_SQL_' if action=='database' else 'ORIGINAL_SETTINGS_SQL_'
    connection=receipts.get(prefix+'connection.json')
    result=receipts.get(prefix+'result.json');observed=receipts.get(prefix+'reconciliation.json')
    recovery=receipts.get(prefix+'recovery.json')
    need(not (prefix+'process.json' in receipts or prefix+'exit.json' in receipts),
         'SQL_CONNECTION_CANNOT_USE_OS_PROCESS_EXIT')
    if connection is None:
        need(result is None and observed is None and recovery is None,'ORIGINAL_SQL_CONNECTION_REQUIRED')
        return status+'CONNECTION_UNKNOWN_NO_REPLAY'
    binding=(*SQL_BINDING,'policySha256') if action=='settings' else SQL_BINDING
    if action=='settings':
        intent=receipts.get(prefix+'intent.json')
        need(intent is not None and connection['policySha256']==intent['policySha256'],'ORIGINAL_SETTINGS_POLICY_BINDING_REFUSED')
    for current in (result,observed,recovery):
        if current is not None:
            need(all(current[key]==connection[key] for key in binding),'ORIGINAL_SQL_BINDING_REFUSED')
    if observed is not None:
        need(result is not None,'ORIGINAL_SQL_RESULT_REQUIRED')
        need(result['outcome']=='UNKNOWN' or observed['outcome']==result['outcome'],'CONTRADICTORY_SQL_RESULT_REFUSED')
    if recovery is not None:
        for current in (result,observed):
            if current is not None and current['outcome']!='UNKNOWN':
                expected=('ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY' if current['outcome']=='KNOWN_COMMITTED'
                          else 'EMPTY_FRESH_USERS_READ_ONLY')
                need(recovery['observedState']==expected,'RECOVERY_CONFLICTS_WITH_KNOWN_SQL_EVIDENCE')
        # Current row state cannot establish which process committed it.
        return status+'OWNER_GONE_OBSERVED_'+recovery['observedState']+'_NO_WRITE_AUTHORITY'
    if observed is not None:
        return status+'RECONCILED_'+observed['outcome']+'_NO_WRITE_AUTHORITY'
    if result is None or result['outcome']=='UNKNOWN':return status+'RESULT_UNKNOWN_NO_REPLAY'
    return status+result['outcome']+'_NO_WRITE_AUTHORITY'


def original_outcome(action,receipts,operation_sha,source_sha,*,observed_live_reference=None):
    """Classify only original evidence; never authorize another create or INSERT."""
    need(type(action) is str and action in ACTIONS and type(receipts) is dict)
    allowed={action+'.'+kind+'.json' for kind in receipt_kinds(action)}
    need(set(receipts)<=allowed)
    for name,value in receipts.items():public_receipt(name,value,operation_sha,source_sha)
    intent,process,terminal=(receipts.get(action+'.'+kind+'.json') for kind in ('intent','process','exit'))
    if intent is None:
        need(not receipts,'ORPHAN_RECEIPT_REFUSED')
        return 'NO_ORIGINAL_INTENT_NO_WRITE_AUTHORITY'
    if action in SQL_ACTIONS and (action=='settings' or any(action+'.'+kind+'.json' in receipts for kind in SQL_RECEIPTS)):
        return sql_records(receipts,action)
    if action=='dbinit' and (process is not None or terminal is not None):
        need('dbinit.directory.json' in receipts,'ORIGINAL_DATABASE_DIRECTORY_RECEIPT_REQUIRED')
    if terminal is not None:
        need(process is not None and terminal['process']==process['process'],'ORIGINAL_PROCESS_BINDING_REFUSED')
        return 'ORIGINAL_POSITIVE_TERMINAL' if terminal['returncode']==0 else 'ORIGINAL_NONZERO_TERMINAL'
    if process is not None and observed_live_reference is not None:
        reference(observed_live_reference)
        need(observed_live_reference==process['process'],'FOREIGN_OR_REUSED_PID_REFUSED')
        return 'ORIGINAL_PROCESS_OBSERVED_LIVE_NO_REPLAY'
    return 'ORIGINAL_OUTCOME_UNKNOWN_NO_REPLAY'


def shared_source():
    raw=SHARED.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==SHARED_SHA,'QUALIFIED_CUSTODY_SOURCE_DRIFT')
    spec=importlib.util.spec_from_file_location('edis_qualified_private_custody',SHARED)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


class OperationJournal:
    def __init__(self,path,operation_sha,source_sha,machine_sha,*,mode,create=False):
        # Metadata checks before constructing any mutable journal state.
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.operation_sha=digest(operation_sha);self.source_sha=digest(source_sha)
        digest(machine_sha)
        need(mode in ('edis-component','synthetic-offline'))
        hostname=socket.gethostname()
        if mode=='edis-component':
            need(hashlib.sha256(hostname.encode()).hexdigest()==EDIS_HOST_SHA,'FIXED_EDIS_ONLY')
            expected=STATE_ROOT/operation_sha
        else:
            need(hostname=='wm-local-test','ISOLATED_SYNTHETIC_GUEST_ONLY')
            expected=Path('/tmp')/('wm-edis-private-seed-'+operation_sha)/'state'
        need(Path(path)==expected and expected.parent.resolve()==expected.parent,'FIXED_JOURNAL_PATH_ONLY')
        need(hashlib.sha256(Path('/etc/machine-id').read_text().strip().encode()).hexdigest()==machine_sha,'MACHINE_BINDING_REFUSED')
        self.machine_sha=machine_sha;self.mode=mode
        self.base=shared_source()
        self.private=self.base.Private(expected,create=create)

    def write(self,name,value):
        public_receipt(name,value,self.operation_sha,self.source_sha)
        action,kind,_=name.split('.')
        values=self._original_receipts(action)
        need(name not in values,'ORIGINAL_RECEIPT_IMMUTABLE')
        if kind=='intent':
            need(not values,'ORPHAN_RECEIPT_REFUSED')
        else:
            need(action+'.intent.json' in values,'DURABLE_ORIGINAL_INTENT_REQUIRED')
            if action in SQL_ACTIONS and kind in ('result','reconciliation'):
                need(action+'.recovery.json' not in values,'RECOVERY_CANNOT_REPAIR_ORIGINAL_SQL_RESULT')
            if action in SQL_ACTIONS and kind in SQL_RECEIPTS:
                candidate=dict(values);candidate[name]=value;sql_records(candidate,action)
            if action in SQL_ACTIONS and kind in ('process','exit'):
                need(not any(action+'.'+item+'.json' in values for item in SQL_RECEIPTS),
                     'SQL_CONNECTION_CANNOT_USE_OS_PROCESS_EXIT')
            if kind=='process':
                need(action+'.exit.json' not in values,'ORIGINAL_PROCESS_ALREADY_TERMINAL')
                if action=='dbinit':need('dbinit.directory.json' in values,'ORIGINAL_DATABASE_DIRECTORY_RECEIPT_REQUIRED')
            elif kind=='directory':
                need(action=='dbinit' and action+'.process.json' not in values and action+'.exit.json' not in values,
                     'DIRECTORY_CANNOT_REPAIR_UNKNOWN_OR_TERMINAL_PROCESS')
            elif kind=='exit':
                process=values.get(action+'.process.json')
                need(process is not None and value['process']==process['process'],
                     'ORIGINAL_PROCESS_BINDING_REFUSED')
        self.private.write(name,value)

    def read(self,name):
        value=self.private.read(name)
        return public_receipt(name,value,self.operation_sha,self.source_sha)

    def _original_receipts(self,action):
        need(type(action) is str and action in ACTIONS)
        values={}
        for kind in receipt_kinds(action):
            name=action+'.'+kind+'.json'
            if self.private.exists(name):values[name]=self.read(name)
        return values

    def observe_original(self,action):
        values=self._original_receipts(action)
        observed=None
        process=values.get(action+'.process.json')
        if process and action+'.exit.json' not in values:
            try:observed=self.base.process_ref(process['process']['pid'])
            except (OSError,ValueError,IndexError):pass
        return original_outcome(action,values,self.operation_sha,self.source_sha,observed_live_reference=observed)

    def close(self):self.private.close()
