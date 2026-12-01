"""One separately journaled public-settings transaction after accepted seed.

No CLI/default runtime grant. Reuses unchanged native seed custody/lock methods;
does not add another transaction to the accepted private-user seed connection.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import sqlite3
import sys

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('settings_owner_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(s);s.loader.exec_module(value);return value
base=load('private_admin_seed_flow')
SettingsFlowStop=base.SeedFlowStop


class SettingsFlowPending(SettingsFlowStop):
    def __init__(self,handle):
        self.handle=handle;super().__init__('ORIGINAL_SETTINGS_PENDING_OR_UNKNOWN_NO_REPLAY')


def need(condition,reason='PUBLIC_SETTINGS_OWNER_REFUSED'):
    if not condition:raise SettingsFlowStop(reason)


def row(journal,kind,binding,files=None,**extra):
    value=dict(schema=1,kind=kind.upper(),action='PANEL_CONFIGURE',operationSha256=journal.operation_sha,
               sourceSha256=journal.source_sha,policySha256=binding['policySha256'])
    if kind!='intent':
        value.update({key:binding[key] for key in ('ownerProcess','connectionSha256','directory','database')})
        value['files']=files
    value.update(extra);return value


class OriginalSettingsTransaction(base.OriginalSeedTransaction):
    def __repr__(self):return '<original public-settings connection; no credential output>'

    def settle_metadata(self):
        self.owner._assert_owner();need(not self.closed and self.memory_outcome is not None,'ORIGINAL_SETTINGS_RESULT_REQUIRED')
        try:
            files=self.owner._capture_files(allow_new=True)
            self.owner._record('settings.result.json',row(self.owner.journal,'result',self.binding,files,outcome=self.memory_outcome))
        except Exception:raise SettingsFlowPending(self) from None
        self.result_recorded=True

    def _accepted_result(self,result,status,*,committed):
        if type(result) is not dict or set(result)!={'status','mutations','userMutations','credentialGeneration','policySha256'}:return False
        return (result['status']==status and result['policySha256']==self.owner.policy_sha
                and type(result['mutations']) is int and (1<=result['mutations']<=5 if committed else result['mutations']==0)
                and type(result['userMutations']) is int and result['userMutations']==0
                and type(result['credentialGeneration']) is int and result['credentialGeneration']==0)

    def execute_once(self):
        self.owner._assert_owner();need(not self.closed and not self.started,'NO_SECOND_ORIGINAL_SETTINGS_ATTEMPT')
        try:self.owner._record('settings.connection.json',self.binding)
        except Exception:raise SettingsFlowPending(self) from None
        self.owner._guard();self.owner._prepare_transaction(self.connection)
        self.started=True
        try:result=self.owner.core.configure(self.connection,self.owner.policy,self.owner.journal.operation_sha,allow_write=True)
        except self.owner.core.SettingsUnknownCommit:
            self.memory_outcome='UNKNOWN';self.settle_metadata();raise SettingsFlowPending(self) from None
        except self.owner.core.SettingsStop:
            self.memory_outcome='UNKNOWN' if self.connection.in_transaction else 'KNOWN_NOT_COMMITTED'
            self.settle_metadata()
            if self.memory_outcome=='UNKNOWN':raise SettingsFlowPending(self) from None
            raise SettingsFlowStop('ORIGINAL_SETTINGS_REFUSED_NO_REPLAY') from None
        except Exception:
            self.memory_outcome='UNKNOWN';self.settle_metadata();raise SettingsFlowPending(self) from None
        if not self._accepted_result(result,'PUBLIC_PANEL_POLICY_COMMITTED',committed=True):
            matched=self._accepted_result(result,'PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY',committed=False)
            self.memory_outcome='KNOWN_NOT_COMMITTED' if matched else 'UNKNOWN';self.settle_metadata()
            if self.memory_outcome=='UNKNOWN':raise SettingsFlowPending(self)
            raise SettingsFlowStop('EXISTING_POLICY_NOT_PROOF_OF_ORIGINAL_SETTINGS_COMMIT')
        self.memory_outcome='KNOWN_COMMITTED';self.settle_metadata()
        self.owner._verify_connection(self.connection);self.owner._capture_files(allow_new=True)
        self.post_verified=True
        return dict(status='ORIGINAL_PUBLIC_SETTINGS_COMMITTED_REQUIRES_READBACK',mutations=result['mutations'],
            userMutations=0,credentialGeneration=0,policySha256=self.owner.policy_sha,readbackVerified=False,serviceStarted=False)

    def reconcile(self):
        self.owner._assert_owner();need(not self.closed and self.started and self.memory_outcome is not None)
        self.settle_metadata();self.owner._guard()
        if self.connection.in_transaction:raise SettingsFlowPending(self)
        state=self.owner._read_only_observation()
        if state=='PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY':outcome='KNOWN_COMMITTED'
        elif state=='PUBLIC_PANEL_POLICY_NOT_CONFIGURED_READ_ONLY':outcome='KNOWN_NOT_COMMITTED'
        else:raise SettingsFlowStop('ORIGINAL_SETTINGS_READBACK_REFUSED')
        need(self.memory_outcome=='UNKNOWN' or self.memory_outcome==outcome,'CONTRADICTORY_SETTINGS_READBACK_REFUSED')
        try:
            files=self.owner._capture_files(allow_new=True)
            self.owner._record('settings.reconciliation.json',row(self.owner.journal,'reconciliation',self.binding,files,outcome=outcome))
        except Exception:raise SettingsFlowPending(self) from None
        self.reconciled_outcome=outcome;self.post_verified=outcome=='KNOWN_COMMITTED'
        return dict(status='ORIGINAL_SETTINGS_RECONCILED_'+outcome,writeAuthority=False,mutations=0,
            userMutations=0,credentialGeneration=0,policySha256=self.owner.policy_sha,serviceStarted=False)

    def close(self):
        if self.closed:return
        self.owner._assert_owner()
        if self.connection.in_transaction:raise SettingsFlowPending(self)
        if self.started and (not self.result_recorded or self.memory_outcome is None
                or (self.memory_outcome=='UNKNOWN' and self.reconciled_outcome is None)):
            raise SettingsFlowPending(self)
        self.connection.close();self.closed=True


class PanelSettingsFlow(base.SeedFlow):
    def __init__(self,accepted_seed,policy,*,including_owner_admission=False):
        need(type(including_owner_admission) is bool and including_owner_admission,'INCLUDING_OWNER_ADMISSION_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.seed=accepted_seed;self.settings_core=load('private_admin_panel_settings')
        self.policy=self.settings_core.validate_policy(policy,accepted_seed.journal.operation_sha)
        self.policy_sha=self.settings_core.policy_sha(self.policy)
        self.claimed=False;self.intent_binding=None;self.intent_recorded=False
        self.connect_started=False;self.connection_ready=False
        super().__init__(accepted_seed.initializer,accepted_seed.projection,including_owner_admission=True)
        self.core=self.settings_core;self._protocol=self.policy
        self._guard()

    def __repr__(self):return '<public settings owner; original seed unchanged>'

    def _guard(self):
        base.SeedFlow._guard(self)
        seed=self.seed;original=seed.original
        need(seed.owner_pid==self.owner_pid and seed.closed and original is not None and original.closed
             and original.started and original.result_recorded and original.post_verified
             and original.reconciled_outcome=='KNOWN_COMMITTED','ORIGINAL_CLOSED_AND_RECONCILED_SEED_REQUIRED')
        need(seed.initializer is self.initializer and seed.flow is self.flow and seed.projection is self.projection,
             'SAME_ORIGINAL_BOOTSTRAP_OBJECTS_REQUIRED')
        need(self.settings_core.policy_sha(self.policy)==self.policy_sha,'ORIGINAL_PUBLIC_POLICY_CHANGED')
        need(self.journal.observe_original('database')=='ORIGINAL_SQL_RECONCILED_KNOWN_COMMITTED_NO_WRITE_AUTHORITY',
             'DURABLE_ORIGINAL_SEED_READBACK_REQUIRED')
        if self.holder is not None:
            need(self.holder.expected_directory==seed.holder.expected_directory
                 and self.holder.expected_database==seed.holder.expected_database,'SAME_SEEDED_DATABASE_INODE_REQUIRED')

    def _prepare_transaction(self,connection):
        need(self.connection_ready,'ORIGINAL_SETTINGS_CONNECTION_NOT_PREPARED')
        self._verify_connection(connection);need(not connection.in_transaction,'ORIGINAL_CONNECTION_ALREADY_IN_TRANSACTION')
        self._capture_files(allow_new=True)
        self._verify_seed_readback(connection)
        need(self.core.observe(connection,self.policy)=='PUBLIC_PANEL_POLICY_NOT_CONFIGURED_READ_ONLY',
             'EXISTING_SETTINGS_POLICY_NOT_OUR_COMMIT')

    def _verify_seed_readback(self,connection):
        try:state=self.seed.core.observe(connection,self.seed._protocol)
        except self.seed.core.SeedStop:raise SettingsFlowStop('ORIGINAL_PRIVATE_SEED_CHANGED') from None
        need(state=='ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY','ORIGINAL_PRIVATE_SEED_CHANGED')

    def settle_intent(self):
        self._guard();need(self.claimed and self.intent_binding is not None,'ORIGINAL_SETTINGS_INTENT_NOT_RETAINED')
        try:self._record('settings.intent.json',self.intent_binding)
        except Exception:raise SettingsFlowPending(self) from None
        self.intent_recorded=True

    def open_original(self):
        self._guard();need(not self.claimed and not self.connect_started and self.original is None,'NO_SECOND_SETTINGS_CONNECTION')
        need(not self.journal._original_receipts('settings'),'ORIGINAL_SETTINGS_INTENT_EXISTS_NO_REPLAY')
        self.holder.check()
        self.owner_reference=self.journal.base.process_ref(self.owner_pid)
        load('private_admin_journal').reference(self.owner_reference)
        need(self.owner_reference['pid']==self.owner_pid,'ORIGINAL_SETTINGS_OWNER_REFERENCE_MISMATCH')
        self.connection_sha=hashlib.sha256(os.urandom(32)).hexdigest()
        self.intent_binding=row(self.journal,'intent',dict(policySha256=self.policy_sha))
        self.claimed=True
        self.settle_intent()
        return self.resume_original_connection()

    def resume_original_connection(self):
        self.settle_intent()
        if not self.connect_started:
            self.connect_started=True;self.open_attempted=True
            try:
                self.pending_connection=sqlite3.connect(self.custody.existing_uri(str(self.holder.parent/'x-ui.db'),writable=True),
                    uri=True,isolation_level=None,timeout=10)
            except Exception:raise SettingsFlowPending(self) from None
        if self.pending_connection is None:raise SettingsFlowPending(self)
        connection=self.pending_connection
        if self.original is None:
            files=self._capture_files(allow_new=True)
            binding=row(self.journal,'connection',dict(ownerProcess=self.owner_reference,connectionSha256=self.connection_sha,
                directory=self.holder.expected_directory,database=self.holder.expected_database,policySha256=self.policy_sha),files)
            self.original=OriginalSettingsTransaction(self,connection,binding)
        try:self._record('settings.connection.json',self.original.binding)
        except Exception:raise SettingsFlowPending(self.original) from None
        if not self.connection_ready:
            connection.set_authorizer(base.no_attachments)
            connection.execute('PRAGMA synchronous=FULL');connection.execute('PRAGMA trusted_schema=OFF')
            self._verify_connection(connection);self.core.verify_schema(connection)
            self._verify_seed_readback(connection)
            self.connection_ready=True
        return self.original

    def _read_only_observation(self):
        self._capture_files(allow_new=True)
        connection=sqlite3.connect(self.custody.existing_uri(str(self.holder.parent/'x-ui.db')),
            uri=True,isolation_level=None,timeout=10)
        try:
            connection.set_authorizer(base.no_attachments);connection.execute('PRAGMA query_only=ON')
            self.custody.database_list(connection.execute('PRAGMA database_list').fetchall(),str(self.holder.parent/'x-ui.db'))
            self._verify_seed_readback(connection)
            state=self.core.observe(connection,self.policy)
        finally:connection.close()
        self._capture_files(allow_new=True);return state

    def close(self):
        if self.closed:return self.close_result
        self._assert_owner()
        if self.claimed and not self.intent_recorded:raise SettingsFlowPending(self)
        if self.connect_started and self.pending_connection is None:raise SettingsFlowPending(self)
        if self.close_files is None:
            if self.original is not None:self.original.close()
            elif self.pending_connection is not None:
                if self.pending_connection.in_transaction:raise SettingsFlowPending(self)
                self.pending_connection.close()
            self.close_files=self._capture_files(allow_new=False,allow_removed=True)
        self.holder.close();self.closed=True
        self.close_result=dict(status='ORIGINAL_SETTINGS_CONNECTION_AND_OWN_CUSTODY_CLOSED',files=self.close_files,
            policySha256=self.policy_sha,writeAuthority=False,serviceStarted=False,externalWriterExclusionProven=False)
        return self.close_result
