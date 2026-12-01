"""One original private SQLite seed with retained connection and WAL readback.

No CLI/default runtime grant. Native owner, original helper/InitDB provenance,
private file custody and actual including owner permission are prerequisites.
SQL result receipts never substitute an OS process exit for COMMIT.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import sqlite3
import sys

HERE=Path(__file__).resolve().parent


class SeedFlowStop(RuntimeError):pass


class SeedFlowPending(SeedFlowStop):
    def __init__(self,handle):
        self.handle=handle
        super().__init__('ORIGINAL_PRIVATE_SQL_PENDING_OR_UNKNOWN_NO_INSERT_REPLAY')


def need(condition,reason='PRIVATE_SQL_OWNER_REFUSED'):
    if not condition:raise SeedFlowStop(reason)


def load(name):
    spec=importlib.util.spec_from_file_location('sql_owner_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def row(journal,kind,binding,files,**extra):
    return dict(schema=1,kind=kind.upper(),action='DATABASE_SEED',
        operationSha256=journal.operation_sha,sourceSha256=journal.source_sha,
        **{key:binding[key] for key in ('ownerProcess','connectionSha256','directory','database')},
        files=files,**extra)


def no_attachments(action,*unused):
    return sqlite3.SQLITE_DENY if action in (sqlite3.SQLITE_ATTACH,sqlite3.SQLITE_DETACH) else sqlite3.SQLITE_OK


class OriginalSeedTransaction:
    def __init__(self,owner,connection,binding):
        self.owner=owner;self.connection=connection;self.binding=binding
        self.started=False;self.memory_outcome=None;self.result_recorded=False
        self.reconciled_outcome=None;self.post_verified=False;self.closed=False
    def __repr__(self):return '<original SQL connection; private values withheld>'
    def __reduce__(self):raise TypeError('ORIGINAL_SQL_CONNECTION_IS_LIVE_ONLY')

    def settle_metadata(self):
        self.owner._assert_owner()
        need(not self.closed and self.memory_outcome is not None,'ORIGINAL_SQL_RESULT_NOT_AVAILABLE')
        try:
            files=self.owner._capture_files(allow_new=True)
            self.owner._record('database.result.json',row(self.owner.journal,'result',self.binding,files,
                outcome=self.memory_outcome))
        except Exception:raise SeedFlowPending(self) from None
        self.result_recorded=True

    def execute_once(self):
        self.owner._assert_owner();need(not self.closed and not self.started,'NO_SECOND_ORIGINAL_SQL_ATTEMPT')
        try:self.owner._record('database.connection.json',self.binding)
        except Exception:raise SeedFlowPending(self) from None
        self.owner._guard();self.owner._prepare_transaction(self.connection)
        self.started=True  # Before BEGIN/INSERT, including exceptions.
        try:
            result=self.owner.core.seed(self.connection,self.owner._protocol,
                self.owner.journal.operation_sha,allow_write=True)
        except self.owner.core.SeedUnknownCommit:
            self.memory_outcome='UNKNOWN'
            self.settle_metadata()
            raise SeedFlowPending(self) from None
        except self.owner.core.SeedStop:
            self.memory_outcome='UNKNOWN' if self.connection.in_transaction else 'KNOWN_NOT_COMMITTED'
            self.settle_metadata()
            if self.memory_outcome=='UNKNOWN':raise SeedFlowPending(self) from None
            raise SeedFlowStop('ORIGINAL_SQL_REFUSED_NO_INSERT_REPLAY') from None
        except Exception:
            # An unexpected adapter failure is never interpreted as rollback.
            self.memory_outcome='UNKNOWN';self.settle_metadata()
            raise SeedFlowPending(self) from None
        if result!=dict(status='PRIVATE_ADMIN_COMMITTED',mutations=1,credentialGeneration=0):
            matched=dict(status='ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY',mutations=0,credentialGeneration=0)
            self.memory_outcome='KNOWN_NOT_COMMITTED' if result==matched else 'UNKNOWN'
            self.settle_metadata()
            if self.memory_outcome=='UNKNOWN':raise SeedFlowPending(self)
            raise SeedFlowStop('EXISTING_RECORD_NOT_PROOF_OF_ORIGINAL_SQL_COMMIT')
        self.memory_outcome='KNOWN_COMMITTED';self.settle_metadata()
        self.owner._verify_connection(self.connection);self.owner._capture_files(allow_new=True)
        self.post_verified=True
        return dict(status='ORIGINAL_PRIVATE_SQL_COMMITTED_REQUIRES_READBACK',mutations=1,
            credentialGeneration=0,readbackVerified=False,serviceStarted=False)

    def reconcile(self):
        self.owner._assert_owner();need(not self.closed and self.started and self.memory_outcome is not None)
        self.settle_metadata();self.owner._guard()
        if self.connection.in_transaction:raise SeedFlowPending(self)
        state=self.owner._read_only_observation()
        if state=='ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY':outcome='KNOWN_COMMITTED'
        elif state=='EMPTY_FRESH_USERS_READ_ONLY':outcome='KNOWN_NOT_COMMITTED'
        else:raise SeedFlowStop('ORIGINAL_SQL_READBACK_REFUSED')
        need(self.memory_outcome=='UNKNOWN' or self.memory_outcome==outcome,'CONTRADICTORY_SQL_READBACK_REFUSED')
        files=self.owner._capture_files(allow_new=True)
        try:self.owner._record('database.reconciliation.json',row(self.owner.journal,'reconciliation',self.binding,files,outcome=outcome))
        except Exception:raise SeedFlowPending(self) from None
        self.reconciled_outcome=outcome
        self.post_verified=outcome=='KNOWN_COMMITTED'
        return dict(status='ORIGINAL_SQL_RECONCILED_'+outcome,writeAuthority=False,
            mutations=0,credentialGeneration=0,serviceStarted=False)

    def close(self):
        if self.closed:return
        self.owner._assert_owner()
        if self.connection.in_transaction:raise SeedFlowPending(self)
        if self.started and (not self.result_recorded or self.memory_outcome is None
                or (self.memory_outcome=='UNKNOWN' and self.reconciled_outcome is None)):
            raise SeedFlowPending(self)
        self.connection.close();self.closed=True


class SeedFlow:
    def __init__(self,initializer,projection,*,including_owner_admission=False):
        need(type(including_owner_admission) is bool and including_owner_admission,'INCLUDING_OWNER_ADMISSION_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.owner_pid=os.getpid();self.initializer=initializer;self.flow=initializer.flow;self.journal=initializer.journal
        self.core=load('private_admin_sqlite');self.custody=load('private_admin_database_custody')
        self.projection=projection;self._protocol=projection.for_private_sqlite()
        self.core.validate_protocol(self._protocol,self.journal.operation_sha)
        self.closed=False;self.open_attempted=False;self.pending_connection=None;self.original=None
        self.files=None;self.holder=None;self.owner_reference=None;self.connection_sha=None;self.close_files=None
        try:
            self._guard();self.holder=initializer.database_custody()
            self.files=self._capture_files(allow_new=False)
        except Exception:
            if self.holder is not None:self.holder.close()
            raise

    def __repr__(self):return '<private SQL owner; private values withheld>'
    def __reduce__(self):raise TypeError('PRIVATE_SQL_OWNER_IS_LIVE_ONLY')

    def _assert_owner(self):
        need(not self.closed and os.getpid()==self.owner_pid,'ORIGINAL_SQL_OWNER_PROCESS_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')

    def _guard(self):
        self._assert_owner();self.initializer._guard()
        original=self.initializer.original
        need(original is not None and original.settled and original.exit_recorded and original.wait_accepted
             and original.child.returncode==0,'ORIGINAL_ACCEPTED_INITIALIZER_REQUIRED')
        need(any(h.projection is self.projection and h.settled is True and h.child.returncode==0 for h in self.flow.handles),
             'ORIGINAL_COLLECTED_PRIVATE_PROJECTION_REQUIRED')

    def _record(self,name,value):
        if self.journal.private.exists(name):need(self.journal.read(name)==value,'IMMUTABLE_ORIGINAL_SQL_RECEIPT_MISMATCH')
        else:self.journal.write(name,value)

    def _reject_external_users(self,files):
        targets={(r['device'],r['inode']) for r in files.values()};pids=0;descriptors=0
        for entry in Path('/proc').iterdir():
            if not entry.name.isdecimal() or int(entry.name)==self.owner_pid:continue
            pids+=1;need(pids<=8192,'DATABASE_PROCESS_CENSUS_BOUND')
            try:
                with os.scandir(entry/'fd') as entries:
                    for fd in entries:
                        descriptors+=1;need(descriptors<=65536,'DATABASE_DESCRIPTOR_CENSUS_BOUND')
                        try:value=fd.stat(follow_symlinks=True)
                        except (FileNotFoundError,ProcessLookupError):continue
                        need((value.st_dev,value.st_ino) not in targets,'DATABASE_FILE_USED_BY_ANOTHER_PROCESS')
            except (FileNotFoundError,ProcessLookupError):continue
            except OSError:raise SeedFlowStop('DATABASE_OTHER_PROCESS_METADATA_UNAVAILABLE') from None

    def _capture_files(self,*,allow_new,allow_removed=False):
        self._guard();self.initializer._directory_binding(empty=False)
        h=self.holder;h._check_ancestors()
        value=os.fstat(h.directory_fd);self.custody.private_directory(value)
        self.custody.same_identity(value,h.expected_directory)
        main_fd=h.files['x-ui.db'][0];value=os.fstat(main_fd)
        self.custody.private_file(value,main=True);self.custody.same_identity(value,h.expected_database)
        names=self.custody.layout(os.listdir(h.directory_fd));files={}
        for name in sorted(names):
            value=os.stat(name,dir_fd=h.directory_fd,follow_symlinks=False)
            files[name]=self.custody.private_file(value,main=name=='x-ui.db')
        need(files['x-ui.db']==h.expected_database,'ORIGINAL_SQL_DATABASE_INODE_REQUIRED')
        if self.files is not None:
            previous=set(self.files);current=set(files)
            need(not (current-previous) or (allow_new and current-previous<={'x-ui.db-wal','x-ui.db-shm'}),
                 'UNACCOUNTED_SQL_SIDECAR_CREATION')
            need(not (previous-current) or (allow_removed and previous-current<={'x-ui.db-wal','x-ui.db-shm'}),
                 'UNACCOUNTED_SQL_SIDECAR_REMOVAL')
            for name in previous&current:need(self.files[name]==files[name],'SQL_SIDECAR_INODE_REPLACED')
        self._reject_external_users(files);self.files=files
        return {name:dict(reference) for name,reference in files.items()}

    def _verify_connection(self,connection):
        need(connection is self.pending_connection,'ORIGINAL_SQL_CONNECTION_OBJECT_REQUIRED')
        path=str(self.holder.parent/'x-ui.db')
        self.custody.database_list(connection.execute('PRAGMA database_list').fetchall(),path)
        need(connection.execute('PRAGMA main.journal_mode').fetchone()==('wal',),'OWNED_WAL_DATABASE_REQUIRED')
        need(connection.execute('PRAGMA main.synchronous').fetchone()==(2,),'OWNED_FULL_SYNCHRONOUS_REQUIRED')

    def _prepare_transaction(self,connection):
        self._verify_connection(connection);need(not connection.in_transaction,'ORIGINAL_CONNECTION_ALREADY_IN_TRANSACTION')
        self._capture_files(allow_new=True)
        need(self.core.observe(connection,self._protocol)=='EMPTY_FRESH_USERS_READ_ONLY','FRESH_INITIAL_USER_TABLE_REQUIRED')

    def open_original(self):
        self._guard();need(not self.open_attempted and self.original is None,'NO_SECOND_SQL_WRITE_CONNECTION')
        need(not self.journal._original_receipts('database'),'ORIGINAL_SQL_INTENT_EXISTS_NO_WRITE_REPLAY')
        self.holder.check()
        self.owner_reference=self.journal.base.process_ref(self.owner_pid)
        load('private_admin_journal').reference(self.owner_reference)
        need(self.owner_reference['pid']==self.owner_pid,'ORIGINAL_SQL_OWNER_REFERENCE_MISMATCH')
        self.connection_sha=hashlib.sha256(os.urandom(32)).hexdigest()
        self.journal.write('database.intent.json',dict(schema=1,kind='INTENT',action='DATABASE_SEED',
            operationSha256=self.journal.operation_sha,sourceSha256=self.journal.source_sha))
        self.open_attempted=True
        self.pending_connection=sqlite3.connect(self.custody.existing_uri(str(self.holder.parent/'x-ui.db'),writable=True),
            uri=True,isolation_level=None,timeout=10)
        return self.resume_original_connection()

    def resume_original_connection(self):
        self._guard();need(self.open_attempted and self.pending_connection is not None,'ORIGINAL_SQL_CONNECTION_NOT_RETAINED')
        if self.original is not None:
            try:self._record('database.connection.json',self.original.binding)
            except Exception:raise SeedFlowPending(self.original) from None
            return self.original
        connection=self.pending_connection
        connection.set_authorizer(no_attachments)
        connection.execute('PRAGMA synchronous=FULL');connection.execute('PRAGMA trusted_schema=OFF')
        self._verify_connection(connection);self.core.verify_schema(connection)
        files=self._capture_files(allow_new=True)
        binding=row(self.journal,'connection',dict(ownerProcess=self.owner_reference,connectionSha256=self.connection_sha,
            directory=self.holder.expected_directory,database=self.holder.expected_database),files)
        self.original=OriginalSeedTransaction(self,connection,binding)
        try:self._record('database.connection.json',binding)
        except Exception:raise SeedFlowPending(self.original) from None
        return self.original

    def _read_only_observation(self):
        self._capture_files(allow_new=True)
        connection=sqlite3.connect(self.custody.existing_uri(str(self.holder.parent/'x-ui.db')),
            uri=True,isolation_level=None,timeout=10)
        try:
            connection.set_authorizer(no_attachments);connection.execute('PRAGMA query_only=ON')
            self.custody.database_list(connection.execute('PRAGMA database_list').fetchall(),str(self.holder.parent/'x-ui.db'))
            value=self.core.observe(connection,self._protocol)
        finally:connection.close()
        self._capture_files(allow_new=True)
        return value

    def close(self):
        if self.closed:return self.close_result
        self._assert_owner()
        if self.close_files is None:
            if self.original is not None:self.original.close()
            elif self.pending_connection is not None:
                if self.pending_connection.in_transaction:raise SeedFlowPending(self)
                self.pending_connection.close()
            self.close_files=self._capture_files(allow_new=False,allow_removed=True)
        self.holder.close();self.closed=True
        self.close_result=dict(status='ORIGINAL_SQL_CONNECTION_AND_OWN_CUSTODY_CLOSED',files=self.close_files,
            writeAuthority=False,externalWriterExclusionProven=False)
        return self.close_result
