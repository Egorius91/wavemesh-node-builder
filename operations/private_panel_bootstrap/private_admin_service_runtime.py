"""Read-only native sampler for one owned installed private panel.

No CLI or systemctl mutation. Fresh including admission and live original
bootstrap objects are mandatory; saved snapshots do not provide that authority.
No credential contents, process argv/env or application logs are read.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('panel_runtime_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
unit=load('private_admin_service_unit')
sockets=load('private_admin_service_sockets')
process=load('private_admin_owner_absence')
admission=load('private_admin_service_admission')
database_custody=load('private_admin_database_custody')


class RuntimeStop(RuntimeError):pass
def need(condition,reason='PRIVATE_PANEL_RUNTIME_REFUSED'):
    if not condition:raise RuntimeStop(reason)
def identity(value):return value.st_dev,value.st_ino


def read_bounded(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        parts=[];count=0
        while True:
            value=os.read(fd,min(65536,limit+1-count))
            if not value:break
            count+=len(value);need(count<=limit,'PUBLIC_KERNEL_METADATA_BOUNDS');parts.append(value)
        return b''.join(parts)
    finally:os.close(fd)


def unit_snapshot():
    value=subprocess.run(['/usr/bin/systemctl','show',unit.UNIT,'--no-pager','--property='+','.join(unit.PROPERTIES)],
        capture_output=True,timeout=10,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    need(value.returncode==0 and value.stderr==b'' and len(value.stdout)<=16384,'INSTALLED_UNIT_QUERY_REFUSED')
    return unit.parse_show(value.stdout)


def socket_links(pid):
    result=[];count=0
    with os.scandir('/proc/'+str(pid)+'/fd') as entries:
        for entry in entries:
            count+=1;need(count<=65536,'PANEL_DESCRIPTOR_CENSUS_BOUNDS')
            need(entry.name.isdecimal(),'PANEL_DESCRIPTOR_NAME')
            try:link=os.readlink(entry.path)
            except (FileNotFoundError,ProcessLookupError):continue
            need(len(link)<=4096,'PANEL_DESCRIPTOR_LINK_BOUNDS')
            if link.startswith('socket:'):result.append(link)
    return result


def pinned_process(pid):
    boot=process._boot();reference,state=process._process(pid,boot)
    need(state not in ('Z','X','x'),'LIVE_PANEL_PROCESS_REQUIRED')
    path='/proc/'+str(pid)+'/exe'
    need(os.readlink(path)==unit.PANEL,'EXACT_INSTALLED_PANEL_EXECUTABLE_REQUIRED')
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid==before.st_gid==0 and before.st_nlink==1
             and not before.st_mode&0o022 and before.st_mode&0o100 and 4096<=before.st_size<=512*1024*1024,
             'OWNED_PINNED_PANEL_EXECUTABLE_REQUIRED')
        h=hashlib.sha256()
        count=0
        while True:
            block=os.read(fd,1024*1024)
            if not block:break
            count+=len(block);need(count<=before.st_size,'PANEL_EXECUTABLE_READ_BOUND');h.update(block)
        after=os.fstat(fd)
        need((identity(before),before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (identity(after),after.st_size,after.st_mtime_ns,after.st_ctime_ns),'PANEL_EXECUTABLE_CHANGED')
        need(h.hexdigest()==unit.PANEL_SHA,'PINNED_PANEL_EXECUTABLE_DIGEST_REQUIRED')
        need(count==before.st_size,'COMPLETE_PANEL_EXECUTABLE_REQUIRED')
    finally:os.close(fd)
    again,state=process._process(pid,boot)
    need(again==reference and state not in ('Z','X','x') and process._boot()==boot,'PANEL_PROCESS_CONTINUITY_REQUIRED')
    return reference


class NativeServiceRuntime:
    def __init__(self,accepted_settings,*,including_owner_admission=False):
        need(type(including_owner_admission) is bool and including_owner_admission,'INCLUDING_OWNER_ADMISSION_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.owner_pid=os.getpid();self.settings=accepted_settings;self.flow=accepted_settings.flow
        self.journal=self.flow.journal;self.policy=unit.policy_core.validate_policy(accepted_settings.policy,self.journal.operation_sha)
        self.policy_sha=unit.policy_core.policy_sha(self.policy);self.spec=unit.specification(self.journal.mode,self.policy)
        self.expected_unit_sha=unit.unit_sha(self.journal.mode,self.policy);self.closed=False;self.readers=[]
        creators=[h for h in self.flow.handles if not h.reading and h.settled and h.child.poll()==0 and h.projection is not None]
        need(len(creators)==1,'ONE_ORIGINAL_COLLECTED_CREDENTIAL_CREATOR_REQUIRED');self.creator=creators[0]
        self._guard()

    def __repr__(self):return '<native owned-panel sampler; no private contents>'
    def __reduce__(self):raise TypeError('NATIVE_PANEL_RUNTIME_IS_LIVE_ONLY')

    def _guard(self):
        need(not self.closed and os.getpid()==self.owner_pid and sys.platform=='linux' and os.geteuid()==0,'ORIGINAL_NATIVE_RUNTIME_OWNER_REQUIRED')
        settings=self.settings;original=settings.original
        need(settings.owner_pid==self.owner_pid and settings.closed and original is not None and original.closed
             and original.started and original.result_recorded and original.post_verified
             and original.reconciled_outcome=='KNOWN_COMMITTED','CLOSED_ACCEPTED_SETTINGS_REQUIRED')
        need(settings.flow is self.flow and settings.journal is self.journal and not self.flow.closed,'SAME_LIVE_BOOTSTRAP_FLOW_REQUIRED')
        need(self.policy_sha==settings.policy_sha==unit.policy_core.policy_sha(settings.policy),'ORIGINAL_PANEL_POLICY_REQUIRED')
        need(self.journal.observe_original('settings')=='ORIGINAL_SETTINGS_SQL_RECONCILED_KNOWN_COMMITTED_NO_WRITE_AUTHORITY'
             and self.journal.read('settings.intent.json')['policySha256']==self.policy_sha,'DURABLE_SETTINGS_READBACK_REQUIRED')
        need(self.journal.observe_original('database')=='ORIGINAL_SQL_RECONCILED_KNOWN_COMMITTED_NO_WRITE_AUTHORITY'
             and self.journal.observe_original('credential')=='ORIGINAL_POSITIVE_TERMINAL','DURABLE_ORIGINAL_BOOTSTRAP_REQUIRED')
        hostname=socket.gethostname()
        need((self.journal.mode=='synthetic-offline' and hostname=='wm-local-test')
             or (self.journal.mode=='edis-component' and hashlib.sha256(hostname.encode()).hexdigest()==admission.EDIS_HOST_SHA),'FIXED_RUNTIME_HOST_REQUIRED')
        need(hashlib.sha256(read_bounded('/etc/machine-id',256).strip()).hexdigest()==self.journal.machine_sha,'SAME_RUNTIME_MACHINE_REQUIRED')
        need(self.flow.owned_unit_sha==self.expected_unit_sha and admission.owned_unit_hash()==self.expected_unit_sha,'EXACT_OWNED_UNIT_REQUIRED')
        need(str(self.flow.parent)==str(Path(self.spec['logDirectory']).parent)
             and self.flow.parent.resolve()==self.flow.parent,'FIXED_PRIVATE_RUNTIME_PARENT_REQUIRED')
        need(type(self.flow.parent_fd) is int and type(self.flow.lock_fd) is int and self.flow.global_private is not None,'ORIGINAL_COMMON_LOCK_DESCRIPTORS_REQUIRED')
        need(self.flow.parent_fd in self.flow.fds and self.flow.lock_fd in self.flow.fds
             and self.creator.credential_fd in self.flow.fds,'RETAINED_BOOTSTRAP_DESCRIPTORS_REQUIRED')
        self.flow._open_lock(create=False);self.flow._verify_global()
        parent=os.fstat(self.flow.parent_fd);named=self.flow.parent.lstat()
        need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==parent.st_gid==0 and stat.S_IMODE(parent.st_mode)==0o700
             and identity(parent)==identity(named) and not self.flow.parent.is_symlink(),'SAME_PRIVATE_BOOTSTRAP_DIRECTORY_REQUIRED')
        lock=os.fstat(self.flow.lock_fd);named=os.stat('operator.lock',dir_fd=self.flow.parent_fd,follow_symlinks=False)
        need(stat.S_ISREG(lock.st_mode) and lock.st_uid==lock.st_gid==0 and lock.st_nlink==1
             and stat.S_IMODE(lock.st_mode)==0o600 and lock.st_size==0 and identity(lock)==identity(named),'ORIGINAL_LOCK_INODE_REQUIRED')
        import fcntl
        fcntl.flock(self.flow.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(self.creator.settled and self.creator.child.poll()==0,'ORIGINAL_CREDENTIAL_CREATOR_TERMINAL_REQUIRED')
        self.flow._verify_credential(self.creator.credential_fd,nonempty=True)
        self._database_metadata()
        logs=Path(self.spec['logDirectory']);info=logs.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700
             and not logs.is_symlink(),'PRIVATE_PANEL_LOG_DIRECTORY_REQUIRED')

    def _database_metadata(self):
        holder=self.settings.holder;binding=self.settings.original.binding
        parent=Path(self.spec['databaseDirectory'])
        need(str(holder.parent)==str(parent) and parent.resolve()==parent and not parent.is_symlink(),
             'ORIGINAL_SETTINGS_DATABASE_DIRECTORY_REQUIRED')
        need(holder.expected_directory==binding['directory'] and holder.expected_database==binding['database'],
             'ORIGINAL_SETTINGS_DATABASE_BINDING_REQUIRED')
        info=parent.lstat();database_custody.private_directory(info)
        database_custody.same_identity(info,binding['directory'])
        path=parent/'x-ui.db';info=path.lstat();database_custody.private_file(info,main=True)
        database_custody.same_identity(info,binding['database'])

    def stopped(self):
        self._guard();value=unit_snapshot();result=unit.stopped(value)
        census=admission.inspect_stopped_panel(self.journal.machine_sha,mode=self.journal.mode,
                                              expected_owned_unit_sha=self.expected_unit_sha)
        self._guard()
        return dict(result,observedMonotonicNs=time.monotonic_ns(),unitSha256=self.expected_unit_sha,
                    fixedPanelProcessesObserved=census['fixedPanelProcessesObserved'])

    def active(self):
        self._guard();first=unit_snapshot()
        need(first['ActiveState']=='active' and first['SubState']=='running'
             and first['MainPID'].isdecimal() and int(first['MainPID'])>0,'OWNED_PANEL_NOT_RUNNING')
        pid=int(first['MainPID']);reference=pinned_process(pid)
        first_runtime=unit.active(first,reference,self.expected_unit_sha)
        links=socket_links(pid)
        tcp4=read_bounded('/proc/'+str(pid)+'/net/tcp',4*1024*1024)
        tcp6=read_bounded('/proc/'+str(pid)+'/net/tcp6',4*1024*1024)
        listener=sockets.listener(tcp4,tcp6,links,self.policy['webPort'])
        need(listener['inode'] in sockets.owned_inodes(socket_links(pid)),'OWNED_LISTENER_DISAPPEARED')
        again,state=process._process(pid,reference['bootId'])
        need(again==reference and state not in ('Z','X','x') and process._boot()==reference['bootId'],
             'SAME_RUNNING_PANEL_REQUIRED')
        second=unit_snapshot();self._guard()
        need(second==first,'UNIT_CHANGED_DURING_KERNEL_READBACK')
        need(unit.active(second,again,self.expected_unit_sha)==first_runtime,'RUNTIME_CHANGED_DURING_KERNEL_READBACK')
        return dict(status='OWNED_PANEL_RUNTIME_AND_LOOPBACK_METADATA',runtime=first_runtime,listener=listener,
                    observedMonotonicNs=time.monotonic_ns(),writeAuthority=False,serviceMutations=0)

    def open_credential_reader(self,expected_runtime):
        # This opens metadata-checked O_RDONLY; only the separately pinned Go
        # login child may read the bytes, under its including runtime grant.
        current=self.active()
        need(type(expected_runtime) is dict and current['runtime']==expected_runtime.get('runtime')
             and current['listener']==expected_runtime.get('listener'),'FRESH_EXPECTED_RUNTIME_REQUIRED')
        fd=os.open('admin.json',os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=self.flow.parent_fd)
        try:
            self.flow._verify_credential(fd,nonempty=True)
            value=os.fstat(fd);original=os.fstat(self.creator.credential_fd)
            need(identity(value)==identity(original),'ORIGINAL_PRIVATE_CREDENTIAL_INODE_REQUIRED')
        except Exception:
            os.close(fd);raise
        self.readers.append((fd,identity(value)))
        return fd

    def established_peer(self,expected_runtime,challenge):
        self._guard()
        need(type(challenge) is dict and set(challenge)=={'schema','ordinal','serverPort','clientPort'}
             and type(challenge['schema']) is int and challenge['schema']==1
             and type(challenge['ordinal']) is int and 1<=challenge['ordinal']<=3
             and type(challenge['serverPort']) is int and challenge['serverPort']==self.policy['webPort']
             and type(challenge['clientPort']) is int and 1<=challenge['clientPort']<=65535,
             'FIXED_PUBLIC_PEER_CHALLENGE_REQUIRED')
        first=self.active()
        need(type(expected_runtime) is dict and first['runtime']==expected_runtime.get('runtime')
             and first['listener']==expected_runtime.get('listener'),'FRESH_EXPECTED_RUNTIME_REQUIRED')
        pid=first['runtime']['process']['pid'];links=socket_links(pid)
        tcp=read_bounded('/proc/'+str(pid)+'/net/tcp',4*1024*1024)
        peer=sockets.established_peer(tcp,links,challenge['serverPort'],challenge['clientPort'])
        need(peer['inode'] in sockets.owned_inodes(socket_links(pid)),'OWNED_CONNECTED_PEER_DISAPPEARED')
        again=self.active()
        need(again['runtime']==first['runtime'] and again['listener']==first['listener'],
             'PANEL_CHANGED_DURING_PEER_READBACK')
        return dict(peer,ordinal=challenge['ordinal'],runtime=first['runtime'],listenerInode=first['listener']['inode'])

    def release_credential_reader(self,fd):
        need(not self.closed and os.getpid()==self.owner_pid,'ORIGINAL_NATIVE_RUNTIME_OWNER_REQUIRED')
        matches=[entry for entry in self.readers if entry[0]==fd]
        need(len(matches)==1 and identity(os.fstat(fd))==matches[0][1],'ORIGINAL_PRIVATE_READER_DESCRIPTOR_REQUIRED')
        os.close(fd);self.readers.remove(matches[0])

    def close(self):
        if self.closed:return
        need(os.getpid()==self.owner_pid,'ORIGINAL_NATIVE_RUNTIME_OWNER_REQUIRED')
        for fd,_ in list(self.readers):self.release_credential_reader(fd)
        self.closed=True
