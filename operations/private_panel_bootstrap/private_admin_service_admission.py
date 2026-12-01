"""Read-only stopped-panel observation; no service mutation or write authority.

A future including operator must hold its actual owner grant and exclusive lock,
verify owned binary/database/package custody, and re-observe before each write.
This module does not authorize creation, initialization, seed, start or adoption.
"""
import hashlib
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

UNIT='x-ui.service'
UNIT_FILE=Path('/etc/systemd/system/x-ui.service')
PROPERTIES=('Id','LoadState','ActiveState','SubState','MainPID','FragmentPath','DropInPaths','NeedDaemonReload')
EDIS_HOST_SHA='7ff038818d1468d0c94ab26af54097e1e965744c0be3af7b31bbf69eed4e043d'


class ServiceAdmissionStop(RuntimeError):pass


def need(condition):
    if not condition:raise ServiceAdmissionStop('PRIVATE_ADMIN_STOPPED_PANEL_ADMISSION_REFUSED')


def digest(value):
    need(type(value) is str and re.fullmatch('[a-f0-9]{64}',value))
    return value


def parse_unit(raw,returncode):
    need(type(raw) is bytes and 0<len(raw)<=8192 and type(returncode) is int and returncode in (0,4))
    try:text=raw.decode('utf-8','strict')
    except UnicodeError:raise ServiceAdmissionStop('PRIVATE_ADMIN_STOPPED_PANEL_ADMISSION_REFUSED') from None
    need('\0' not in text)
    result={}
    for line in text.splitlines():
        need('=' in line)
        key,value=line.split('=',1)
        need(key in PROPERTIES and key not in result)
        result[key]=value
    need(set(result)==set(PROPERTIES) and result['Id']==UNIT)
    need(result['LoadState'] in ('loaded','not-found') and (returncode==0 or result['LoadState']=='not-found'))
    return result


def validate_stopped(row,*,expected_owned_unit_sha=None,observed_owned_unit_sha=None):
    need(type(row) is dict and set(row)==set(PROPERTIES) and row['Id']==UNIT)
    need(row['ActiveState']=='inactive' and row['SubState']=='dead' and row['MainPID']=='0')
    need(row['NeedDaemonReload']=='no' and row['DropInPaths']=='')
    if row['LoadState']=='not-found':
        need(row['FragmentPath']=='' and expected_owned_unit_sha is None and observed_owned_unit_sha is None)
        return 'PANEL_UNIT_ABSENT_READ_ONLY'
    need(row['LoadState']=='loaded' and row['FragmentPath']==str(UNIT_FILE))
    need(digest(expected_owned_unit_sha)==digest(observed_owned_unit_sha))
    return 'OWNED_PANEL_UNIT_STOPPED_READ_ONLY'


def owned_unit_hash():
    fd=os.open(UNIT_FILE,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        value=os.fstat(stream.fileno())
        need(stat.S_ISREG(value.st_mode) and value.st_uid==0 and value.st_gid==0 and value.st_nlink==1
             and value.st_mode&0o022==0 and 0<value.st_size<=32768)
        raw=stream.read(32769);need(len(raw)==value.st_size)
        after=os.fstat(stream.fileno())
        need((value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns,value.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns))
        current=UNIT_FILE.lstat()
        need(stat.S_ISREG(current.st_mode) and (value.st_dev,value.st_ino)==(current.st_dev,current.st_ino))
        return hashlib.sha256(raw).hexdigest()


def inspect_stopped_panel(expected_machine_sha,*,mode,expected_owned_unit_sha=None):
    # No CLI. Non-Linux and foreign-host refusals precede any process or create.
    need(sys.platform=='linux' and os.geteuid()==0)
    digest(expected_machine_sha)
    hostname=socket.gethostname()
    need(mode in ('edis-component','synthetic-offline'))
    need((mode=='edis-component' and hashlib.sha256(hostname.encode()).hexdigest()==EDIS_HOST_SHA)
         or (mode=='synthetic-offline' and hostname=='wm-local-test'))
    need(hashlib.sha256(Path('/etc/machine-id').read_text().strip().encode()).hexdigest()==expected_machine_sha)
    done=subprocess.run(['systemctl','show',UNIT,'--no-pager','--property='+','.join(PROPERTIES)],
        capture_output=True,timeout=10,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    need(len(done.stderr)<=8192)
    row=parse_unit(done.stdout,done.returncode)
    observed=None
    if row['LoadState']=='loaded':
        # Never inspect/adopt a foreign existing unit without its owned pin.
        digest(expected_owned_unit_sha);observed=owned_unit_hash()
    else:
        need(not os.path.lexists(UNIT_FILE) and not os.path.lexists(str(UNIT_FILE)+'.d'))
    state=validate_stopped(row,expected_owned_unit_sha=expected_owned_unit_sha,observed_owned_unit_sha=observed)
    count=0
    for node in Path('/proc').iterdir():
        if not node.name.isdecimal():continue
        count+=1;need(count<=8192)
        try:executable=os.readlink(node/'exe')
        except (FileNotFoundError,ProcessLookupError):continue
        except OSError:raise ServiceAdmissionStop('PRIVATE_ADMIN_STOPPED_PANEL_ADMISSION_REFUSED') from None
        if executable.endswith(' (deleted)'):executable=executable[:-10]
        need(not (executable=='/usr/local/x-ui/x-ui' or executable.startswith('/usr/local/x-ui/bin/')))
    return dict(status=state,observedMonotonicNs=time.monotonic_ns(),machineSha256=expected_machine_sha,
        hostnameSha256=hashlib.sha256(hostname.encode()).hexdigest(),unit=UNIT,ownedUnitSha256=observed,
        fixedPanelProcessesObserved=0,writerIsolationOrFutureStateProven=False,
        serviceMutations=0,writeAuthority=False)
