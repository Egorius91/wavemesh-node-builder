"""Metadata-only original-owner absence observation. No CLI, kill or SQL.

Portable tests cover parsing/decision rules only. The native entry point refuses
without an including admission and Linux/root; no native acceptance is implied.
"""
import importlib.util
import os
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('owner_absence_journal',HERE/'private_admin_journal.py')
j=importlib.util.module_from_spec(spec);spec.loader.exec_module(j)


class OwnerAbsenceStop(RuntimeError):pass


def need(condition,reason):
    if not condition:raise OwnerAbsenceStop(reason)


def parse_stat(raw,pid,boot):
    """Discard comm and all fields except public PID/state/startTicks."""
    need(type(raw) is bytes and 0<len(raw)<=8192,'PROCESS_STAT_BOUNDS')
    left=raw.find(b'(');right=raw.rfind(b')')
    need(left>0 and right>left and raw[:left].strip()==str(pid).encode('ascii'),'PROCESS_STAT_PID')
    fields=raw[right+1:].split()
    need(len(fields)>=20 and re.fullmatch(rb'[A-Za-z]',fields[0]) is not None,'PROCESS_STAT_FIELDS')
    ticks=fields[19]
    need(re.fullmatch(rb'[0-9]{1,20}',ticks) is not None,'PROCESS_START_TICKS')
    value=dict(pid=pid,bootId=boot,startTicks=int(ticks))
    try:j.reference(value)
    except j.JournalStop:raise OwnerAbsenceStop('PROCESS_REFERENCE_REFUSED') from None
    return value,fields[0].decode('ascii')


def _read_fixed(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        value=os.read(fd,limit+1);need(len(value)<=limit,'PROCESS_METADATA_BOUNDS')
        return value
    finally:os.close(fd)


def _boot():
    raw=_read_fixed('/proc/sys/kernel/random/boot_id',64)
    need(re.fullmatch(rb'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\n?',raw) is not None,'BOOT_ID_REFUSED')
    return raw.strip().decode('ascii')


def _process(pid,boot):
    return parse_stat(_read_fixed('/proc/'+str(pid)+'/stat',8192),pid,boot)


def _sample(original,observer_pid,read_boot,read_process):
    """Pure control flow with explicit readers for portable negative tests."""
    try:original=dict(j.reference(original))
    except j.JournalStop:raise OwnerAbsenceStop('ORIGINAL_PROCESS_REFERENCE_REFUSED') from None
    boot=read_boot();observer,state=read_process(observer_pid,boot)
    need(observer['pid']==observer_pid and observer['bootId']==boot and state not in ('Z','X','x'),'CURRENT_OBSERVER_REQUIRED')
    original_sample=None
    if original['bootId']!=boot:proof=dict(kind='PREVIOUS_BOOT')
    else:
        try:original_sample=read_process(original['pid'],boot)
        except (FileNotFoundError,ProcessLookupError):
            need(observer_pid!=original['pid'],'CURRENT_OBSERVER_CANNOT_BE_ABSENT')
            proof=dict(kind='PID_ABSENT_SAME_BOOT')
        else:
            current,state=original_sample
            need(state not in ('Z','X','x'),'ORIGINAL_PID_MUST_BE_ABSENT_OR_REUSED')
            need(current['pid']==original['pid'] and current['bootId']==boot,'TARGET_PROCESS_BINDING')
            need(current['startTicks']>original['startTicks'],'ORIGINAL_OWNER_LIVE_OR_REFERENCE_CONTRADICTORY')
            proof=dict(kind='PID_REUSED_SAME_BOOT',observedProcess=dict(current))
    need(read_boot()==boot,'BOOT_CONTINUITY_REQUIRED')
    observer_again,state=read_process(observer_pid,boot)
    need(observer_again==observer and state not in ('Z','X','x'),'OBSERVER_CONTINUITY_REQUIRED')
    if original['bootId']==boot:
        try:current=read_process(original['pid'],boot)
        except (FileNotFoundError,ProcessLookupError):
            need(proof['kind']=='PID_ABSENT_SAME_BOOT','TARGET_METADATA_CHANGED')
        else:
            need(proof['kind']=='PID_REUSED_SAME_BOOT' and current[0]==original_sample[0]
                 and current[1] not in ('Z','X','x'),'TARGET_METADATA_CHANGED')
    result=dict(observerProcess=dict(observer),ownerAbsence=proof)
    # The receipt parser checks exact public shape; this does not grant writes.
    try:j.recovery_observation(dict(result,ownerProcess=original,observedState='EMPTY_FRESH_USERS_READ_ONLY'))
    except j.JournalStop:raise OwnerAbsenceStop('ABSENCE_EVIDENCE_BINDING_REFUSED') from None
    return result


def observe_original_owner_absence(original,*,including_owner_admission=False):
    need(type(including_owner_admission) is bool and including_owner_admission,'INCLUDING_OWNER_ADMISSION_REQUIRED')
    need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
    try:return _sample(original,os.getpid(),_boot,_process)
    except OwnerAbsenceStop:raise
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        raise OwnerAbsenceStop('PROCESS_METADATA_UNAVAILABLE_OR_INVALID') from None
