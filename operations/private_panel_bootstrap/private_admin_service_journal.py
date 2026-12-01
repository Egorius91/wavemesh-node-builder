"""Immutable public service evidence, separate from credential/SQL outcomes.

No saved record authorizes a command. The controller must retain its live owner,
original process handle and common lock. CLI exit and runtime readback are distinct.
"""
import copy
import importlib.util
from pathlib import Path

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('service_evidence_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
j=load('private_admin_journal');unit=load('private_admin_service_unit')
ACTIONS=('start','restart','stop')
KINDS=('intent','process','exit','readback')


class ServiceJournalStop(RuntimeError):pass
def need(condition,reason='PRIVATE_PANEL_SERVICE_EVIDENCE_REFUSED'):
    if not condition:raise ServiceJournalStop(reason)


def runtime(value,unit_sha):
    # This validates a public shape, never samples /proc or grants authority.
    unit.validate_runtime(value)
    need(value['unitSha256']==unit_sha,'ORIGINAL_INSTALLED_UNIT_BINDING_REQUIRED')
    return value


def running_observation(value,unit_sha):
    need(type(value) is dict and set(value)=={'status','runtime','listener'}
         and value['status']=='OWNED_PANEL_RUNNING_READBACK','RUNNING_SERVICE_OBSERVATION_SHAPE')
    runtime(value['runtime'],unit_sha)
    listener=value['listener']
    need(type(listener) is dict and set(listener)=={'status','port','inode','writeAuthority'}
         and listener['status']=='OWNED_IPV4_LOOPBACK_LISTENER_METADATA' and listener['writeAuthority'] is False
         and type(listener['port']) is int and 1024<=listener['port']<=65535
         and type(listener['inode']) is int and listener['inode']>0,'OWNED_LISTENER_OBSERVATION_SHAPE')
    return value


class ServiceJournal:
    def __init__(self,journal,*,owner_process,owner_grant_sha,unit_sha,policy_sha):
        self.journal=journal;self.private=journal.private
        self.binding=dict(schema=1,phase='PRIVATE_PANEL_SERVICE_CONTROL',operationSha256=j.digest(journal.operation_sha),
            sourceSha256=j.digest(journal.source_sha),ownerGrantSha256=j.digest(owner_grant_sha),
            unitSha256=j.digest(unit_sha),policySha256=j.digest(policy_sha),ownerProcess=dict(j.reference(owner_process)))

    def name(self,action,kind):
        need(action in ACTIONS and kind in KINDS,'FIXED_SERVICE_RECORD_NAME_REQUIRED')
        return 'panel-control-'+action+'.'+kind+'.json'

    def row(self,action,kind,**extra):return dict(copy.deepcopy(self.binding),action=action.upper(),kind=kind.upper(),**extra)

    def validate(self,action,kind,value):
        extra={'before'} if kind=='intent' else {'commandProcess'} if kind=='process' else {'commandProcess','returncode'} if kind=='exit' else {'observation'}
        need(type(value) is dict and set(value)==set(self.binding)|{'action','kind'}|extra,'PUBLIC_SERVICE_FIELDS_ONLY')
        need(all(value[k]==v for k,v in self.binding.items()) and value['action']==action.upper()
             and value['kind']==kind.upper(),'SAME_ORIGINAL_SERVICE_BINDING_REQUIRED')
        if kind=='intent':
            need((action=='start')==(value['before'] is None),'START_OR_RUNNING_PRECONDITION_REQUIRED')
            if value['before'] is not None:running_observation(value['before'],self.binding['unitSha256'])
        elif kind in ('process','exit'):
            j.reference(value['commandProcess'])
            need(value['commandProcess']['bootId']==self.binding['ownerProcess']['bootId']
                 and value['commandProcess']['pid']!=self.binding['ownerProcess']['pid'],'SEPARATE_ORIGINAL_CONTROLLER_PROCESS_REQUIRED')
            if kind=='exit':need(type(value['returncode']) is int,'ACTUAL_CONTROLLER_RETURN_CODE_REQUIRED')
        else:
            observation=value['observation']
            if action=='stop':
                need(observation==dict(status='OWNED_PANEL_STOPPED_READBACK',unitSha256=self.binding['unitSha256'],writeAuthority=False),
                     'STOPPED_SERVICE_OBSERVATION_SHAPE')
            else:running_observation(observation,self.binding['unitSha256'])
        return value

    def exists(self,action,kind):return self.private.exists(self.name(action,kind))

    def read(self,action,kind):return self.validate(action,kind,self.private.read(self.name(action,kind)))

    def record(self,action,kind,value):
        self.validate(action,kind,value);name=self.name(action,kind)
        if self.private.exists(name):
            need(self.read(action,kind)==value,'IMMUTABLE_ORIGINAL_SERVICE_RECORD_MISMATCH')
            return
        if kind=='intent':
            need(not any(self.exists(action,k) for k in KINDS),'NO_ORPHAN_SERVICE_RECORDS')
        else:
            intent=self.read(action,'intent')
            if kind=='process':need(not self.exists(action,'exit'),'ORIGINAL_CONTROLLER_ALREADY_TERMINAL')
            if kind=='exit':need(value['commandProcess']==self.read(action,'process')['commandProcess'],'ORIGINAL_CONTROLLER_BINDING_REQUIRED')
            if kind=='readback':
                need(self.read(action,'exit')['returncode']==0,'ZERO_CONTROLLER_EXIT_BEFORE_RUNTIME_READBACK_REQUIRED')
                if action=='restart':unit.restarted(intent['before']['runtime'],value['observation']['runtime'])
                if action in ('start','restart'):
                    # Preserve the configured policy port across both runtimes.
                    if intent['before'] is not None:
                        need(intent['before']['listener']['port']==value['observation']['listener']['port'],'SAME_PANEL_POLICY_PORT_REQUIRED')
        self.private.write(name,value)
