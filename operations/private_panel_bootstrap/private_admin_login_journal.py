"""Public original-login evidence. No receipt is a login/replay capability."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('login_evidence_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
service=load('private_admin_service_journal');j=service.j
STAGES=('initial','restart')
KINDS=('intent','process','exit','peer-1','approved-1','peer-2','approved-2','peer-3','approved-3','readback')
PUBLIC_PROOF=dict(status='PRIVATE_PANEL_CSRF_LOGIN_EMPTY_INBOUNDS_VERIFIED',requests=3,loginPosts=1,credentialWrites=0)
PUBLIC_STDOUT=(json.dumps(PUBLIC_PROOF,separators=(',',':'))+'\n').encode('ascii')


class LoginJournalStop(RuntimeError):pass
def need(condition,reason='PRIVATE_PANEL_LOGIN_EVIDENCE_REFUSED'):
    if not condition:raise LoginJournalStop(reason)
def sha(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


class LoginJournal:
    def __init__(self,control,worker_sha):
        self.private=control.evidence.private;self.binding=copy.deepcopy(control.evidence.binding)
        self.binding.update(phase='PRIVATE_PANEL_LOGIN',workerSha256=j.digest(worker_sha))

    def name(self,stage,kind):
        need(stage in STAGES and kind in KINDS,'FIXED_LOGIN_RECORD_NAME_REQUIRED')
        return 'panel-login-'+stage+'.'+kind+'.json'
    def exists(self,stage,kind):return self.private.exists(self.name(stage,kind))
    def row(self,stage,kind,**extra):
        value=dict(copy.deepcopy(self.binding),stage=stage,kind=kind,**extra)
        if kind!='intent':value['intentSha256']=sha(self.read(stage,'intent'))
        return value

    def validate(self,stage,kind,value):
        fields={'expectedRuntime'} if kind=='intent' else {'process'} if kind=='process' else {'process','returncode'} if kind=='exit' else \
            {'process','peer'} if kind.startswith('peer-') else {'process','ordinal','bytesWritten'} if kind.startswith('approved-') else {'runtime','proof'}
        if kind!='intent':fields.add('intentSha256')
        need(type(value) is dict and set(value)==set(self.binding)|{'stage','kind'}|fields,'PUBLIC_LOGIN_FIELDS_ONLY')
        need(all(value[k]==v for k,v in self.binding.items()) and value['stage']==stage and value['kind']==kind,'ORIGINAL_LOGIN_BINDING_REQUIRED')
        if kind=='intent':service.running_observation(value['expectedRuntime'],self.binding['unitSha256'])
        else:
            j.digest(value['intentSha256'])
            if kind=='readback':
                service.running_observation(value['runtime'],self.binding['unitSha256'])
                need(value['proof']==PUBLIC_PROOF and all(type(value['proof'][k]) is type(v) for k,v in PUBLIC_PROOF.items()),'FIXED_PUBLIC_HELPER_PROOF_REQUIRED')
            else:
                j.reference(value['process'])
                need(value['process']['bootId']==self.binding['ownerProcess']['bootId']
                     and value['process']['pid']!=self.binding['ownerProcess']['pid'],'SEPARATE_ORIGINAL_LOGIN_CHILD_REQUIRED')
                if kind=='exit':need(type(value['returncode']) is int,'ACTUAL_HELPER_RETURN_CODE_REQUIRED')
                elif kind.startswith('peer-'):
                    p=value['peer'];ordinal=int(kind[-1])
                    need(type(p) is dict and set(p)=={'status','serverPort','clientPort','inode','writeAuthority','ordinal','runtime','listenerInode'}
                         and p['status']=='OWNED_ESTABLISHED_IPV4_LOOPBACK_PEER_METADATA' and p['writeAuthority'] is False
                         and type(p['ordinal']) is int and p['ordinal']==ordinal
                         and type(p['serverPort']) is int and 1024<=p['serverPort']<=65535
                         and type(p['clientPort']) is int and 1<=p['clientPort']<=65535
                         and type(p['inode']) is int and p['inode']>0
                         and type(p['listenerInode']) is int and p['listenerInode']>0,'FIXED_PUBLIC_KERNEL_PEER_FIELDS_REQUIRED')
                    service.runtime(p['runtime'],self.binding['unitSha256'])
                elif kind.startswith('approved-'):
                    need(type(value['ordinal']) is int and value['ordinal']==int(kind[-1])
                         and type(value['bytesWritten']) is int and value['bytesWritten']==1,'ONE_KNOWN_APPROVAL_BYTE_REQUIRED')
        return value

    def read(self,stage,kind):
        value=self.validate(stage,kind,self.private.read(self.name(stage,kind)))
        if kind!='intent':
            need(value['intentSha256']==sha(self.read(stage,'intent')),'ORIGINAL_LOGIN_INTENT_DIGEST_REQUIRED')
            if kind not in ('process','readback'):
                need(value['process']==self.read(stage,'process')['process'],'ORIGINAL_LOGIN_CHILD_REQUIRED')
        return value
    def record(self,stage,kind,value):
        self.validate(stage,kind,value);name=self.name(stage,kind)
        if self.private.exists(name):
            need(self.read(stage,kind)==value,'IMMUTABLE_ORIGINAL_LOGIN_RECORD_MISMATCH');return
        if kind=='intent':need(not any(self.exists(stage,k) for k in KINDS),'NO_ORPHAN_LOGIN_RECORDS')
        else:
            intent=self.read(stage,'intent');need(value['intentSha256']==sha(intent),'ORIGINAL_LOGIN_INTENT_DIGEST_REQUIRED')
            if kind!='process':
                child=self.read(stage,'process')['process']
                if kind!='readback':need(value['process']==child,'ORIGINAL_LOGIN_CHILD_REQUIRED')
            if kind.startswith(('peer-','approved-')):
                need(not self.exists(stage,'exit'),'TERMINAL_LOGIN_CHILD_CANNOT_APPROVE_MORE_PEERS')
            if kind.startswith('peer-'):
                ordinal=int(kind[-1]);p=value['peer'];before=intent['expectedRuntime']
                need(p['runtime']==before['runtime'] and p['listenerInode']==before['listener']['inode']
                     and p['serverPort']==before['listener']['port'],'ORIGINAL_PANEL_PEER_BINDING_REQUIRED')
                if ordinal>1:self.read(stage,'approved-'+str(ordinal-1))
            if kind.startswith('approved-'):self.read(stage,'peer-'+kind[-1])
            if kind=='readback':
                need(self.read(stage,'exit')['returncode']==0 and value['runtime']==intent['expectedRuntime'],'ZERO_ORIGINAL_LOGIN_AND_SAME_RUNTIME_REQUIRED')
                for ordinal in range(1,4):self.read(stage,'approved-'+str(ordinal))
        self.private.write(name,value)
