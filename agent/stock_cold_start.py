"""One stock-panel cold start observed locally; never prepared execution v3.

External root/operator custody must exclude ALL writers and admit existing
stop/save/start/probe rights and panel notifications. This observer cannot
identify an inotify event's author. Its proof is conditional on that explicit
window premise; it never manufactures a native generation or mutation epoch.
No runtime action happens at import. run_once is for a separately admitted
technical window and leaves UNKNOWN on any uncertain dispatch or observation.
"""
from __future__ import annotations
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import select
import stat
import struct
import sys
import time
from urllib import parse, request

from access_runtime import node_mutation_lock
from runtime_findings import digest, read_json, write_json, private_directory, unique_object
from scoped_auto import need, parse_scope, binding, labels, verify_inventory_policy, verify_policy
from one_access_probes import ScopeProbePanel

LIMIT = 4 << 20
MUTATIONS = 0x2 | 0x4 | 0x8 | 0x100 | 0x200 | 0x40 | 0x80 | 0x400 | 0x800 | 0x2000 | 0x4000 | 0x8000
SCHEMA = "wm-stock-cold-start/1"

class ColdNotReady(ValueError):
    """Confirmed native not-ready; never an uncertain transport response."""


_OPERATIONS = ["stop-core", "save-template", "start-core", "native-probes", "panel-notifications"]
_EXCLUDES = ["unrelated-panel-background-writers", "other-operators", "direct-core-api-writers", "configuration-file-writers"]
_PROTECTIVE = "never-block;mutation-invalidates-proof"


def window_pin(value):
    """Stable before ADOPT; process/source/fence pins are separate bindings."""
    return digest({k: value[k] for k in ("scope_id", "node_id", "access_id", "not_before", "not_after")})


def instant(value):
    need(isinstance(value, str) and value.endswith("Z"), "COLD_WINDOW_TIME")
    result = datetime.fromisoformat(value[:-1] + "+00:00")
    need(result.tzinfo is not None, "COLD_WINDOW_TIME")
    return result


def validate_window(value, scope, now=None):
    fields = {"schema", "scope_id", "node_id", "access_id", "not_before", "not_after", "scope_sha256",
        "panel_birth", "panel_binary_sha256", "core_binary_sha256", "core_path", "config_path",
        "template_sha256", "outbound_test_url_sha256", "expected_effective_sha256", "source_sha256", "operations", "excluded_writers",
        "isolation_reference_sha256", "owner_birth", "existing_rights_reference_sha256", "baseline_core_birth", "expected_input_path", "purpose",
        "command_binding_sha256", "identity_receipt_sha256", "protective_actions"}
    need(isinstance(value, dict) and set(value) == fields and value["schema"] == "wm-stock-window/1", "COLD_WINDOW_SHAPE")
    parse_scope(scope)
    need(value["scope_sha256"] == digest(scope) and value["node_id"] == scope["node_id"]
         and value["access_id"] == scope["access_id"], "COLD_WINDOW_SCOPE")
    need(isinstance(value["scope_id"], str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value["scope_id"]), "COLD_WINDOW_ID")
    now = datetime.now(timezone.utc) if now is None else now
    need(instant(value["not_before"]) <= now < instant(value["not_after"]), "COLD_WINDOW_EXPIRED")
    need(0 < (instant(value["not_after"])-instant(value["not_before"])).total_seconds() <= 3600, "COLD_WINDOW_LIMIT")
    need(value["operations"] == _OPERATIONS and value["excluded_writers"] == _EXCLUDES
         and value["protective_actions"] == _PROTECTIVE, "COLD_WINDOW_BOUNDARY")
    need(value["purpose"] in {"inventory", "identity"},"COLD_WINDOW_PURPOSE")
    for key in ("command_binding_sha256", "identity_receipt_sha256", "panel_binary_sha256", "core_binary_sha256", "template_sha256", "outbound_test_url_sha256", "expected_effective_sha256",
                "source_sha256", "isolation_reference_sha256", "existing_rights_reference_sha256"):
        need(isinstance(value[key], str) and re.fullmatch(r"[a-f0-9]{64}", value[key]), "COLD_WINDOW_PIN")
    for key in ("core_path", "config_path", "expected_input_path"):
        need(isinstance(value[key],str) and "\x00" not in value[key] and not value[key].startswith("//"),"COLD_WINDOW_PATH")
        path = PurePosixPath(value[key])
        need(path.is_absolute() and ".." not in path.parts, "COLD_WINDOW_PATH")
    for key in ("panel_birth", "owner_birth", "baseline_core_birth"):
        birth = value[key]
        need(isinstance(birth, dict) and set(birth) == {"boot_id", "pid", "start_ticks"}
             and type(birth["pid"]) is int and birth["pid"] > 0 and isinstance(birth["boot_id"], str)
             and re.fullmatch(r"[a-f0-9-]{36}", birth["boot_id"])
             and isinstance(birth["start_ticks"], str) and re.fullmatch(r"[1-9][0-9]*", birth["start_ticks"]), "COLD_WINDOW_BIRTH")
    return value


def _hash_fd(fd, max_size=128 << 20):
    os.lseek(fd, 0, os.SEEK_SET)
    total, h = 0, hashlib.sha256()
    while True:
        raw = os.read(fd, 131072)
        if not raw: return h.hexdigest()
        total += len(raw)
        need(total <= max_size, "COLD_FILE_LIMIT")
        h.update(raw)


def _read_small(path, limit):
    with open(path, "rb") as stream:
        raw = stream.read(limit+1)
    need(len(raw) <= limit, "COLD_PROC_LIMIT")
    return raw


def birth(pid):
    raw = _read_small(f"/proc/{pid}/stat", 8192).decode()
    fields = raw[raw.rfind(")")+2:].split()
    need(len(fields) >= 20 and fields[0] not in {"Z", "X"}, "COLD_PROCESS_DEAD")
    boot = _read_small("/proc/sys/kernel/random/boot_id", 80).decode().strip()
    return {"boot_id": boot, "pid": pid, "start_ticks": fields[19]}, int(fields[1])


def process(pid, expected_birth, expected_sha, argv=None, parent=None):
    actual, ppid = birth(pid)
    need(actual == expected_birth and (parent is None or ppid == parent), "COLD_PROCESS_BIRTH")
    uid = next((r.split()[1:] for r in _read_small(f"/proc/{pid}/status", 65536).decode().splitlines() if r.startswith("Uid:")), [])
    need(uid == ["0"]*4, "COLD_PROCESS_OWNER")
    fd = os.open(f"/proc/{pid}/exe", os.O_RDONLY | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
             and _hash_fd(fd) == expected_sha, "COLD_BINARY_PIN")
    finally: os.close(fd)
    if argv is not None:
        raw = _read_small(f"/proc/{pid}/cmdline", 16384)
        need(raw.endswith(bytes([0])) and raw[:-1].split(bytes([0])) == [v.encode() for v in argv], "COLD_PROCESS_ARGV")
    need(birth(pid)[0] == actual, "COLD_PROCESS_CHANGED")
    return actual


def assert_scoped_delta(before, after, config, scope):
    """No expected input may alter an inbound/client, another route or source."""
    from copy import deepcopy
    from scoped_auto import labels, binding
    _,selectors=binding(config,scope)
    tag,balance=labels(scope)
    a,b=deepcopy(before),deepcopy(after)
    for value in (a,b):
        routing=value.get("routing",{})
        routing["rules"]=[r for r in routing.get("rules",[]) if r.get("ruleTag")!=tag]
        routing["balancers"]=[r for r in routing.get("balancers",[]) if r.get("tag")!=balance]
    for selector in selectors:
        old=[o for o in a.get("outbounds",[]) if o.get("tag")==selector]
        new=[o for o in b.get("outbounds",[]) if o.get("tag")==selector]
        need(len(new)==1 and (not old or old==new),"COLD_EXISTING_OUTBOUND_CHANGED")
        a["outbounds"]=[o for o in a.get("outbounds",[]) if o.get("tag")!=selector]
        b["outbounds"]=[o for o in b.get("outbounds",[]) if o.get("tag")!=selector]
    old_obs=a.pop("observatory",None);new_obs=b.pop("observatory",None)
    need(isinstance(new_obs,dict) and set(selectors).issubset(new_obs.get("subjectSelector",[])),"COLD_OBSERVER_REQUIRED")
    if old_obs is not None:
        old_selectors=old_obs.pop("subjectSelector",[])
        new_selectors=new_obs.pop("subjectSelector",[])
        need(old_obs==new_obs and set(new_selectors)-set(old_selectors)<=set(selectors)
             and set(old_selectors)<=set(new_selectors),"COLD_OTHER_OBSERVER_CHANGED")
    need(a==b,"COLD_OTHER_CONFIG_CHANGED")


class RenameLedger:
    """Kernel directory mutations, NOT author attribution or a native epoch."""
    def __init__(self, target):
        self.target, self.temp, self.cookie, self.renames, self.closed = target, None, None, 0, False
        self.events = []
    def accept(self, mask, cookie, name):
        need(len(self.events) < 4096 and not mask & (0x4000|0x8000|0x2000|0x400|0x800), "COLD_WATCH_GAP")
        self.events.append([mask, cookie, hashlib.sha256(name.encode()).hexdigest()])
        if name == self.target:
            need(mask == 0x80 and self.temp is not None and cookie == self.cookie and self.renames == 0 and self.closed,
                 "COLD_TARGET_MUTATION")
            self.renames = 1
            return
        need(self.renames == 0 and re.fullmatch(r"\.config-[A-Za-z0-9]+\.tmp", name), "COLD_FOREIGN_MUTATION")
        if self.temp is None:
            need(mask == 0x100, "COLD_TEMP_CREATE")
            self.temp = name
        need(name == self.temp, "COLD_SECOND_WRITER")
        if mask == 0x8:
            need(not self.closed, "COLD_TEMP_REOPENED")
            self.closed = True
        elif mask == 0x40:
            need(self.closed and self.cookie is None and cookie != 0, "COLD_RENAME_COOKIE")
            self.cookie = cookie
        else:
            need(mask in {0x100,0x2,0x4} and not self.closed, "COLD_TEMP_MUTATION")


class StockPanel(ScopeProbePanel):
    def fixed(self, method, suffix, values=None, *, scoped_deadline=None):
        if scoped_deadline is not None:
            from scoped_io import AbsoluteHttpBackend
            from scoped_deadline import DeadlineStop
            if not isinstance(self.scoped_backend,AbsoluteHttpBackend):
                scoped_deadline.mark_unknown()
                raise DeadlineStop("DEADLINE_ABSOLUTE_PROBE_BACKEND_REQUIRED")
            self.scoped_backend.require_bound(self.base,scoped_deadline,"loopback-panel")
        allowed = {("GET", "/server/status"), ("POST", "/server/stopXrayService"),
                   ("POST", "/server/restartXrayService"), ("POST", "/xray/update"),
                   ("POST", "/xray/balancerStatus")}
        need((method,suffix) in allowed, "COLD_PANEL_OPERATION")
        body = None if values is None else parse.urlencode(values).encode()
        need(body is None or len(body) <= LIMIT, "COLD_PANEL_LIMIT")
        req = request.Request(self.base+"/panel/api"+suffix, data=body, method=method,
            headers={"Authorization":"Bearer "+self.token, "Content-Type":"application/x-www-form-urlencoded"})
        class NoRedirect(request.HTTPRedirectHandler):
            def redirect_request(self,*_a,**_k): return None
        try:
            timing = {} if scoped_deadline is None else {"scoped_deadline":scoped_deadline,
                "base_url":self.base,"role":"loopback-panel"}
            opener = request.build_opener(NoRedirect).open if scoped_deadline is None else self.scoped_backend.open
            with opener(req,timeout=20,**timing) as response:
                raw=response.read(LIMIT+1)
            if scoped_deadline is not None: need(response.status==200,"COLD_PANEL_STATUS")
            need(len(raw)<=LIMIT,"COLD_PANEL_LIMIT")
            value=json.loads(raw,object_pairs_hook=unique_object,parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()))
            need(isinstance(value,dict) and value.get("success") is True,"COLD_PANEL_REJECTED")
            if scoped_deadline is not None: response.confirm()
            return value.get("obj")
        except BaseException as failure:
            if scoped_deadline is not None:
                scoped_deadline.mark_unknown()
                from scoped_deadline import DeadlineStop
                raise DeadlineStop("DEADLINE_COLD_PANEL_UNKNOWN_NO_REPLAY") from None
            if not isinstance(failure,Exception): raise
            raise ValueError("COLD_PANEL_UNKNOWN") from None
    def status(self, *, scoped_deadline=None):
        try:
            obj=self.fixed("GET","/server/status",**({} if scoped_deadline is None else {"scoped_deadline":scoped_deadline}))
            need(isinstance(obj,dict) and isinstance(obj.get("xray"),dict),"COLD_PANEL_STATUS")
            row=obj["xray"]
            need(row.get("state") in {"running","stop","error"} and isinstance(row.get("errorMsg"),str),"COLD_PANEL_STATUS")
            need(row["errorMsg"]=="" and row["state"]!="error","COLD_PANEL_NOT_CURRENT")
            if row["state"]=="stop":raise ColdNotReady("COLD_PANEL_CACHED_STOP")
            need(isinstance(row.get("version"),str) and row["version"],"COLD_PANEL_VERSION")
            if scoped_deadline is not None: scoped_deadline.check()
            return row["version"]  # never error text, cached status is not PID proof
        except ColdNotReady:
            if scoped_deadline is not None: scoped_deadline.check()
            raise
        except BaseException:
            if scoped_deadline is None: raise
            scoped_deadline.mark_unknown()
            from scoped_deadline import DeadlineStop
            raise DeadlineStop("DEADLINE_PROBE_UNKNOWN_NO_REPLAY") from None

    def balance(self, tag, selectors, *, scoped_deadline=None):
        try:
            obj=self.fixed("POST","/xray/balancerStatus",{"tags":tag},**({} if scoped_deadline is None else {"scoped_deadline":scoped_deadline}))
            need(isinstance(obj,dict) and set(obj)=={tag} and isinstance(obj[tag],dict),"COLD_BALANCER_STATUS")
            row=obj[tag]
            need(row.get("tag")==tag and type(row.get("running")) is bool and "override" in row and type(row["override"]) is str and row["override"]==""
                 and (row.get("selected") is None or isinstance(row.get("selected"),list)),"COLD_BALANCER_SELECTION")
            if row["running"] is False or not row.get("selected"):raise ColdNotReady("COLD_BALANCER_NOT_READY")
            need(len(row["selected"])==len(set(row["selected"])) and set(row["selected"]).issubset(selectors),"COLD_BALANCER_SELECTION")
            if scoped_deadline is not None: scoped_deadline.check()
            return True
        except ColdNotReady:
            if scoped_deadline is not None: scoped_deadline.check()
            raise
        except BaseException:
            if scoped_deadline is None: raise
            scoped_deadline.mark_unknown()
            from scoped_deadline import DeadlineStop
            raise DeadlineStop("DEADLINE_PROBE_UNKNOWN_NO_REPLAY") from None


class StockColdSession:
    """Retained local observation context for ONE controlled stock start."""
    def __init__(self, scope, window_path, journal_root, *, scoped_deadline=None):
        if scoped_deadline is not None:
            from scoped_deadline import ScopedDeadline, DeadlineStop
            if not isinstance(scoped_deadline,ScopedDeadline): raise DeadlineStop("DEADLINE_AUTHORITY_REQUIRED")
            scoped_deadline.check()
            scoped_deadline.assert_scope(scope)
            scoped_deadline.mark_unknown()
            raise DeadlineStop("DEADLINE_COLD_CUSTODY_REQUIRED")
        need(sys.platform.startswith("linux") and os.geteuid()==0,"COLD_NATIVE_OPERATOR_REQUIRED")
        self.scope=parse_scope(scope)
        self.window=validate_window(read_json(Path(window_path)),self.scope)
        need(self.window["source_sha256"]==hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"COLD_SOURCE_PIN")
        need(birth(os.getpid())[0]==self.window["owner_birth"],"COLD_WINDOW_OWNER")
        self.root=Path(journal_root);private_directory(self.root)
        self.journal=self.root/"cold-start.json"
        need(not self.journal.exists(),"COLD_RECONCILIATION_REQUIRED")
        self.phase="NEW";self.fd=None;self.panel_fd=None;self.core_fd=None;self.old_core_fd=None;self.core_birth=None
        self.config=Path(self.window["config_path"]);self.directory=self.config.parent
        need(self.config.name=="config.json" and self.directory==Path(self.window["core_path"]).parent,
             "COLD_STOCK_CONFIG_PATH")
        need(Path(self.window["expected_input_path"]).parent != self.directory and self.root != self.directory,
             "COLD_PRIVATE_PATH_SEPARATION")
        self.candidate=read_json(Path(self.window["expected_input_path"]))
        need(digest(self.candidate)==self.window["expected_effective_sha256"],"COLD_EXPECTED_INPUT_PIN")
        self._directory_key=None;self.expected=None;self.wd=None;self.ledger=RenameLedger(self.config.name)
        self.started=time.monotonic();self.native_verified=False;self.closed=False
        self.native_route_verified=False;self.native_balancer_verified=False
        self._inventory_probe_history=()
        self._inventory_active_probe=None
        self._inventory_parent_budget=None
        self._close_attempts={}

    def begin_inventory_probe(self, *, scoped_deadline, after_result=None):
        # Pure ownership association. Existing current/native scoped guards are
        # still required by the work; this method grants no native authority.
        from inventory_probe_owner import InventoryProbeWork
        return InventoryProbeWork.begin(self,scoped_deadline,after_result)

    def prepare_inventory_reader(self, parent_budget, *, startup_timeout=5):
        from inventory_reader import prepare_inventory_reader
        return prepare_inventory_reader(self,parent_budget,startup_timeout=startup_timeout)

    def _native_observer_access(self):
        reader=getattr(self,"_inventory_reader",None)
        if reader is None:return
        from inventory_reader import PreparedInventoryReader
        from scoped_deadline import DeadlineStop
        if type(reader) is not PreparedInventoryReader:
            raise DeadlineStop("INVENTORY_NATIVE_OBSERVER_OWNER_UNKNOWN")
        reader.native_access()
    def intent(self,phase):
        self.phase=phase
        record={"schema":SCHEMA,"scope_sha256":digest(self.scope),"window_sha256":window_pin(self.window),
            "window_manifest_sha256":digest(self.window),"phase":phase,"observation_sha256":digest(self.ledger.events)}
        if phase=="UNKNOWN" and hasattr(self,"first_failure"):
            record["first_failure"]=self.first_failure
        write_json(self.journal,record)
    def _time(self):
        self._native_observer_access()
        need(not getattr(self,"_retired_for_runtime",False),"COLD_CUSTODY_RETAINED")
        validate_window(self.window,self.scope)
        # A retained observer cannot become a new owner's proof after fork or
        # handoff. Cleanup remains independent; only positive proof is gated.
        try:owner,_raw=birth(os.getpid())
        except Exception:
            need(False,"COLD_WINDOW_OWNER")
        need(owner==self.window["owner_birth"],"COLD_WINDOW_OWNER")
        validate_window(self.window,self.scope)
    def _panel(self):
        self._native_observer_access()
        row=self.window["panel_birth"]
        process(row["pid"],row,self.window["panel_binary_sha256"])
        need(not select.select([self.panel_fd],[],[],0)[0],"COLD_PANEL_EXITED")
    def _path(self):
        self._native_observer_access()
        for path in (self.config,*self.config.parents):
            need(not path.is_symlink(),"COLD_PATH_SYMLINK")
        d=self.directory.stat()
        need(d.st_uid==0 and not d.st_mode&0o022 and stat.S_ISDIR(d.st_mode),"COLD_DIRECTORY_OWNER")
        key=(d.st_dev,d.st_ino)
        need(self._directory_key is None or self._directory_key==key,"COLD_DIRECTORY_CHANGED")
        self._directory_key=key
    def _file(self):
        self._native_observer_access()
        self._path()
        fd=os.open(self.config,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            first=os.fstat(fd)
            need(stat.S_ISREG(first.st_mode) and first.st_uid==0 and stat.S_IMODE(first.st_mode)==0o600
                 and first.st_nlink==1 and first.st_size<=LIMIT,"COLD_CONFIG_CUSTODY")
            chunks=[];total=0
            while True:
                part=os.read(fd,min(131072,LIMIT+1-total))
                if not part:break
                chunks.append(part);total+=len(part)
                need(total<=LIMIT,"COLD_CONFIG_LIMIT")
            raw=b"".join(chunks)
            last=os.fstat(fd);path=self.config.stat()
            fields=lambda m:(m.st_dev,m.st_ino,m.st_mode,m.st_uid,m.st_size,m.st_mtime_ns,m.st_ctime_ns,m.st_nlink)
            need(fields(first)==fields(last)==fields(path) and len(raw)==first.st_size,"COLD_CONFIG_CHANGED")
            value=json.loads(raw,object_pairs_hook=unique_object,parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()))
            need(isinstance(value,dict),"COLD_CONFIG_JSON")
            return value,hashlib.sha256(raw).hexdigest(),fields(first)
        finally:os.close(fd)
    def drain(self):
        self._native_observer_access()
        self._time();self._path();self._panel()
        while True:
            try: raw=os.read(self.fd,65536)
            except BlockingIOError:break
            need(raw,"COLD_WATCH_CLOSED")
            offset=0
            while offset<len(raw):
                need(len(raw)-offset>=16,"COLD_WATCH_FRAME")
                wd,mask,cookie,length=struct.unpack_from("iIII",raw,offset);offset+=16
                need(wd==self.wd or mask&0x4000,"COLD_WATCH_DESCRIPTOR")
                need(length<=len(raw)-offset,"COLD_WATCH_FRAME")
                name=raw[offset:offset+length].rstrip(bytes([0])).decode();offset+=length
                self.ledger.accept(mask,cookie,name)
    def arm(self):
        self._native_observer_access()
        need(not self.journal.exists(),"COLD_RECONCILIATION_REQUIRED")
        self._path()
        row=self.window["panel_birth"]
        process(row["pid"],row,self.window["panel_binary_sha256"])
        self.panel_fd=os.pidfd_open(row["pid"],0)
        libc=ctypes.CDLL(None,use_errno=True)
        libc.inotify_init1.argtypes=[ctypes.c_int];libc.inotify_init1.restype=ctypes.c_int
        libc.inotify_add_watch.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32];libc.inotify_add_watch.restype=ctypes.c_int
        self.fd=libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
        need(self.fd>=0,"COLD_WATCH_INIT")
        self.wd=libc.inotify_add_watch(self.fd,os.fsencode(self.directory),MUTATIONS)
        need(self.wd>=0,"COLD_WATCH_ARM")
        old=self.window["baseline_core_birth"]
        process(old["pid"],old,self.window["core_binary_sha256"],
                [self.window["core_path"],"-c",str(self.config)],row["pid"])
        need(self._matching_children()==[old["pid"]],"COLD_BASELINE_CORE")
        self.old_core_fd=os.pidfd_open(old["pid"],0)
        self.baseline=self._file()
        self.drain();need(not self.ledger.events,"COLD_BASELINE_CHANGED")
        self.intent("ARMED")
    def check_stopped(self):
        self._native_observer_access()
        self.drain()
        need(self.old_core_fd is not None and select.select([self.old_core_fd],[],[],0)[0]
             and not self._matching_children(),"COLD_CORE_STILL_RUNNING")
    def _matching_children(self):
        self._native_observer_access()
        panel=self.window["panel_birth"]["pid"]
        def children():
            task=Path(f"/proc/{panel}/task")
            tids=sorted(int(p.name) for p in task.iterdir() if p.name.isdigit())
            need(tids and len(tids)<=4096,"COLD_TASK_LIMIT")
            result=set()
            for tid in tids:
                try:raw=_read_small(f"/proc/{panel}/task/{tid}/children",65536).decode()
                except FileNotFoundError:raise ValueError("COLD_TASK_RACE") from None
                result.update(int(v) for v in raw.split())
            need(tids==sorted(int(p.name) for p in task.iterdir() if p.name.isdigit()),"COLD_TASK_RACE")
            return result
        before=children();found=[]
        for pid in sorted(before):
            try:argv=_read_small(f"/proc/{pid}/cmdline",16384)
            except FileNotFoundError:continue
            expected=[self.window["core_path"].encode(),b"-c",str(self.config).encode()]
            if argv.rstrip(bytes([0])).split(bytes([0]))==expected:
                need(birth(pid)[1]==panel,"COLD_CHILD_PARENT")
                found.append(pid)
        need(before==children(),"COLD_CHILD_RACE")
        return found
    def loaded(self):
        self._native_observer_access()
        self.drain()
        need(self.ledger.renames==1,"COLD_EXPECTED_RENAME_MISSING")
        current=self._file()
        need(digest(current[0])==self.window["expected_effective_sha256"],"COLD_CONFIG_PIN")
        children=self._matching_children();need(len(children)==1,"COLD_CORE_AMBIGUOUS")
        pid=children[0];b=birth(pid)[0]
        need(b!=self.window["baseline_core_birth"],"COLD_NEW_BIRTH_REQUIRED")
        process(pid,b,self.window["core_binary_sha256"],[self.window["core_path"],"-c",str(self.config)],self.window["panel_birth"]["pid"])
        self.core_fd=os.pidfd_open(pid,0);self.core_birth=b;self.expected=current
        self.drain();need(self._file()==current,"COLD_LOAD_DRIFT")
        self.intent("LOADED_OBSERVED")
        return current[0]
    def retire_for_runtime(self):
        # Pure invalidation, not cleanup, native completion or custody release.
        self._retired_for_runtime=True

    def current(self, *, scoped_deadline=None):
        need(not getattr(self,"_retired_for_runtime",False),"COLD_CUSTODY_RETAINED")
        if scoped_deadline is not None:
            from inventory_current import scoped_current
            return scoped_current(self,scoped_deadline)
        self._native_observer_access()
        need(not self.closed and self.phase in {"LOADED_OBSERVED","NATIVE_VERIFIED","HELD_VERIFIED"} and self.expected is not None,"COLD_NOT_VERIFIED")
        self.drain();need(not select.select([self.core_fd],[],[],0)[0],"COLD_CORE_EXITED")
        process(self.core_birth["pid"],self.core_birth,self.window["core_binary_sha256"],
                [self.window["core_path"],"-c",str(self.config)],self.window["panel_birth"]["pid"])
        need(self._matching_children()==[self.core_birth["pid"]] and self._file()==self.expected,"COLD_CURRENT_DRIFT")
        self._time()
        return self.expected[0]
    def _facts(self,command_binding,identity_sha256,phase):
        self._native_observer_access()
        self.current();need(self.native_verified,"COLD_NATIVE_UNVERIFIED")
        need(digest(command_binding)==self.window["command_binding_sha256"]
             and hasattr(self,"_expected_identity_sha") and identity_sha256==self._expected_identity_sha,
             "COLD_FINAL_BINDING")
        return {"schema":SCHEMA,"purpose":self.window["purpose"],"scope_sha256":digest(self.scope),
            "tenant_id":self.scope["tenant_id"],"node_id":self.scope["node_id"],"access_id":self.scope["access_id"],
            "node_version":self.scope["node_version"],"config_sha256":self.scope["config_sha256"],
            **command_binding,"identity_sha256":identity_sha256,"window_sha256":window_pin(self.window),
            "window_manifest_sha256":digest(self.window),"source_sha256":self.window["source_sha256"],
            "config_raw_sha256":self.expected[1],"effective_sha256":digest(self.expected[0]),
            "panel_birth_sha256":digest(self.window["panel_birth"]),"core_birth_sha256":digest(self.core_birth),
            "observation_sha256":digest(self.ledger.events),"native_route_verified":self.native_route_verified,"native_balancer_verified":self.native_balancer_verified,
            "physical_access_verified":False,"allow_add_b":False,"external_window_released":False,
            "issued_at":datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z"),
            "phase":phase}

    def checkpoint(self,command_binding,identity_sha256):
        self._native_observer_access()
        holder=getattr(self,"_held_inventory",None)
        if holder is not None:holder.before_checkpoint(self)
        receipt=self._facts(command_binding,identity_sha256,"HELD_VERIFIED")
        journal={"schema":SCHEMA,"scope_sha256":digest(self.scope),"window_sha256":window_pin(self.window),
            "window_manifest_sha256":digest(self.window),"phase":"HELD_VERIFIED","facts_sha256":digest(receipt)}
        write_json(self.journal,journal)
        write_json(self.root/"held-journal.json",journal)
        receipt={**receipt,"journal_sha256":digest(journal)}
        write_json(self.root/"held-receipt.json",receipt)
        self.phase="HELD_VERIFIED"
        self.current()
        if holder is not None:holder.after_checkpoint(self,receipt)
        return receipt

    def finish(self,command_binding,identity_sha256):
        self._native_observer_access()
        receipt=self._facts(command_binding,identity_sha256,"CLOSED_VERIFIED")
        self.close()
        self._time()
        receipt["issued_at"]=datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
        journal={"schema":SCHEMA,"scope_sha256":digest(self.scope),"window_sha256":window_pin(self.window),
            "window_manifest_sha256":digest(self.window),"phase":"CLOSED_VERIFIED","facts_sha256":digest(receipt)}
        write_json(self.journal,journal)
        receipt={**receipt,"journal_sha256":digest(journal)}
        write_json(self.root/"receipt.json",receipt)
        self.phase="CLOSED_VERIFIED"
        return receipt
    def wait_native(self, read, seconds=60, *, scoped_deadline=None):
        if scoped_deadline is not None:
            scoped_deadline.check()
            scoped_deadline.mark_unknown()
            from scoped_deadline import DeadlineStop
            raise DeadlineStop("DEADLINE_COLD_CURRENT_REQUIRED")
        # Same held child handle, no new start/save or transport retry. Only a
        # definite native not-ready answer permits another read within budget.
        deadline=min(time.monotonic()+seconds,self.started+3600)
        while True:
            self.current()
            try:return read()
            except ColdNotReady:
                need(time.monotonic()<deadline,"COLD_NATIVE_READY_TIMEOUT")
                if select.select([self.core_fd],[],[],min(0.2,max(0,deadline-time.monotonic())))[0]:
                    raise ValueError("COLD_CORE_EXITED")

    def close(self):
        self._native_observer_access()
        self.closed=True
        attempts=getattr(self,"_close_attempts",None)
        if attempts is None:
            attempts={};self._close_attempts=attempts
        for name in ("fd","core_fd","old_core_fd","panel_fd"):
            fd=getattr(self,name,None)
            if fd is not None:
                # Record the original resource BEFORE dispatch; an interrupted
                # close may already have released/reused that integer. Never
                # issue another close by the old number on an uncertain result.
                if name in attempts:
                    attempts[name]["state"]="UNKNOWN"
                    continue
                record={"fd":fd,"state":"UNKNOWN"};attempts[name]=record
                setattr(self,name,None)
                try:os.close(fd)
                except OSError:pass
                else:record["state"]="CLOSED"
        need(all(record["state"]=="CLOSED" for record in attempts.values()),"COLD_CLOSE_UNKNOWN")


def read_closed_receipt(root):
    """Owner readback only; not a current-process proof or physical A_RETURN."""
    root=Path(root)
    receipt=read_json(root/"receipt.json")
    journal=read_json(root/"cold-start.json")
    need(receipt.get("schema")==SCHEMA and receipt.get("phase")=="CLOSED_VERIFIED"
         and journal.get("schema")==SCHEMA and journal.get("phase")=="CLOSED_VERIFIED"
         and receipt.get("journal_sha256")==digest(journal)
         and journal.get("facts_sha256")==digest({k:v for k,v in receipt.items() if k!="journal_sha256"})
         and receipt.get("scope_sha256")==journal.get("scope_sha256")
         and receipt.get("window_sha256")==journal.get("window_sha256")
         and receipt.get("window_manifest_sha256")==journal.get("window_manifest_sha256"),"COLD_RECEIPT_JOURNAL_MISMATCH")
    return receipt


def read_held_receipt(session):
    """Current HELD proof only through its retained observer, never reattach."""
    need(isinstance(session,StockColdSession) and session.phase=="HELD_VERIFIED","COLD_HELD_SESSION_REQUIRED")
    session.current()
    receipt=read_json(session.root/"held-receipt.json")
    journal=read_json(session.root/"held-journal.json")
    current=read_json(session.journal)
    need(receipt.get("schema")==SCHEMA and receipt.get("phase")=="HELD_VERIFIED"
         and journal==current and journal.get("phase")=="HELD_VERIFIED"
         and digest(journal)==receipt.get("journal_sha256")
         and journal.get("facts_sha256")==digest({k:v for k,v in receipt.items() if k!="journal_sha256"})
         and receipt.get("scope_sha256")==digest(session.scope)
         and receipt.get("window_manifest_sha256")==digest(session.window)
         and receipt.get("core_birth_sha256")==digest(session.core_birth)
         and receipt.get("panel_birth_sha256")==digest(session.window["panel_birth"]),"COLD_HELD_RECEIPT_MISMATCH")
    session.current()
    return receipt


def finish_held(session,command_binding,identity_sha256,after_verified=None, *, scoped_deadline=None):
    if scoped_deadline is not None:
        scoped_deadline.check()
        scoped_deadline.mark_unknown()
        from scoped_deadline import DeadlineStop
        raise DeadlineStop("DEADLINE_COLD_FINALIZATION_REQUIRED")
    session._native_observer_access()
    """Publish late profiles while the SAME A observer is alive, then close.

    No node/command/protective-action lock is held while waiting for B or
    invoking the caller. A guard/safety mutation invalidates current().
    """
    need(isinstance(session,StockColdSession) and session.phase=="HELD_VERIFIED","COLD_HELD_SESSION_REQUIRED")
    try:
        read_held_receipt(session)
        if after_verified is not None:after_verified(session)
        session.current()
        with node_mutation_lock(session.root/".lock"):
            return session.finish(command_binding,identity_sha256)
    except Exception as failure:
        session.first_failure={"phase":getattr(session,"phase","HELD_VERIFIED"),"type":type(failure).__name__[:64]}
        try:session.intent("UNKNOWN")
        except Exception:pass
        try:session.close()
        except Exception:pass
        raise ValueError("COLD_HELD_OUTCOME_UNKNOWN_RECONCILE") from None


def run_once(session, config, template, exact_outbound_test_url, command_binding, identity_receipt,
             state, fence, *, panel_factory=StockPanel, after_verified=None, hold=False, scoped_deadline=None):
    """No hot-update: stop must be kernel-proven before the single save call.

    This is a future-window caller. Existing rights and automatic panel
    notifications must be included in the externally issued admission.
    Caller remains responsible for protecting A and every other client's
    identities/inbounds/routes in the fully generated expected cold config.
    """
    if scoped_deadline is not None:
        scoped_deadline.check()
        scoped_deadline.mark_unknown()
        from scoped_deadline import DeadlineStop
        raise DeadlineStop("DEADLINE_COLD_OWNER_CHAIN_REQUIRED")
    session._native_observer_access()
    need(isinstance(session,StockColdSession),"COLD_SESSION_REQUIRED")
    need(isinstance(exact_outbound_test_url,str) and exact_outbound_test_url,"COLD_EXISTING_TEST_URL_REQUIRED")
    need((session.window["purpose"]=="inventory")==(identity_receipt is None)
         and digest(command_binding)==session.window["command_binding_sha256"]
         and digest(identity_receipt)==session.window["identity_receipt_sha256"],"COLD_PURPOSE_BINDING")
    need(digest(template)==session.window["template_sha256"]
         and hashlib.sha256(exact_outbound_test_url.encode()).hexdigest()==session.window["outbound_test_url_sha256"],
         "COLD_DISPATCH_PLAN_BINDING")
    session._expected_identity_sha=None if identity_receipt is None else identity_receipt["client_identity_sha256"]
    panel=panel_factory(config)
    with node_mutation_lock(session.root/".lock"):
        try:
            session.arm();panel.status()
            assert_scoped_delta(session.baseline[0],session.candidate,config,session.scope)
            if identity_receipt is None:
                need(state is None and fence is None and command_binding=={},"COLD_PREPARATION_BINDING")
                verify_inventory_policy(config,session.candidate,session.scope)
            else:
                verify_policy(config,session.candidate,session.scope,state,fence,identity_receipt)
                need(command_binding=={k:identity_receipt[k] for k in
                     ("command_id","placement_id","generation","desired_version","entitlement_revision","plan_hash")},
                     "COLD_COMMAND_BINDING")
            session.intent("STOP_UNKNOWN");session._time()
            panel.fixed("POST","/server/stopXrayService",{})
            session.check_stopped()
            session.intent("SAVE_UNKNOWN");session._time()
            panel.fixed("POST","/xray/update",{"xraySetting":json.dumps(template,separators=(",",":")),
                                               "outboundTestUrl":exact_outbound_test_url})
            session.check_stopped()
            need(not session.ledger.events,"COLD_SAVE_TOUCHED_RUNTIME")
            session.intent("START_UNKNOWN");session._time()
            panel.fixed("POST","/server/restartXrayService",{})
            effective=session.loaded()
            version=session.wait_native(panel.status);need(version,"COLD_PANEL_VERSION")
            route,selectors=verify_inventory_policy(config,effective,session.scope)
            if identity_receipt is not None:
                verify_policy(config,effective,session.scope,state,fence,identity_receipt)
                session.wait_native(lambda:panel.balance(labels(session.scope)[1],selectors))
                session.native_balancer_verified=True
                result=panel.route(route["entry"]["inbound_tag"],state["panel_email"])
                need(result.get("outboundTag") in selectors,"COLD_ROUTE_DESTINATION")
                session.native_route_verified=True
            else:
                for tag in selectors:
                    outbound=next(o for o in effective["outbounds"] if o.get("tag")==tag)
                    need(panel.outbound(outbound,effective["outbounds"]) is True,"COLD_PREPARATION_PROBE_FAILED")
            session.current();session.native_verified=True;session.intent("NATIVE_VERIFIED")
            if hold:
                need(after_verified is None,"COLD_HELD_CALLBACK_ORDER")
                return session.checkpoint(command_binding,None if identity_receipt is None else identity_receipt["client_identity_sha256"])
            if after_verified is not None:
                after_verified(session)
                session.current()
            return session.finish(command_binding,None if identity_receipt is None else identity_receipt["client_identity_sha256"])
        except Exception as failure:
            # Fixed first phase/type survives cleanup failure; no exception
            # message (which can contain private paths/bodies) enters evidence.
            session.first_failure={"phase":getattr(session,"phase","NEW"),"type":type(failure).__name__[:64]}
            try:session.intent("UNKNOWN")
            except Exception:pass
            try:session.close()
            except Exception:pass
            # Never repeat stop/save/start or claim external window release.
            # Owning caller must retain its failed-process/result receipt too.
            raise ValueError("COLD_OUTCOME_UNKNOWN_RECONCILE") from None
