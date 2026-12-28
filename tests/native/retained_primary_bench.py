"""One disposable Linux bench only. Private synthetic inputs, no service installation."""
import ctypes
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import subprocess
import sys
import time
import traceback
import uuid

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE/"agent"), str(HERE/"scripts"/"lib")]
from runtime_findings import digest, encoded, read_json, write_json
from stock_cold_start import birth, window_pin, _OPERATIONS, _EXCLUDES, _PROTECTIVE
from primary_return_owner import RetainedPrimary, ReturnStop, instant
from scope_clock_owner import ClockOwner, ClockTerms, ROLES, NS
from scoped_deadline import DeadlineStop

IP = "127.0.0.1"
EGRESS = "127.0.0.2"
# Keep the measured intervals disjoint even after clock uncertainty. Delay
# traffic at the synthetic link, never change the timestamp of an event.
LATENCY = 0.6
TIMEOUT = 15


def exact(conn, n):
    buf = b""
    while len(buf) < n:
        part = conn.recv(n-len(buf))
        if not part:
            raise RuntimeError("EOF")
        buf += part
    return buf


def listener():
    s = socket.socket()
    s.settimeout(TIMEOUT)
    s.bind((IP, 0))
    s.listen(1)
    return s


def packet_header(identity, port):
    # Minimal VLESS v0, TCP, one fixed IPv4 loopback endpoint. No arbitrary
    # destination is interpreted or forwarded. No Xray or panel emulation.
    return (b"\x00" + uuid.UUID(identity).bytes + b"\x00\x01" +
            struct.pack(">H", port) + b"\x01" + socket.inet_aton(IP))


def role_loop(role, channel):
    # A separate reference process. The epoch and its error bound are lab
    # inputs. CLOCK_MONOTONIC_RAW is not a traceable external UTC source.
    raw = lambda: time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
    origin = time.time_ns() - raw()
    adjust = 0
    server = None
    used = set()
    profile = None
    report = None
    def reply(value):
        channel.sendall(encoded(value))
    reply({"pid":os.getpid(), "role":role})
    while True:
        line = channel.recv(8192)
        if not line:
            return
        op, v = json.loads(line)
        if op == "exit":
            reply("closed")
            if server:
                server.close()
            return
        if op == "read":
            sample = raw()+origin if role == "reference" else time.time_ns()+adjust
            reply([v, sample])
        elif op == "skew" and role == "DB":
            adjust = 6*NS
            reply("injected")
        elif op == "listen" and role in ("A","receiver") and not server:
            server = listener()
            reply(server.getsockname()[1])
        elif op == "pin" and role in ("sender","A") and not profile:
            profile = read_json(HERE/"profile.json")
            reply(digest(profile))
        elif op == "profile" and role == "sender":
            assert read_json(HERE/"profile.json") == profile
            reply(digest(profile))
        elif op == "arm" and role == "receiver":
            assert v["attempt_ref"] not in used and report is None
            used.add(v["attempt_ref"])
            reply("ready")
            while True:
                ready = select.select([server,channel],[],[],TIMEOUT)[0]
                if server in ready:
                    break
                assert channel in ready
                req = channel.recv(8192)
                if not req:
                    return
                kind, ticket = json.loads(req)
                assert kind == "read"
                reply([ticket,time.time_ns()])
            conn, peer = server.accept()
            with conn:
                conn.settimeout(TIMEOUT)
                assert peer[0] == EGRESS and conn.family == socket.AF_INET
                request = exact(conn, 64)
                received = instant()
                assert request[:32].hex() == v["attempt_ref"]
                tag = request[32:].hex()
                time.sleep(LATENCY)
                sent = instant()
                conn.sendall(hashlib.sha256(request).digest())
                report = dict(v, schema="wm-primary-receiver/1", holder="lab-receiver",
                    new_connection=True, request_tag=tag, egress_ref=digest(peer[0]),
                    address_family=4, received_at=received, response_sent_at=sent)
        elif op == "observe" and role == "receiver" and report:
            reply(report)
            report = None
        elif op == "route" and role == "A":
            assert read_json(HERE/"profile.json") == profile
            assert v not in used
            used.add(v)
            reply("ready")
            sock, peer = server.accept()
            with sock:
                sock.settimeout(TIMEOUT)
                assert peer[0] == IP
                wanted = packet_header(profile["identity"],profile["receiver"])
                assert exact(sock,len(wanted)) == wanted
                msg = exact(sock,64)
                assert msg[:32].hex() == v
                with socket.socket() as upstream:
                    upstream.settimeout(TIMEOUT)
                    upstream.bind((EGRESS,0))
                    upstream.connect((IP,profile["receiver"]))
                    time.sleep(LATENCY)
                    upstream.sendall(msg)
                    ack = exact(upstream,32)
                    time.sleep(LATENCY)
                    sock.sendall(b"\x00\x00"+ack)
        elif op == "send" and role == "sender":
            common, tag = v
            assert common["attempt_ref"] not in used
            used.add(common["attempt_ref"])
            assert read_json(HERE/"profile.json") == profile
            request = bytes.fromhex(common["attempt_ref"]+tag)
            with socket.socket() as sock:
                sock.settimeout(TIMEOUT)
                session = instant()
                sock.connect((IP,profile["entry"]))
                sock.sendall(packet_header(profile["identity"],profile["receiver"]))
                time.sleep(LATENCY)
                sent = instant()
                sock.sendall(request)
                response = exact(sock,34)
                got = instant()
                assert response == b"\x00\x00"+hashlib.sha256(request).digest()
            reply(dict(common,schema="wm-primary-sender/1",holder="lab-sender",
                       request_tag=tag, retained_profile=True, new_vless_session=True,
                       entry_node_id=profile["node"],session_started_at=session,
                       request_sent_at=sent,response_received_at=got))
        elif op == "lost" and role == "B":
            # Exclusively reserve a TCP port without listening. Only a
            # confirmed refusal BEFORE bytes permits selecting the retained A.
            with socket.socket() as target, socket.socket() as sender:
                target.bind((IP,0))
                sender.settimeout(2)
                reply(sender.connect_ex(target.getsockname()) == errno.ECONNREFUSED)
        else:
            raise RuntimeError("order")


class Actor:
    def __init__(self, role):
        self.role = role
        self.sock, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        self.sock.settimeout(TIMEOUT)
        with child:
            self.proc = subprocess.Popen([sys.executable,"-I","-B",__file__,role,str(child.fileno())],
                        pass_fds=(child.fileno(),),stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.fd = os.pidfd_open(self.proc.pid)
        self.closed = False
        assert self.response() == {"role":role,"pid":self.proc.pid}
        self.start = birth(self.proc.pid)[0]

    def response(self):
        return json.loads(self.sock.recv(8192))

    def identity(self):
        assert not self.closed and not select.select([self.fd],[],[],0)[0]
        current,parent = birth(self.proc.pid)
        assert parent==os.getpid() and current==self.start
        return [current, self.role, "raw-model" if self.role=="reference" else "realtime", CODE]

    def call(self,op,v=None):
        self.sock.sendall(encoded([op,v]))
        return self.response()

    def sample(self, ticket):
        return self.call("read", ticket)

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.sock.close()
        try:
            assert self.proc.wait(timeout=20)==0
        finally:
            os.close(self.fd)


class PrivateJournal:
    def reserve(self, window, attempt):
        path = HERE/("intent-"+window)
        with path.open("xb") as f:
            f.write(encoded({"attempt":attempt,"phase":"UNKNOWN"}))
            f.flush()
            os.fsync(f.fileno())
        fd = os.open(HERE, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def observed(self,pin):
        write_json(HERE/"observed.json",{"phase":"OBSERVED_ONLY","pin":pin})


class Sender:
    def __init__(self, actors):
        self.sender, self.entry = actors["sender"], actors["A"]

    def identity(self):
        return self.sender.identity()

    def profile_pin(self):
        return self.sender.call("profile")

    def new_session(self,common,tag):
        assert self.entry.call("route",common["attempt_ref"]) == "ready"
        return self.sender.call("send",[common,tag])


class Receiver:
    def __init__(self, actor):
        self.actor = actor

    def identity(self):
        return self.actor.identity()

    def arm(self,common):
        assert self.actor.call("arm",common) == "ready"

    def read_once(self):
        return self.actor.call("observe")

def ms(n):
    return datetime.fromtimestamp(n/1000,timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")


def fixture(actors,profile):
    # Application and A_ENABLE are fixtures, no DB, HTTP, panel or new grant.
    start = time.time_ns()//1_000_000-10_000
    end = start+180_000
    a = dict(schema_version=1, tenant_id="test-tenant", node_id=profile["node"],
             access_id="test-access",route_id="route-a",exit_ids=["lab-a","lab-b"],
             node_version=1,config_sha256=digest(profile),public_name="Isolated A")
    def node(label):
        return dict(nodeId="isolated-"+label,routeId="route-"+label.lower(),
                    exitIds=a["exit_ids"],nodeVersion=1,configSha256=digest(profile),
                    publicName="Isolated "+label,credentialId="test-clock-"+label)
    s = dict(schemaVersion=1,tenantId=a["tenant_id"],accessId=a["access_id"],
             scopeId=str(uuid.uuid4()),primary=node("A"),secondary=node("B"),
             notBefore=ms(start),notAfter=ms(end),periodStartsAt=ms(start-86400000),
             periodExpiresAt=ms(end+86400000))
    terms=dict(right=a["access_id"],expires=s["periodExpiresAt"],quota=1000000,consumed=70)
    write_json(HERE/"right.json",terms)
    pid=birth(os.getpid())[0]
    bind=dict(command_id="test-enabled-A",placement_id="test-original",generation=1,desired_version=1,
              entitlement_revision=1,plan_hash=digest(terms))
    cfg=dict(schema="wm-stock-window/1",scope_id=s["scopeId"],node_id=a["node_id"],
             access_id=a["access_id"],not_before=s["notBefore"],not_after=s["notAfter"],
             scope_sha256=digest(a),panel_birth=pid,owner_birth=pid,
             baseline_core_birth=actors["A"].start,core_path="/fixture/only/core",
             config_path="/fixture/only/config.json",expected_input_path="/fixture/input",
             operations=_OPERATIONS,excluded_writers=_EXCLUDES,protective_actions=_PROTECTIVE,
             existing_rights_reference_sha256=digest(terms),purpose="identity",
             command_binding_sha256=digest(bind))
    for key in ("panel_binary","core_binary","template","outbound_test_url","expected_effective",
                "source","isolation_reference","identity_receipt"):
        cfg[key+"_sha256"]=digest(["FIXTURE",key,CODE])
    return a,cfg,s,bind,terms


class FixturePrimary(RetainedPrimary):
    def _snapshot(self):
        return self._session()


class HeldFixture:
    """Real process handles and inotify, synthetic cold/panel and A_ENABLE."""
    def __init__(self, a, cfg, bind, actors, profile, terms):
        self.entry=actors["A"]
        self.pinned=self.entry.identity()
        self.fd=ctypes.CDLL(None,use_errno=True).inotify_init1(os.O_CLOEXEC|os.O_NONBLOCK)
        assert self.fd>=0
        self.tracked={}
        self.lost=False
        for filename, value in [("profile.json",profile),("right.json",terms)]:
            file=HERE/filename
            self.tracked[file]=(file.stat().st_ino,digest(value))
            wd=ctypes.CDLL(None,use_errno=True).inotify_add_watch(self.fd,os.fsencode(file),0x2|0x4|0x8|0x400|0x800)
            assert wd>=0
        keys=("tenant_id","access_id","node_id","node_version","config_sha256")
        identity=digest({"client_uuid":profile["identity"],"panel_email":"fixture","sub_id":"fixture"})
        # The SaaS parser needs a cold fixture. These two flags model stock
        # routing observations. Never save or publish this as native evidence.
        c=dict(schema="wm-stock-cold-start/1",purpose="identity",scope_sha256=digest(a),
               **{k:a[k] for k in keys},**bind,identity_sha256=identity,
               window_sha256=window_pin(cfg),window_manifest_sha256=digest(cfg),
               source_sha256=cfg["source_sha256"],config_raw_sha256=digest(profile),
               effective_sha256=digest(profile),panel_birth_sha256=digest(cfg["panel_birth"]),
               core_birth_sha256=digest(self.entry.start),observation_sha256=digest(self.pinned),
               native_route_verified=True,native_balancer_verified=True,physical_access_verified=False,
               allow_add_b=False,external_window_released=False,issued_at=instant(),phase="HELD_VERIFIED")
        j={k:c[k] for k in ("schema","scope_sha256","window_sha256","window_manifest_sha256","phase")}
        j["facts_sha256"]=digest(c)
        c["journal_sha256"]=digest(j)
        self.initial=c,j
        write_json(HERE/"held.json",j)
        write_json(HERE/"current.json",j)

    def __call__(self):
        try:
            assert not self.lost and self.entry.identity()==self.pinned
            for file, pin in self.tracked.items():
                assert (file.stat().st_ino,digest(read_json(file)))==pin
            a,b=read_json(HERE/"held.json"),read_json(HERE/"current.json")
            assert a==b==self.initial[1]
            assert not select.select([self.fd],[],[],0)[0] and self.entry.identity()==self.pinned
            return self.initial[0],a,b
        except BaseException:
            self.lost=True
            raise

    def close(self):
        os.close(self.fd)


def check_saas(trust, packet, expected):
    input_doc=dict(trust=trust,packet=packet,expected=expected,now=time.time_ns()//1_000_000)
    p=subprocess.run(["node",str(HERE/"verify.mjs")],input=encoded(input_doc)+b"\n",
                     timeout=25,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
    return json.loads(p.stdout)


def experiment(actors, report):
    report["phase"]="prepare-profile"
    profile=dict(identity=str(uuid.uuid4()),node="isolated-A",
                 receiver=actors["receiver"].call("listen"),entry=actors["A"].call("listen"))
    write_json(HERE/"profile.json",profile)
    for k in ("A","sender"):
        assert actors[k].call("pin")==digest(profile)
    a,cfg,s,bind,terms=fixture(actors,profile)
    sender,receiver=Sender(actors),Receiver(actors["receiver"])
    report["phase"]="original-session"
    first=dict(command_id=bind["command_id"],identity_sha256=digest(profile["identity"]),
               window_sha256=window_pin(cfg),material_sha256=digest(terms),attempt_ref=secrets.token_hex(32))
    receiver.arm(first)
    initial=sender.new_session(first,secrets.token_hex(32))
    assert receiver.read_once()["request_tag"]==initial["request_tag"]
    report["phase"]="clock"
    original={key:digest(p.identity()) for key,p in actors.items()}
    # Freeze the file before the clock pins the full scope. The 231 ms bound
    # is the fixture's 180 ms ceiling + 50 ms drift + 1 ms rounding margin.
    trust=dict(schema="wm-primary-return-trust/1",scope_id=s["scopeId"],scope_sha256=digest(a),
               window_sha256=window_pin(cfg),cold_source_sha256=cfg["source_sha256"],
               sender_holder="lab-sender",receiver_holder="lab-receiver",
               custody_approval_sha256=digest(["synthetic-only",original]),
               expected_egress_ref=digest(EGRESS),address_family=4,clock_error_ms=231)
    raw=encoded(trust)+b"\n"
    s["primaryReturnTrustSha256"]=hashlib.sha256(raw).hexdigest()
    active_until=int(datetime.fromisoformat(cfg["not_after"]).timestamp())*NS + NS
    def custody(facts,pins):
        assert pins==original and facts.existing_rights_reference_sha256==digest(read_json(HERE/"right.json"))
        # Explicit fixture assumptions, NOT independent proof about UTC.
        return ClockTerms(digest([vars(facts),pins]),active_until-300*NS,active_until,
                          5_000_000,2_000_000,100_000,300*NS,50_000_000,180_000_000,
                          cfg["not_after"],cfg["not_after"])
    def clock():
        return ClockOwner(a,cfg,s,custody=custody,reference=actors["reference"],
                          readers={k:actors[k] for k in ROLES})
    guard=clock()
    deadline=guard.issue(minimum_start=5,completion=20,journal=3)
    report["clock_error_ms"]=guard.packet_error_ms
    report["pair_limit_ms"]=round(1000*(deadline.authority.clock_error_seconds+deadline.authority.drift_limit_seconds))
    report["phase"]="hold"
    held=HeldFixture(a,cfg,bind,actors,profile,terms)
    try:
        cold=held()[0]
        assert trust["clock_error_ms"] == guard.packet_error_ms
        keys=("tenant_id","node_id","access_id","node_version","config_sha256")
        expected=dict(scopeId=s["scopeId"],scopeSha256=digest(a),windowSha256=window_pin(cfg),
                      materialSha256=digest(terms),
                      notBefore=round(datetime.fromisoformat(cfg["not_before"]).timestamp()*1000),
                      notAfter=round(datetime.fromisoformat(cfg["not_after"]).timestamp()*1000),
                      completedAt=round(datetime.fromisoformat(cfg["not_before"]).timestamp()*1000)+1000,
                      cold=dict(**{k:a[k] for k in keys},**bind,
                                identity_sha256=digest({"client_uuid":profile["identity"],"panel_email":"fixture","sub_id":"fixture"})))
        owner=FixturePrimary(clock=guard,custody=lambda:(raw,expected,digest(profile)),
                             session=held,sender=sender,receiver=receiver)
        report["phase"]="refusal"
        assert actors["B"].call("lost") is True
        report["B"]="REFUSED_BEFORE_BYTES"
        time.sleep(LATENCY)
        report["phase"]="return"
        receipt=owner.measure(journal=PrivateJournal())
        assert receipt["sender"]["attempt_ref"]!=first["attempt_ref"]
        assert receipt["receiver"]["request_tag"]!=initial["request_tag"]
        assert digest(read_json(HERE/"profile.json"))==digest(profile)
        assert read_json(HERE/"right.json")==terms
        report.update(sessions=2,same_profile=True,terms_kept=True,same_owner=True)
        report["phase"]="packet"
        good=check_saas(trust,receipt,expected)
        assert good["ok"] and len(good["proof"])==64
        refreshed=owner.current()
        assert refreshed["owner_readback"]["observed_at"] >= receipt["owner_readback"]["observed_at"]
        refreshed["owner_readback"]["observed_at"]=receipt["owner_readback"]["observed_at"]
        assert refreshed == receipt
        report.update(contract=True,proof=good["proof"])
        # Negative control: another receiver's tag cannot be spliced in.
        mixed=dict(receipt,receiver=dict(receipt["receiver"],request_tag=initial["request_tag"]))
        assert check_saas(trust,mixed,expected)=={"ok":False}
        report["foreign_tag_rejected"]=True
        report["phase"]="loss-of-trust"
        owner.current()
        report.update(checks=guard.check_count,bound_us=(guard.highest_bound_ns+999)//1000)
        # A fresh pre-admission must not be possible with a clock outside bounds.
        assert actors["DB"].call("skew")=="injected"
        try:
            clock()
        except DeadlineStop as e:
            assert str(e)=="CLOCK_CUSTODY_LOST"
            report["skew_rejected"]=True
        else:
            raise AssertionError("skew")
        actors["reference"].close()
        try:
            deadline.check()
        except DeadlineStop as e:
            assert str(e)=="DEADLINE_AUTHORITY_UNVERIFIED" and deadline.unknown
            report["lost_source_rejected"]=True
        else:
            raise AssertionError("clock")
        try:
            deadline.check()
        except DeadlineStop as e:
            assert str(e)=="DEADLINE_UNKNOWN_NO_REPLAY"
            report["no_replay"]=True
        else:
            raise AssertionError("replay")
        # Independent guard must refuse even with pristine saved journals.
        actors["A"].close()
        try:
            held()
        except AssertionError:
            assert held.lost
            report["lost_holder_rejected"]=True
        else:
            raise AssertionError("holder")
        report["phase"]="done"
    finally:
        held.close()
        guard.close()


CODE=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
if __name__=="__main__":
    assert __debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode
    assert os.geteuid()!=0 and sys.platform=="linux"
    if len(sys.argv)>1:
        role_loop(sys.argv[1], socket.socket(fileno=int(sys.argv[2])))
    else:
        actors={}
        report={"phase":"actors","accepted":False,"external_utc":False,"native_Xray":False,"allow_add_b":False}
        try:
            for role in ("reference",)+ROLES:
                actors[role]=Actor(role)
            experiment(actors,report)
            report["accepted"]=True
        except BaseException as e:
            report.update(error=type(e).__name__,where=[[Path(x.filename).name,x.lineno] for x in traceback.extract_tb(e.__traceback__)])
        finally:
            clean=True
            for actor in actors.values():
                try:
                    actor.close()
                except BaseException:
                    clean=False
            report["actors_closed"]=clean and len(actors)==7
            report["accepted"] &= report["actors_closed"]
            write_json(HERE/"result.json",report)
            sys.exit(0 if report["accepted"] else 1)
