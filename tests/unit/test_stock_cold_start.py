"""Focused stock-window protocol checks. Kernel/stock boundaries are modelled.
No Linux custody, actual panel action or live A_RETURN is claimed here.
"""
from contextlib import nullcontext
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"agent"),str(ROOT/"scripts/lib")]
from test_one_access_scoped import prepared, fixture
import stock_cold_start as cold
import one_access
import node_agent
from node_mtls_runtime import NodeMtlsRuntime
from runtime_findings import digest


def protocol_model():
    old,cfg,source,effective,scope,state,fence,receipt=prepared()
    baseline=deepcopy(effective)
    rt,bt=cold.labels(scope)
    baseline["routing"]["rules"]=[r for r in baseline["routing"]["rules"] if r.get("ruleTag")!=rt]
    baseline["routing"]["balancers"]=[]
    baseline["outbounds"]=[o for o in baseline["outbounds"] if o.get("tag")!="wm-exit-dk"]
    baseline.pop("observatory",None)
    session=object.__new__(cold.StockColdSession)
    url="https://www.google.com/generate_204"
    binding={k:receipt[k] for k in ("command_id","placement_id","generation","desired_version","entitlement_revision","plan_hash")}
    session.ledger=cold.RenameLedger("config.json")
    session.scope=scope;session.root=Path("/synthetic/private");session.candidate=effective;session.baseline=(baseline,"",())
    session.window={"purpose":"identity","command_binding_sha256":digest(binding),"identity_receipt_sha256":digest(receipt),
        "template_sha256":digest(effective),"outbound_test_url_sha256":hashlib.sha256(url.encode()).hexdigest()}
    session.arm=mock.Mock();session.check_stopped=mock.Mock();session._time=mock.Mock()
    session.intent=mock.Mock();session.loaded=mock.Mock(return_value=effective);session.current=mock.Mock(return_value=effective)
    session.wait_native=lambda read:read()
    session.close=mock.Mock();session.finish=mock.Mock(return_value={"source_test_model":"finished"})
    panel=mock.Mock(spec=cold.StockPanel)
    panel.status.return_value="stock-version"
    panel.route.return_value={"matched":True,"outboundTag":"wm-exit-de"}
    panel.balance.return_value=True
    return session,panel,cfg,effective,url,binding,receipt,state,fence


class StockColdTests(unittest.TestCase):
    def test_exact_rename_and_unknown_mutations(self):
        def normal():
            ledger=cold.RenameLedger("config.json")
            for row in [(0x100,0,".config-123.tmp"),(0x4,0,".config-123.tmp"),(0x2,0,".config-123.tmp"),
                        (0x8,0,".config-123.tmp"),(0x40,99,".config-123.tmp"),(0x80,99,"config.json")]:
                ledger.accept(*row)
            return ledger
        self.assertEqual(normal().renames,1)
        for row in [(0x2,0,"config.json"),(0x80,99,"config.json"),(0x4000,0,""),(0x8000,0,""),
                    (0x100,0,"foreign.tmp"),(0x100,0,".config-second.tmp")]:
            with self.assertRaises(ValueError):normal().accept(*row)
        wrong=cold.RenameLedger("config.json")
        for row in [(0x100,0,".config-123.tmp"),(0x8,0,".config-123.tmp"),(0x40,99,".config-123.tmp")]:wrong.accept(*row)
        with self.assertRaises(ValueError):wrong.accept(0x80,100,"config.json")

    def test_semantic_delta_keeps_every_existing_client_and_foreign_rule(self):
        session,_,cfg,after,_,_,_,_,_=protocol_model()
        before=session.baseline[0]
        cold.assert_scoped_delta(before,after,cfg,session.scope)
        for change in (lambda x:x["inbounds"][-1]["settings"]["clients"].pop(),
                       lambda x:x["routing"]["rules"][-1].update(outboundTag="direct_changed"),
                       lambda x:x["outbounds"][0].update(protocol="blackhole")):
            broken=deepcopy(after);change(broken)
            with self.assertRaises(ValueError):cold.assert_scoped_delta(before,broken,cfg,session.scope)

    def test_body_plan_binding_is_checked_before_stop_and_save(self):
        args=protocol_model();session,panel,cfg,template,url,binding,receipt,state,fence=args
        with mock.patch.object(cold,"node_mutation_lock",return_value=nullcontext()):
            with self.assertRaisesRegex(ValueError,"COLD_DISPATCH_PLAN_BINDING"):
                cold.run_once(session,cfg,template,url+"/foreign",binding,receipt,state,fence,panel_factory=lambda _:panel)
        session.arm.assert_not_called();panel.fixed.assert_not_called()

    def test_single_stop_save_start_and_failure_prevents_next_action(self):
        session,panel,cfg,template,url,binding,receipt,state,fence=protocol_model()
        with mock.patch.object(cold,"node_mutation_lock",return_value=nullcontext()):
            result=cold.run_once(session,cfg,template,url,binding,receipt,state,fence,panel_factory=lambda _:panel)
        self.assertEqual(result,{"source_test_model":"finished"})
        self.assertEqual([x.args[1] for x in panel.fixed.call_args_list],
            ["/server/stopXrayService","/xray/update","/server/restartXrayService"])
        self.assertEqual(panel.fixed.call_args_list[1].args[2]["outboundTestUrl"],url)
        session,panel,cfg,template,url,binding,receipt,state,fence=protocol_model()
        session.check_stopped.side_effect=[None,ValueError("stop lost")]
        with mock.patch.object(cold,"node_mutation_lock",return_value=nullcontext()):
            with self.assertRaisesRegex(ValueError,"COLD_OUTCOME_UNKNOWN"):
                cold.run_once(session,cfg,template,url,binding,receipt,state,fence,panel_factory=lambda _:panel)
        self.assertEqual(panel.fixed.call_count,2);session.close.assert_called_once()
        self.assertEqual(session.intent.call_args.args,("UNKNOWN",))

    def test_inventory_stage_never_requires_a_future_b_identity(self):
        session,panel,cfg,template,url,binding,receipt,state,fence=protocol_model()
        tag,balance=cold.labels(session.scope)
        template=deepcopy(template)
        template["routing"]["rules"]=[r for r in template["routing"]["rules"] if r.get("ruleTag")!=tag]
        template["routing"]["balancers"]=[]
        session.candidate=template;session.loaded.return_value=template;session.current.return_value=template
        session.window.update(purpose="inventory",command_binding_sha256=digest({}),identity_receipt_sha256=digest(None),
                              template_sha256=digest(template))
        panel.outbound.return_value=True
        with mock.patch.object(cold,"node_mutation_lock",return_value=nullcontext()):
            cold.run_once(session,cfg,template,url,{},None,None,None,panel_factory=lambda _:panel)
        panel.route.assert_not_called();panel.balance.assert_not_called();self.assertEqual(panel.outbound.call_count,2)
        session.finish.assert_called_once_with({},None)

    def test_closed_or_changed_pid_cannot_reuse_a_cold_proof(self):
        session=object.__new__(cold.StockColdSession)
        session.closed=True;session.phase="NATIVE_VERIFIED";session.expected=({},"",())
        with self.assertRaisesRegex(ValueError,"COLD_NOT_VERIFIED"):session.current()
        session.closed=False;session.drain=mock.Mock();session.core_fd=99
        with mock.patch.object(cold.select,"select",return_value=([99],[],[])):
            with self.assertRaisesRegex(ValueError,"COLD_CORE_EXITED"):session.current()

    def test_verified_wait_only_repeats_a_definite_not_ready_read(self):
        session=object.__new__(cold.StockColdSession)
        session.current=mock.Mock();session.core_fd=99;session.started=time.monotonic()
        read=mock.Mock(side_effect=[cold.ColdNotReady("pending"),ValueError("transport unknown")])
        with mock.patch.object(cold.select,"select",return_value=([],[],[])):
            with self.assertRaisesRegex(ValueError,"transport unknown"):session.wait_native(read)
        self.assertEqual(read.call_count,2)

    def test_cached_status_and_native_balancer_failure_are_not_positive(self):
        panel=object.__new__(cold.StockPanel)
        panel.fixed=mock.Mock(return_value={"xray":{"state":"stop","errorMsg":"","version":"v"}})
        with self.assertRaises(cold.ColdNotReady):panel.status()
        panel.fixed.return_value={"xray":{"state":"running","errorMsg":"private-canary","version":"v"}}
        with self.assertRaisesRegex(ValueError,"COLD_PANEL_NOT_CURRENT") as exc:panel.status()
        self.assertNotIn("private-canary",str(exc.exception))
        panel.fixed.return_value={"balanced":{"tag":"balanced","running":False,"override":"","selected":None}}
        with self.assertRaises(cold.ColdNotReady):panel.balance("balanced",["wm-exit-de","wm-exit-dk"])

    def readiness_model(self, directory):
        _,cfg,_,_,scope,_,_,_=prepared()
        root=Path(directory);artifact=root/"runtime.py";artifact.write_text("# synthetic source boundary",encoding="utf-8")
        transport=object.__new__(NodeMtlsRuntime)
        transport.config=SimpleNamespace(node_id=scope["node_id"],tenant_id=scope["tenant_id"])
        transport.status=lambda:SimpleNamespace(capability=lambda:{"state":"SHADOW_ACTIVE"})
        state={"mode":"observe_only","node_status":"healthy","healthy_exits":2,"total_exits":2,"routes":[],"auto_routes":[]}
        now=datetime.now(timezone.utc);stamp=lambda t:t.isoformat(timespec="milliseconds").replace("+00:00","Z")
        agent=SimpleNamespace(mtls_runtime=transport,config=SimpleNamespace(auth_mode="mtls",command_mode="disabled",node_id=scope["node_id"],
            tenant_id=scope["tenant_id"],observed_version=scope["node_version"],access_runtime_path=artifact),
            last_health_state=state,runtime={"last_observation_at":stamp(now-timedelta(days=1)),"last_observation_hash":digest(state),
                "last_observation_version":scope["node_version"]},
            placement_runtime_ready=lambda _, *, scoped_deadline: scoped_deadline is deadline)
        from scoped_deadline import ScopedDeadline, ScopeTimeAuthority
        authority=ScopeTimeAuthority(digest(scope),"readiness-fixture",scope["node_id"],scope["tenant_id"],scope["access_id"],
            stamp(now-timedelta(seconds=60)),stamp(now+timedelta(minutes=8)),stamp(now+timedelta(minutes=6)),
            stamp(now+timedelta(minutes=5)),1.0,0.1,4,1,2)
        deadline=ScopedDeadline(scope,authority,verify_authority=lambda item:self.assertIs(item,authority))
        executor=one_access.OneAccessExecutor(agent,scope,root,scoped_deadline=deadline)
        # This test models installed custody, which the ordinary CLI must refuse.
        executor._deadline_gate=lambda *,command_deadline=None,step=None: executor._phase_deadline(command_deadline).check()
        session=object.__new__(cold.StockColdSession);session.current=mock.Mock(return_value={})
        executor._stock_probe_session=session;executor._stock_probe_consumed=False
        executor._last_heartbeat_scope=digest(scope);executor._last_heartbeat_at=stamp(now);executor._last_heartbeat_abi=True
        executor._last_stock_probe={"schema":"wm-stock-exit-probes/1","scope_sha256":digest(scope),"config_sha256":scope["config_sha256"],
            "window_sha256":"a"*64,"exit_ids":scope["exit_ids"],"results":[True,True],
            "sample_started_at":stamp(now-timedelta(seconds=1)),"sample_completed_at":stamp(now-timedelta(milliseconds=1))}
        caps={"access_command_schemas":[1,2,3],"placement_fence":5,"disable_absent":True,"unknown_effect_barrier":1,
              "traffic_budget":1,"counter_observations":1,"quota_protocol_version":2}
        memory={}
        def read(path,**_):return deepcopy(memory[path]) if path in memory else cfg
        def write(path,value):memory[path]=deepcopy(value);path.touch()
        def ack(method,path,body,expected,*,scoped_deadline):
            self.assertIs(scoped_deadline,deadline)
            scoped_deadline.check()
            self.assertEqual(expected,(200,))
            return {"accepted":True,"observation_nonce":body["observation_nonce"],"readiness_sha256":digest(body)}
        transport.api_json=mock.Mock(side_effect=ack)
        return executor,transport,caps,memory,read,write

    def test_readiness_accepts_old_unchanged_health_but_requires_fresh_probes_hb_and_ack(self):
        with tempfile.TemporaryDirectory() as d:
            e,t,caps,memory,read,write=self.readiness_model(d)
            with mock.patch.object(one_access,"read_json",side_effect=read),mock.patch.object(one_access,"write_json",side_effect=write), \
                    mock.patch.object(one_access,"private_directory"),mock.patch.object(one_access,"node_mutation_lock",return_value=nullcontext()), \
                    mock.patch.object(node_agent,"run_json_command",return_value=caps):
                self.assertEqual(e.readiness("1"*32),{"state":"SCOPED_READINESS_ACCEPTED"})
                with self.assertRaisesRegex(RuntimeError,"NOT_CURRENT"):e.readiness("2"*32)
                self.assertEqual(t.api_json.call_count,1)
                e._stock_probe_consumed=False  # model of a new actual observe_stock
                self.assertEqual(e.readiness("2"*32),{"state":"SCOPED_READINESS_ACCEPTED"})
                e._stock_probe_consumed=False
                t.api_json.side_effect=lambda *a,**k:{"accepted":True,"observation_nonce":"foreign","readiness_sha256":"0"*64}
                with self.assertRaisesRegex(RuntimeError,"ACK_UNKNOWN"):e.readiness("3"*32)
                e._stock_probe_consumed=False
                with self.assertRaisesRegex(RuntimeError,"RECONCILIATION_REQUIRED"):e.readiness("4"*32)
                self.assertEqual(t.api_json.call_count,3)
                self.assertEqual(memory[Path(d)/"readiness.json"]["phase"],"UNKNOWN")

    def test_installed_abi_facts_do_not_enable_the_ordinary_consumer(self):
        from test_placement_profile_collection import AgentProfileCycle
        _,cfg,_,_,scope,_,_,_=prepared()
        with tempfile.TemporaryDirectory() as d:
            config=AgentProfileCycle().config(d,enabled="false")
            config.observed_version=scope["node_version"]
            rt=object.__new__(NodeMtlsRuntime)
            rt.config=SimpleNamespace(node_id=scope["node_id"],tenant_id=scope["tenant_id"])
            rt.status=lambda:SimpleNamespace(capability=lambda:{"state":"SHADOW_ACTIVE"})
            instance=node_agent.NodeAgent(config,mtls_runtime=rt)
            instance.last_mtls_status={"state":"SHADOW_ACTIVE"}
            instance.placement_runtime_ready=mock.Mock(return_value=True)
            with mock.patch.object(node_agent,"read_json_file",return_value=cfg):
                caps=instance.build_heartbeat_payload()["capabilities"]
            self.assertFalse(caps["access_placements_v2"]);self.assertFalse(caps["access_quota_v3"])
            self.assertFalse(caps["command_polling"]);self.assertFalse(caps["command_execution"])
            instance.placement_runtime_ready.assert_not_called()  # default unchanged on observe-only node
            executor=one_access.OneAccessExecutor(instance,scope,Path(d)/"scope-journal")
            with mock.patch.object(node_agent,"read_json_file",return_value=cfg):
                caps=instance.build_heartbeat_payload(scoped_executor=executor)["capabilities"]
            self.assertTrue(caps["access_placements_v2"]);self.assertTrue(caps["access_quota_v3"])
            self.assertFalse(caps["command_polling"]);self.assertFalse(caps["command_execution"])
            instance.placement_runtime_ready.assert_has_calls([mock.call(),mock.call(3)])
            changed=deepcopy(cfg);changed["unrelated"]=True
            with mock.patch.object(node_agent,"read_json_file",return_value=changed):
                with self.assertRaisesRegex(RuntimeError,"HEARTBEAT_SCOPE_UNVERIFIED"):
                    instance.build_heartbeat_payload(scoped_executor=executor)
            with mock.patch.object(node_agent,"read_json_file",return_value=cfg):
                with self.assertRaisesRegex(RuntimeError,"Scoped heartbeat context"):
                    instance.build_heartbeat_payload(scoped_executor={"enabled":True})

    def test_closed_receipt_requires_matching_terminal_journal(self):
        facts={"schema":cold.SCHEMA,"phase":"CLOSED_VERIFIED","scope_sha256":"a"*64,
               "window_sha256":"b"*64,"window_manifest_sha256":"c"*64,"physical_access_verified":False}
        journal={"schema":cold.SCHEMA,"phase":"CLOSED_VERIFIED","scope_sha256":"a"*64,
                 "window_sha256":"b"*64,"window_manifest_sha256":"c"*64,"facts_sha256":digest(facts)}
        receipt={**facts,"journal_sha256":digest(journal)}
        with mock.patch.object(cold,"read_json",side_effect=[receipt,journal]):
            self.assertEqual(cold.read_closed_receipt(Path("/private")),receipt)
        changed={**journal,"phase":"UNKNOWN"}
        with mock.patch.object(cold,"read_json",side_effect=[receipt,changed]):
            with self.assertRaisesRegex(ValueError,"COLD_RECEIPT_JOURNAL_MISMATCH"):
                cold.read_closed_receipt(Path("/private"))

    def test_external_window_is_bound_but_not_invented_kernel_epoch(self):
        _,_,scope=fixture()
        b={"boot_id":"11111111-2222-4333-8444-555555555555","pid":10,"start_ticks":"100"}
        hashes={k:"a"*64 for k in ("panel_binary_sha256","core_binary_sha256","template_sha256","outbound_test_url_sha256",
            "expected_effective_sha256","source_sha256","isolation_reference_sha256","existing_rights_reference_sha256",
            "command_binding_sha256","identity_receipt_sha256")}
        window={"schema":"wm-stock-window/1","scope_id":"scope_fixture","node_id":scope["node_id"],"access_id":scope["access_id"],
            "not_before":"2030-01-01T00:00:00Z","not_after":"2030-01-01T00:30:00Z","scope_sha256":digest(scope),
            "panel_birth":b,"owner_birth":b,"baseline_core_birth":b,"core_path":"/opt/panel/xray","config_path":"/opt/panel/config.json",
            "expected_input_path":"/private/expected.json","purpose":"inventory","operations":list(cold._OPERATIONS),
            "excluded_writers":list(cold._EXCLUDES),"protective_actions":cold._PROTECTIVE,**hashes}
        cold.validate_window(window,scope,datetime(2030,1,1,0,1,tzinfo=timezone.utc))
        changed={**window,"source_sha256":"b"*64}
        self.assertEqual(cold.window_pin(window),cold.window_pin(changed))
        for change in (lambda x:x.update(scope_sha256="f"*64),lambda x:x.update(operations=[]),
                       lambda x:x.update(not_after="2029-01-01T00:00:00Z"),lambda x:x.update(native_generation="invented")):
            broken=deepcopy(window);change(broken)
            with self.assertRaises(ValueError):cold.validate_window(broken,scope,datetime(2030,1,1,0,1,tzinfo=timezone.utc))

    def test_held_checkpoint_preserves_live_source_for_late_profile_without_restart(self):
        session,panel,cfg,template,url,binding,receipt,state,fence=protocol_model()
        session.checkpoint=mock.Mock(return_value={"source_test_model":"held"})
        with mock.patch.object(cold,"node_mutation_lock",return_value=nullcontext()):
            result=cold.run_once(session,cfg,template,url,binding,receipt,state,fence,panel_factory=lambda _:panel,hold=True)
        self.assertEqual(result,{"source_test_model":"held"});session.finish.assert_not_called();session.close.assert_not_called()
        self.assertEqual(panel.fixed.call_count,3)
        session.phase="HELD_VERIFIED"
        callback=mock.Mock()
        session.finish.return_value={"source_test_model":"closed_after_late_profile"}
        with mock.patch.object(cold,"read_held_receipt",return_value={"phase":"HELD_VERIFIED"}), \
                mock.patch.object(cold,"node_mutation_lock",return_value=nullcontext()):
            self.assertEqual(cold.finish_held(session,binding,receipt["client_identity_sha256"],callback),
                             {"source_test_model":"closed_after_late_profile"})
        callback.assert_called_once_with(session)
        self.assertEqual(panel.fixed.call_count,3)  # no second stop/save/start for profile


if __name__=="__main__":unittest.main()
