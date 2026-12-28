# Operator-scoped Auto for one retained access

This opt-in path preserves the existing Entry inbound, nginx path, client UUID,
email, subscription ID, right, expiry and legacy cascade. One exact Xray
inboundTag+user rule selects two distinct DE/DK VLESS/TLS outbounds by leastPing
with blackhole fallback. Other clients keep their rules and credentials. No
second user/inbound, global all/auto-only change or DIRECT fallback is created.

## Trusted scope and two compilation stages

An existing root/operator-owned private scope file, outside HTTP, contains only
schema_version1, tenant_id, node_id, access_id, route_id, exit_ids[2], node_version,
config_sha256 and public_name (different on A/B). Local inventory IDs may differ
from SaaS IDs. parse_scope returns a copied context; load_scope validates an
existing private operator file without repairing mode, owner or credentials.

scoped_auto.prepare_inventory(config,template,scope) prepares the two existing
peers before B's UUID exists. A dormant peer must have no route/balancer/prepared
references. It compiles the exact TLS outbound and observatory, adds no client,
inbound, route or URI, and preserves old clients/routes/network. Issue the new
node version and canonical config pin for this stable configuration. Metadata
contains no future B identity. Scope/config digests use runtime_findings.digest
(sort_keys, compact separators, ensure_ascii=true), not a JS reserialization.

After actual provisioning, compile_stock_identity(config,template,
generated_candidate,scope,state,fence) compiles the per-user rule and a separate
identity receipt bound to completed command/placement/version/generation,
entitlement revision, plan hash, exact retained UUID/email/subId and rule/
balancer digests. generated_candidate is a planned full stock configuration,
NOT an asserted active view. Keep the stable node config hash unchanged. The
old prepared-v3 prepare/verify/public_profile interfaces retain their actual v3
qualification; stock evidence never fabricates native generation or epoch.

Literal retained names keep the baseline [A-Za-z0-9_-] syntax. In particular,
stock wm_{access_id[:48]}_{version} identities are not changed for this feature.
Unknown identity, regexp:, prefix-expanded selector, DIRECT or foreign source
refuses. Actual generated VLESS identity must match the completed fence exactly.

## Stock technical-window caller: separate, conditional evidence

stock_cold_start.StockColdSession(scope,protected_window_path,journal_root) is
Linux/root only. It opens kernel inotify observation of the protected stock
config directory, holds panel/core pidfds, verifies executable hashes, parent,
boot/start ticks/argv/ownership and all Go task/*/children without guessing that
the leader owns every child. Queue overflow, extra writers/rename, metadata or
PID change, ambiguous child, lost observation or expired window stops progress.
The cold input is a stock path launch, not sealed-FD or prepared-v3 custody.

The root/operator window is an EXTERNAL trusted premise, not a request assertion.
It must bind scope, existing exact rights, source binary/module pins, owner and
panel/core births, protected paths, semantic candidate SHA, exact template SHA,
existing outboundTestUrl SHA and actual exclusion of unrelated writers. Its
stable window SHA is digest({scope_id,node_id,access_id,not_before,not_after});
source/process/command pins belong to a separate full window-manifest SHA.
The source pin is the actual stock_cold_start.py bytes. The external isolation
reference must come from the approved owner, not from an observation sender.
No code here identifies an inotify event's author or grants missing rights.

Protective safety/expiry/revocation actions are NEVER blocked. The window must
say protective_actions='never-block;mutation-invalidates-proof'. Any such
mutation invalidates positive observation. The private control lock serializes
only this cold attempt; it is not the common node/access/protective-action lock.
The observer cannot be reattached to a closed receipt to pretend continuity.

run_once uses the existing permitted stock endpoints in this fixed order:
stopXrayService, kernel-confirmed stop of the exact old child, xray/update ONLY
while stopped with the exact planned template and prior outboundTestUrl, then
one restartXrayService cold start. Stock API token rights must already cover
these operations; NodeSync is insufficient. Panel broadcasts are a side effect
that the future window must admit. No hot update on a running core is allowed.
No API/token creation, rights change or panel modification is performed.

A full semantic before/after guard preserves every inbound/client and all
unrelated routing/outbound state. Exactly one planned .config-*.tmp rename is
allowed at cold start. The loaded canonical effective SHA must equal the plan;
raw SHA/inode/metadata are measured at load and remain exact thereafter. Go
MarshalIndent bytes are not guessed in Python. Native panel status is cached;
only kernel state proves stop and process birth. Definite native not-ready may
be read again under the same retained child within the bound; uncertain HTTP
transport is never resent as a business action. Native balancerStatus must be
running with no override and an allowed selection, and routeTest carries the
exact email in a private local form body. groupTags is not required: the pinned
Xray producer leaves it nil. These tests are not physical client access proof.

Inventory windows can qualify actual two-peer data-plane probes without any B
identity. Identity windows additionally require a matching completed fence and
identity receipt. Intent is persisted before each possible effect. UNKNOWN has
no automatic reset, repeated stop/save/start, implicit database restore or
source substitution. Retain the owning controller's failed result as evidence.

## HELD A, return before B, and final profiles

run_once(...,hold=True) returns a HELD_VERIFIED checkpoint, releases its private
control lock, and keeps kernel observation alive. read_held_receipt(session)
checks the SAME live observer and matching held/main journals before and after
reading. A may be physically restored without closing that observation. After
independent A_ENABLE-bound retained-A session/receiver proof, the scoped SaaS
gate can consider ADD B while A remains up and HELD.

Neither native receipt grants ADD B: physical_access_verified=false and
allow_add_b=false remain explicit. A_RETURN is a separate approved-holder input
with current accepted A/material/right, a NEW session using the retained A
profile, nonce/attempt and independent receiver/egress evidence. It requires no
iPhone or new two-Entry import before B. This package creates no physical
collector, holder assignment or fabricated success. Missing facts keep the gate
closed. The coordinator's PRIMARY-RETURN-INTERFACE defines that boundary.

Only after accepted B_ENABLE/final A+B does OneAccessExecutor.profile publish
one canonical URI per Entry with distinct public names. It validates the WHOLE
native set before selecting the existing path and before the unchanged v1 report.
No signed report is trimmed. Dynamic fields come from each actual completed
fence; A's old plan hash is never rewritten to fit expectations. Scoped collector
reads only its own fence/state, retaining inventory/history/panel/drift guards.

Call profile(...,effective=None,runtime_view=None,identity_receipt=...,
stock_session=held_session) while that session is still alive. finish_held runs
late profile callbacks with no protective-action lock, verifies the same current
source, then closes observation and writes CLOSED_VERIFIED receipt+journal.
It does NOT start the core again for a late profile. read_closed_receipt checks
private facts/journal SHA binding and is historical cleanup only; it is not a
current source. Final external resource/window release is separately confirmed.

## Real restricted execution/readiness

OneAccessExecutor(agent,scope,journal_root).cycle uses the unchanged
NodeMtlsRuntime.api_json and NodeAgent.execute_access_runtime. Tenant/node match,
primary active mTLS and disabled ordinary command mode are required. It calls
one-access next/started/result and existing materialize. The B preparation
owner integration below additionally sends real stock observation, scoped ABI
heartbeat and one-access/readiness between materialize ACK and result. Durable intent
precedes each effect; no ordinary fallback, RUNNING replay, retryable_failed or
loop. A runtime/quiesce clears cached stock/probe context. Any actual PID/config
change also invalidates the retained observer. A repeated command ID is refused.


The only admitted first-command path is an in-process operator holding B's
original ClockOwner deadline, verified inventory session, HeldInventory and
live reader. Bind the initial owner against the already validated SaaS scope
and the independent material journal owner. Inside the same hold_initial_mtls
context call prepare_first_secondary(clock=..., trust=..., panel_backend=...,
runtime_sha256=...). Here runtime_sha256 pins the initial agent runtime state.
The authenticated scope separately binds the readiness producer and executable
file hashes. Keep the returned owner alive through assignment. Call complete()
once after confirmed ADD, while the initial readiness is still fresh. No ADD
or A command is sent by this owner. Losing custody or a reply precludes retry.

The A and API clock readers must also have independently admitted private
readback channels. Their primary_receipt(ticket, *, after_ms, limit) must
return the same ticket and a live (scope digest, packet digest, UTC ms) tuple
within that slice. After initial-check, B derives a conservative upper bound
for the private ADD confirmation time, then adds both A error allowances.
The retained A owner must have refreshed current() beyond that bound and
delivered the packet through the admitted private channel. On A use
retained_receipt() on the original thread. On the API side use receipt_pin()
on the independently read evidence. No packet crosses the B interface. The
final A read (after_ms=None) verifies continued custody of that same receipt
without another measurement. Authenticity and bounded delivery of these
private channels require independent admission. Matching tuples alone cannot
provide either. SaaS still checks the original evidence under the access lock.

The first lease remains limited to the disabled unlimited secondary with
generation 1, version 0 to 1 and device limit 0 or 1. The executor supplies
the bound session's begin_inventory_probe directly. Raw cycle(), arbitrary
callbacks, profile and unscoped CLI calls have no admission.

After confirmed materialize, the executor persists READINESS_UNKNOWN and asks
that same owner for its current inventory StockColdSession. Scope must match,
native verification must be true and session.current() must pass before new
probes. It then invokes observe_stock -> heartbeat -> readiness(new nonce) and
requires the original exact readiness ACK before sending RESULT. The old probe
was cleared before runtime. Any owner/current/probe/ACK failure leaves UNKNOWN
with no automatic retry, no command replay and no fabricated result.

cycle retains executor/.lock throughout; its internal readiness helper uses
that held lock. Public readiness acquires it exactly once. The owner callback
must not call public readiness/refresh, re-enter cycle, launch a competing owner
or reacquire that lock. It must not manufacture a session from a historical
receipt. Runtime/quiesce can invalidate a previously held core; native custody
must then be independently requalified by its admitted owner.

After acknowledged RESULT the child is history. The consumed post-result
probe and take_local_return use the original parent budget. Only
LOCAL_INVENTORY_CLOSED with external_window_released=false is a local return.
The separate native operator, clock readers, admission, independent database
evidence and external handback are still required. No installation or native
acceptance follows from the synthetic fixtures. The ordinary consumer and
one_access.main remain unchanged.

This new observation is BEFORE the B_PREPARATION result so the immediate
CONTINUE can test current B readiness. It is not the later readiness required
for B_ENABLE lease/start: those gates still require a NEW probe after the
preceding deny command's confirmed completedAt. The existing next freshCycle(B)
refresh remains necessary. Freshness limits, nonce history, consumer binding,
command/material/issuance proof and final profile gates are unchanged.

The callback executes before the RESULT HTTP request starts; it does not nest
its probe time inside that request timeout. Existing probe/mTLS timeouts and
command lease/window are unchanged. A guaranteed worst-case fit in the default
60s lease is not established by this source change. Admission must account for
the added real observation/heartbeat/readiness time. Timeout, expired scope,
changed core or uncertain transport retains STOP/UNKNOWN; no extension or retry
is inferred from the callback.

Only LOCAL OneAccessExecutor.heartbeat, invoked explicitly by its owner or by
that preparation integration, can confirm
installed runtime ABI facts access_placements_v2/access_quota_v3 with the ordinary
consumer disabled. It verifies its process-owned scope, actual config/node/
tenant/version and active NodeMtlsRuntime before actual unchanged
placement_runtime_ready probes. Ordinary observe-only heartbeats retain the
previous default; no request/body/environment flag can enable this path. General command_polling/command_execution and
lifecycle flags remain false. Unsupported/missing runtime is never announced.

observe_stock(session) actually probes both exact outbounds, with current kernel
source checks before/after, then uses the existing full authenticated NodeAgent
observation path. Counts come from actual responses, not configured cardinality.
An unchanged accepted health state may legitimately be older than a fresh probe;
ordinary state/validator and idempotent no-resend behavior remain unchanged.
Next call heartbeat() for the actual fresh ABI heartbeat, then readiness(nonce).

Readiness is a separate mTLS/body-bound POST one-access/readiness: HTTP200 with
accepted=true, exact echoed observation_nonce and canonical readiness_sha256.
The exact body includes scope/runtime/producer SHA, unchanged runtime capabilities,
new nonce/time, existing accepted health type/time/state SHA and the fresh
wm-stock-exit-probes/1 receipt. Fresh probe age is <=30s and fresh heartbeat<=60s;
a historical health record alone never supplies them. The scoped SaaS gate may
require the new probe AFTER its preceding confirmed deny/preparation result.
Known ACCEPTED readiness can refresh with a NEW actual measurement/nonce;
UNKNOWN cannot repeat. A consumed in-memory probe cannot be relabelled fresh.

## Validation and rollback

Health state hashes reuse NodeAgent observation_digest (canonical UTF-8 JSON);
config/scope/journal pins keep their existing codec. Ordinary installed profile
collection does not import optional scoped tooling; an explicit scoped request
without that dependency refuses collection.

Focused source tests: test_one_access_scoped.py, test_stock_cold_start.py,
test_one_access_owner.py and the optional-dependency profile regression.
They model native/kernel boundaries and do not establish Linux custody, actual
stock lifecycle, physical A_RETURN, iPhone, T0 or beta acceptance. The coordinated
single isolated integration and required PR CI are separate gates. No runtime,
VM, server action, install, rights change, common restart or publication is
authorized by this code/document. Apply the exact reviewed local diff only to
the isolated tree; reverse it for local rollback. Preserve all failed receipts,
UNKNOWN and original source. Runtime rollback needs its own admitted plan.
