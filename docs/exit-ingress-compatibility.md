# Exit ingress and compatibility

This is an installer policy, not a fleet migration. No existing public panel
proxy is removed by selecting a new version of Builder. Before installing,
Builder checks for prior WaveMesh state, nginx site files and x-ui files or
units. A root-only marker records the private mode before a clean Exit install
changes the host. A retry of that installation retains private mode. Missing
or ambiguous fleet evidence is not permission to remove an existing route.

| Flow | Source evidence | Clean Exit | Existing Exit / Entry / standalone |
| --- | --- | --- | --- |
| Direct SaaS 3x-ui client | SaaS `XuiService.request` uses `XUI_BASE_URL` and bearer auth; access and admin paths use it | Not an eligible direct public API target; keep management on the native agent or established private channel | Preserve existing origin/path. Effective fleet configuration is not available in Builder. |
| Local Builder and agent | `scripts/lib/xui_api.sh`, `agent/access_runtime.py`: loopback URL | Unchanged, with final listener/health readback | Unchanged |
| Subscription delivery | Separate origin/path, nginx include for subscription and local 3x-ui port 2096; SaaS emits `XUI_SUBSCRIPTION_BASE_URL` independently | Local backend remains; no public client subscription is issued by a role-only Exit | Native and generated paths, migration aliases and Edge-related headers unchanged |
| XHTTP | Nginx configured relay peer paths point to local Xray inbound ports | Only explicitly configured relay paths; existing allowlist semantics retained | Existing XHTTP and managed route logic unchanged |
| SSH, public site and ACME | Builder-generated pages/assets and separate challenge root | Exact public file allowlist and ACME tokens; existing source-scoped SSH ACL required for external listeners; everything else returns 404 | No nginx or SSH ACL policy migration |

Sensitive configuration, private key paths, reports and rollback copies must
not be served from a clean Exit. Both HTTP and HTTPS serve the exact set of
Builder-generated pages and assets, without a generic webroot fallback. HTTP
serves only token files at the ACME prefix. Symlinks are refused for both.
Repair re-renders the managed include from persisted private ingress and validates
local native capabilities instead of trying to serve a public subscription.
nginx request logs
remain disabled. Local credential files and reports stay root-readable only;
the clean Exit no longer prints the public-panel credential handoff to stdout.
This does not change application log retention on older nodes.

The direct client call sites establish source compatibility requirements, not
deployed configuration. Do not assume that any installation has migrated to
agent-only management without independently verifying its configured origin.

The installer never inserts or changes SSH allow/limit rules, never enables or
resets an inactive firewall, and never changes the default UFW policy. Provision
and verify UFW and the intended SSH ACL before installation. The private Exit
requires active dual-stack UFW with default deny, no unexpected inbound allows
or forwarding permits, no unexpected public listener, and an existing source-
restricted rule for each external SSH socket. It stops before changing web rules
if admission fails. A local-only sshd does not cause a public SSH rule. Legacy
installations retain their existing SSH and other ACLs without reinterpretation.
If administration is IPv4-only, leave IPv6 UFW enabled and bind the effective
SSH listener to IPv4 only. On socket-activated systems this means configuring
the effective ssh.socket, not assuming sshd_config alone controls the bind.
Keep the current session and console fallback, and confirm a second SSH
connection from the permitted IPv4 source before closing the original.
Only if IPv6 administration is needed, use a separately verified fixed
management IPv6 /128 and pre-provision a narrowly scoped ACL. The installer
never creates either SSH rule.

A scoped UDP 68 (IPv4) or 546 (IPv6 link-local) socket is exempt only if ss
reports its socket inode and single owner, the named interface owns the address,
and the kernel FD, trusted systemd-networkd executable and service cgroup all
match. This does not add a UFW rule or permit wildcard DHCP sockets.
The UFW and socket readback is not a reachability proof: external provider rules,
custom firewall chains and other virtual hosts require separate acceptance.
A failed command may leave earlier UFW rules installed; no worker should
reset, flush or disable UFW automatically. Retain the current SSH access
and use the provider console if needed.

## Verification and rollback

Local shell fixtures use synthetic commands, not host UFW. Renderer tests
exercise local text output only. Before any later approved rollout, use a
disposable dual-stack Linux host to confirm the firewall via kernel rules
and independent IPv4/IPv6 clients, validate external SSH/ACME/relay and check
that direct panel and private artifacts cannot be reached. Check the installed
agent and local panel, and compare Entry/native subscription, XHTTP, and
existing-node repair with the unchanged baseline.

This patch performs no live rollout. To undo local source work, reverse only
this patch; do not reset unrelated changes. For a future approved rollout,
preserve the prior nginx site/include, effective UFW policy and root-only
config before the change. Restore those exact reviewed files/rules from an
authenticated console, test nginx before reload, and confirm IPv4/IPv6 plus
SSH and agent health. Do not remove the private marker or reopen a panel as
an automatic fallback. Existing nodes do not acquire that marker.
