# Fresh private Entry and Exit: acceptance and rollback

Fresh Entry ingress is private by default. Existing installations with no
private marker keep the established 3X-UI ingress and XUI_BASE_URL contract.
Private Entry retains its marker on retry; do not remove it to resolve a
failure. Standalone and existing nodes are not migrated by this change.

Before install, keep the provider ACL and current SSH console available.
A private Entry needs active dual-stack UFW with input/routed default deny and
the existing scoped SSH rule before packages can start nginx. Begin with no
early web allows or shadowing web denies; existing ACLs are not removed.
A published A must match an assigned public IPv4; publish AAAA only for a
verified local global address. Open HTTP for the constrained ACME webroot; TLS
ingress is enabled by the installer only after nginx and the loopback panel
are verified. Keep other provider ACLs and existing node routes unchanged.
Do not start nginx with unrelated vhosts under the same admission.

Each
external SSH listener family needs an existing source-scoped rule. With only
an IPv4 SSH ACL, the existing listener must already be IPv4-only. The installer
leaves SSH listener and access settings alone. Provider
admission for ACME is separate from the host rules. A host whose UFW reports
`disabled (routed)` is admissible only when its configured forward policy is
DROP, effective IPv4 and IPv6 INPUT/FORWARD policies are DROP, and kernel
forwarding is off. HTTP must pass its own postcheck before the approved DNS
destinations can receive HTTPS. If a publish command or its postcheck fails,
the installer reads the exact rules and removes only approvals absent at
admission and observed after that operation. If their state cannot be read,
leave the SSH scope in place, close web ingress at the provider, and reconcile
the exact UFW rules before another publish attempt.

Acceptance on disposable Linux: validate rendered and effective nginx, HTTP
and HTTPS with the right host, IPv4 and IPv6, ACME and approved static
files, management and native subscription on loopback. Confirm panel exact
and child routes fail, including with another Host, they remain closed after
repair, and outbound profiles/subscriptions and relay ACLs still work.
The reload-only repair refuses a missing or changed private vhost receipt;
regenerate from the verified source instead of overwriting the receipt with
the hash of an unknown configuration.
Inspect both UFW families, socket ownership, and an independent permitted SSH
session. Never widen the existing SSH ACL when a family is not ready.

### Earlier private R3 Entry without a vhost receipt

Treat the missing receipt as a required operator review. Keep the existing
unit, enabled vhost, routes and client ledger in service. Keep the ingress
marker and leave `install.sh` unused. Before any authorized change, preserve
the current private vhost, enabled link, managed include and firewall rules
with root-only ownership and identify the installed source. Render a candidate
from the pinned R3 source and current desired configuration in an isolated
directory. Review any later approved listener or route changes against their
receipts. Compare that approved rendering with the enabled link, disk and a
read-only effective nginx dump. Validate the managed include from desired
state, verify both families where published, and check that panel access is
denied and management and native subscriptions remain on loopback.

If the approved rendering matches the effective configuration exactly, a
separately authorized operation may create the missing root-only receipt from
that rendering's hash. Verify the guarded repair preconditions before reload.
If the configurations differ, keep repair paused and review the specific
configuration change and rollback before applying it in a maintenance window.
Never create an acceptance receipt merely by hashing the existing vhost.

The fresh node's panel uses the stock XUI_LOG_FOLDER contract, a private
directory/sink and closed rotation. Before any route transaction or seeded
client, compare the effective API and stored template with the Xray child
configuration, process identity and open sink. Maintenance must confirm
rotation and retention on the exact image. Do not retry an uncertain template
POST or restore a legacy unmasked log template. If bootstrap stopped after
dispatch, keep its receipt, inspect the stored and effective template and
running process read-only, and have the operator reconcile before retrying.

A temporary client is not a route. Revoke this client's exact, uniquely
matched identity using the version-appropriate local panel API; verify the
before snapshot has the expected credential and no ambiguous match. Record
one dispatch, and reconcile uncertain results by reading, not retrying.
Read back client absence on the panel, no published subscription for that
identity, and compare the same inbound ID/tag, pair/manifest, egress rule,
nginx include and unaffected clients with their previous evidence. Never
use cascade remove-exit, inbound deletion, whole-database restore, or
an unscoped client search to clean a test. Standalone legacy clients and
test identities created through SaaS have separate ownership and lifecycle.
No host-specific seed operator is shipped here.

Rollback applies to the new isolated node only. Close its public ingress at
the provider first, keep the scoped administrative path, and restore only a
verified private vhost and runtime snapshot. Keep the primary pair, DNS for
unrelated names, subscription edge, SaaS and exposed flags unchanged. For an
empty failed candidate, prefer rebuilding a clean isolated image over
restoring unsafe panel/log settings or truncating production evidence.
