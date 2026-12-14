# Managed subscription delivery

New Entry and standalone configurations created by the installer use
`network.subscription.edge_v1: true`. Exit nodes do not participate. Existing
configurations are not migrated. The public native address remains bound to
its original node and continues to work.

The renderer attaches X-WM-Route to the native subscription location only.
Its value is the lowercase SHA-256 digest of the lowercase DNS name, a slash,
and both opaque path components separated by a slash, without a trailing slash.
The digest is routing metadata and does not authorize access. No client
identifier, URL, panel key or routing credential is sent in the heartbeat.

1. Complete ordinary managed enrollment. The agent publishes
   `subscription_edge_v1` and `subscription_edge_ready` on its authenticated
   heartbeat. An unknown binding initially reports DEGRADED.
2. The agent checks the fixed HTTPS delivery service with the route digest,
   path and literal check suffix. No redirects, cookies or real subscription
   IDs are involved.
3. The edge connects to the central service over IPv6 with TLS validation.
   SaaS resolves the registered Node, checks uniqueness, role, activity,
   freshness and domain binding, then requests a random non-existent ID.
   Only a native 404 carrying the bound nginx marker yields the expected
   readiness proof. A successful probe does not override other health checks.
4. A subsequent heartbeat can activate the node. Network errors, missing
   proof and mismatches fail closed. Repeating registration needs no writes
   to nginx on the central server. Retiring a node through the control plane
   removes it from routing. A path rotation requires successful revalidation.

Deploy the matching SaaS and edge release first. If validation fails, keep
the new node out of placement, verify the site certificate, marker, DNS,
heartbeat and edge availability. Never paste subscription paths into tickets.
Do not reset or reinstall an existing node to force registration. To roll
back a fresh candidate, keep it disabled and revert the installer before
another installation. Existing customers must retain their original routes.
