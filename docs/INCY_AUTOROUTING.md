# INCY Autorouting: explicit fresh-Entry provisioning

This feature is **off by default**. It does not change access issuance, client
UUIDs, payments, server-side Xray routing or DNS policy. It supplies metadata in
the native subscription for INCY. Ordinary clients and Happ retain their normal
bodies; Happ device acceptance is not claimed.

## Supported scope

Only a **new `entry` with the native subscription backend** is supported. The
installer rejects an explicit request before changing state if a Builder config,
native SQLite database or panel binary already exists. EXIT, standalone,
generated subscriptions, upgrades and automatic adoption of existing panels are
not enabled. Ordinary `wavemesh` reconciliation does not supply the fresh-install
argument and preserves existing routing fields.

The contract is pinned to 3x-ui **v3.12.0**, source
`0ed4e0355cf1fe94a396d60cb637745a2ded28ec`, panel binary SHA-256
`278d1ff2cb2db18863217c329b21a03abbaa0976700ec3696a84c67a067dbd89`.
Use the existing pinned-release install contract (`XUI_REQUIRE_PINNED_RELEASE=true`,
verified `XUI_RELEASE_ARCHIVE` and its archive/panel/core SHA-256 values). A
`latest` release or a version string alone is not sufficient. Both the declared
pin and actual installed binary are checked. Compatibility with another panel
release requires a reviewed contract and fixture, not removal of the check.

## Choose an explicit publisher

Provide this public, credential-free URL when installing each consuming Entry:

```bash
--incy-routing-source https://routing.example.com/images/wm-incy/current/incy.json
```

The host is an explicit operator-owned HTTPS publisher. No pilot host, IP, native
subscription bearer or repository URL is substituted. The source must use this
stable path, HTTPS on standard port 443, a DNS host, and no credentials, query or
fragment. The installer fetches its profile, manifest and immutable Geo files;
checks policy, categories, controls and SHA-256 before enabling INCY. These are
consistency checks, not independent signatures of the publisher.

On one **explicitly selected fresh Entry**, add `--incy-routing-publisher` to
install the publisher too. In that case the source host must equal `--domain`.
Other Entries only consume the source and install no account, service or timer.
The publisher requires the existing standard webroot
`/var/www/wavemesh-site`; its `/images/wm-incy` subtree must survive cover-site
replacement. No additional listener, DNS record or reverse-proxy location is
created. Missing assets must pass byte/hash readback, not merely HTTP 200 from
the cover site's fallback.

The shared panel fields are `subIncyEnableRouting` and `subIncyRoutingRules`.
The installer passes the public source URL through the existing full-settings
API/readback/restart interface. Pinned 3x-ui emits
`incy://autorouting/onadd/<source URL>` **only for INCY User-Agent requests**.
These are panel-wide INCY fields; every future INCY subscriber on that panel
receives the same policy. Do not mix users requiring different policies on it.

## Publication and LKG

The optional `wavemesh-incy.service` is a oneshot under a dedicated non-login,
unprivileged `wavemesh-incy` account. Its hourly timer has up to 180 seconds
jitter. It can write only the public routing subtree and its private state;
panel/Builder credentials are inaccessible. No service is installed without the
explicit publisher option. Initial failure leaves INCY fields unenabled; do not
blindly rerun the installer on the now-partial node.

The publisher resolves public commit metadata for the three fixed Roscom repos,
then downloads files by those exact SHAs. It never uses a mutable raw file on a
subscription request. It verifies published checksums, bounded protobuf
structure, all referenced categories, source/revision monotonicity and eight
control decisions. Unsupported policy/DNS changes reject the candidate. A hash
from the same upstream protects consistency, not publisher authenticity.

Each accepted release has a version, profile digest and source revision manifest.
Geo files are immutable content-addressed first-party assets. All validation
finishes before publication. A single atomic `current` directory link switches
profile and manifest together; old versions remain available. Failed upstream,
malformed Geo data (even with a matching checksum), a downgrade or failed HTTPS
readback keeps/restores the previous working `current`. No second network fetch
or unsafe data is substituted after failure. Calls are bounded, TLS is verified,
redirects/proxy credentials are not used. There is no garbage collection or alert
delivery in this change; operators must budget storage and inspect failed timer
runs. Do not delete assets still referenced by clients.

INCY's profile polling interval is separate from the server timer. According to
the client contract, Autorouting binds a source URL; the default client interval
is 24 hours while its scheduler runs. Version changes are monotonic, the profile
name remains RoscomVPN, and changed Geo URLs identify new data. This does not
claim an exact iOS background execution deadline or a device-level hash check.

## DNS and third-party data

The `roscom-default-v1` policy retains the selected upstream DEFAULT: Google DoH
`8.8.8.8` via proxy, Yandex DoH `77.88.8.8` directly, the original DnsHosts, rule
order and fallback. Changes to these fixed fields require a new policy review.
DNS operators see requested names; the direct resolver sees the client's network
address. Geo downloads and profile refresh contact the chosen first-party
publisher, not GitHub or jsDelivr; no access URL, UUID or HWID is sent upstream.

Data sources:

- `hydraponique/roscomvpn-routing`, `INCY/DEFAULT.JSON`; reviewed baseline
  `ece2170860cbcfd6799f4672c504c30513243666`.
- `hydraponique/roscomvpn-geoip`, `release/geoip.dat` and `.sha256`.
- `hydraponique/roscomvpn-geosite`, `release/geosite.dat` and `.sha256`.

The baseline JSON is third-party data, not executable instructions. No separate
LICENSE was found for routing/GeoIP in the reviewed snapshots. The owner selected
their use; this records that choice and does not label them MIT. GeoSite's MIT
notice is preserved in `docs/third-party/roscom-geosite-MIT.txt` and installed
beside the public source. No VPN database, pilot receipt or personal payload is
included. Operators distributing data remain responsible for applicable terms.

## Disable and rollback

Omit both options to keep provisioning unchanged. To stop refresh on an admitted
publisher, disable its timer and let/stop its current oneshot in the authorized
maintenance window; retain `current` and referenced assets. Restoring panel
settings uses the saved two field values through the normal API, not a whole-DB
restore. On already-imported phones the source/routing selection may need an
explicit client-side restore; removing metadata alone does not guarantee that.
This change intentionally provides no automatic existing-panel migration.

## Cabinet boundary and validation

Native subscription delivery is **not proof** for the public subscription URL
copied from SaaS. Node Agent's `placement_profiles.py` reports a validated URI
list; it does not forward native body metadata or HTTP headers. SaaS reconstructs
the response from accepted URI snapshots. Its final public controller must
explicitly emit an approved, scoped Autorouting source for INCY if that route is
used. This repository change does not modify that SaaS contract or silently
enable routing for existing users. See the accompanying local boundary evidence;
do not advertise cabinet end-to-end readiness from a native fixture PASS.

Offline Linux checks:

```bash
python3 -B -m unittest discover -s tests/unit -p test_incy_routing.py -v
python3 -B tests/unit/test_native_subscription.py
bash -n install.sh scripts/00_common.sh scripts/lib/native_subscription.sh scripts/lib/incy_routing.sh
shellcheck -S warning scripts/lib/incy_routing.sh
systemd-analyze verify operations/wavemesh-incy.service operations/wavemesh-incy.timer
```

`tests/integration/test_incy_native.cjs` additionally runs the exact pinned public
panel binary in an isolated `/tmp/wm-incy-fixture.*` tree, synthetic SQLite,
loopback ports and the repository's settings helper. Supply a freshly unpacked
verified public release there via `WM_INCY_FIXTURE_HOME`; run in an offline
disposable Linux VM, never on a real node. The fixture checks INCY Autorouting,
same server identity, unchanged generic/Happ bodies and owned process cleanup.

Official formats: https://docs.incy.cc/en/autorouting/ and
https://docs.sanaei.dev/docs/config/routing-profiles/ .
