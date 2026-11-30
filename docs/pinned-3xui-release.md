# Import a pinned local 3X-UI release

The operator can select a local Linux amd64 release instead of resolving a GitHub
release. Set all four public inputs before starting the existing installer:

```sh
export XUI_REQUIRE_PINNED_RELEASE=true
export XUI_RELEASE_ARCHIVE=/var/lib/wavemesh/staging/x-ui-linux-amd64.tar.gz
export XUI_RELEASE_ARCHIVE_SHA256=<trusted-archive-sha256>
export XUI_PANEL_SHA256=<trusted-panel-sha256>
export XUI_XRAY_SHA256=<trusted-xray-sha256>
```

Supply these hashes from the reviewed release receipt, independently of the
transported archive. The input must be a root-owned regular file, one link,
with no group/other write permission. Import supports plain USTAR gzip packages
with `x-ui/x-ui` and `x-ui/bin/xray-linux-amd64`. It rejects extensions, links,
special files, duplicate/unsafe paths and bounded-size violations before extraction.
It stages a private snapshot and normalizes ownership/modes without executing any
packaged program. Public staging files remain under the returned private temporary
directory for the operator's acceptance/cleanup; it contains no installer secrets.

A partial pin set, invalid required-mode value, wrong archive or binary hash fails
without querying or falling back to upstream. With pinned mode selected, an existing
panel must already match both binary hashes; a mismatch stops before initial DB/config
seeding. Fresh installation verifies installed binary hashes before writing the
service/manager or seeding configuration. Existing upstream resolution remains
available when no pinned input is selected and required mode is false.

Source validation does not authorize installing on a server or prove package/service
runtime behavior. Native acceptance must use a fresh isolated Linux environment and
then the separately authorized target/rollback/cleanup plan. Do not substitute the
vendor updater for a pinned package rollout.

Checks: `python3 -B tests/unit/test_pinned_xui_archive.py`; native Linux/root synthetic
wiring check: `sudo bash tests/unit/test_xui_pinned_release.sh`. The latter never runs
an ELF or systemd command. Keep the existing native artifact-custody checks.
