# Private panel bootstrap

Source candidate for the pinned 3x-ui v3.11.0 / Xray pair. This directory is not
wired into the production installer. Source/portable tests and a cross build do
not establish Linux execution or beta readiness.

The credential helper creates one private record using CSPRNG and bcrypt. Python
receives only its username/verifier projection. Initialization, user seed and
public settings each retain their original process or SQL connection and separate
immutable receipts. A matching database row cannot establish an unknown original
COMMIT after owner death. The native post-death SQL reader remains unfinished.

The service owner keeps the common lock and binds the root-owned installed unit,
InvocationID, PID birth, executable digest, database inode and loopback listener.
Only an accepted original start can lead to controlled restart or stop. A saved
receipt cannot authorize another start or login.

The private Go login mode reads the retained original credential descriptor and
checks its accepted verifier projection in memory. It uses CSRF, a memory-only
cookie jar, one login POST and a protected empty-inbounds GET. Each fresh numeric
IPv4 loopback connection waits on a private parent pipe until Python verifies the
server socket's four-tuple in the expected panel process. No password, cookie,
token or response body is exported. Fixed native HTTP failure exit codes are
74 (CSRF), 75 (login) and 76 (protected read); they never authorize replay.

`native_private_bootstrap_fixture.sh` and `.py` are only for a newly admitted,
fresh disposable offline VM named `wm-local-test`. They invoke the actual Builder
pinned importer/install-files functions, then prepare the private unit and run
credential → InitDB → seed/settings → start/login → restart/login → own stop.
They refuse by default. The including host runner must independently bind the
actual owner grant, source/input hashes, VM lease, resources, deadline and cleanup.
They must never be used as an EDIS deployment command.

The fixture requires all canonical installation targets absent before import.
It preserves failed/UNKNOWN receipts. Guest PASS still requires the host to prove
the original VM/processes closed and the owned overlay discarded. Private
credential/database/log files stay solely inside that disposable overlay. Panel
file logs are private because this pinned version's file backend always logs
DEBUG, independently of console level.

The existing mandatory Python CI loop discovers this suite through
`tests/unit/test_private_panel_bootstrap.py`; Go tests and Linux build run in the
same existing job. Native kernel/service/FD custody needs its separate VM proof.
