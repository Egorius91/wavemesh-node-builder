# Exit peer creation: single writer and recovery

This applies to `wavemesh exit peer create`, not repair. Schedule creation only
when Builder is the sole writer to the target 3X-UI inventory, the managed nginx
configuration and its relay-port range, from before the first snapshot until the
transaction finishes. Exclude direct panel UI/API clients and background jobs
that write these surfaces. If isolation is not verifiable, do not run the
command. This change is not approval to deploy it.

The Builder lock is acquired before panel access and immediately rejects a
second cooperating Builder process. It cannot stop a direct panel writer. Two
pre-ADD reads validate the saved peers and candidate and reject visible ID,
name, path and port conflicts before a panel write. The command records a
durable intent, sends one ADD (never an UPDATE), verifies the one new inbound,
and rereads the inventory before publishing local configuration and the
manifest. It compares old records on both read-backs, excluding traffic
counters and calculated client statistics. The stock 3X-UI 3.12.0 omission
of a requested empty `flow` is accepted only for the new native relay;
`null`, wrong types, and missing nonempty `flow` are rejected.

These are checks of observed snapshots, not a 3X-UI conditional write or a
transaction spanning panel, nginx and the filesystem. Changes between the last
pre-ADD snapshot and ADD can be detected later, not prevented by the lock.
Changes after the last read-back, changes made and reverted between reads, and
changes outside the exposed inventory can go undetected. The tests deliberately
exercise both pre- and post-dispatch drift. No read can prove concurrent writer
isolation. TLS, client imports, production traffic, and a live migration are
outside these tests.

On a confirmed pre-dispatch failure, the transaction closes without restoring
a snapshot. After dispatch, if the response or subsequent checks are uncertain,
do not retry and do not restore the entire panel database. The fenced transaction
preserves the evidence; nginx may already contain the new route if drift is
detected at the final read-back, but no manifest is issued in that case. Inspect
the transaction, panel row and clients, saved configuration, nginx and listener
state read-only under operator custody. Do not remove the fence, delete a row,
or generate a replacement peer as part of this check. Escalate any targeted
reconciliation after identities and ownership are confirmed. If the manifest
file itself cannot be published with a known outcome, inspect its presence and
ownership under the same restriction; never overwrite it.
