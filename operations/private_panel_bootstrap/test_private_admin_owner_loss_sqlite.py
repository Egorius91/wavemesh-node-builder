"""Real Windows child death and synthetic SQLite/WAL; no Linux custody claim.

Journal process references below remain synthetic Linux-format fixtures. Native
owner-absence admission and a complete recovery reader are not exercised here.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
import uuid

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('owner_loss_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(s);s.loader.exec_module(value);return value
seed=load('private_admin_sqlite');r=load('test_private_admin_recovery_journal')
PROTOCOL=dict(schema=1,operationSha256=r.b.OP,username='wm-edis-'+'A'*22,bcrypt='$2a$10$'+'A'*53)
CHILDREN=[];DIRECTORIES=[]


def synthetic_owner(phase,path):
    path=Path(path)
    assert path.is_absolute() and path.resolve(strict=True)==path and path.name=='x-ui.db'
    assert path.parent.parent==HERE and path.parent.name.startswith('synthetic-owner-loss-')
    assert not path.is_symlink() and not path.parent.is_symlink()
    assert phase in ('before-begin','uncommitted','commit','foreign-commit')
    connection=sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=2)
    assert connection.execute('PRAGMA journal_mode').fetchone()==('wal',)
    connection.execute('PRAGMA synchronous=FULL');connection.execute('PRAGMA wal_autocheckpoint=0')
    if phase=='uncommitted':
        connection.execute('BEGIN IMMEDIATE')
        connection.execute('INSERT INTO users(username,password,login_epoch) VALUES (?,?,0)',(PROTOCOL['username'],PROTOCOL['bcrypt']))
        assert connection.in_transaction
    elif phase in ('commit','foreign-commit'):
        protocol=PROTOCOL if phase=='commit' else dict(PROTOCOL,bcrypt='$2a$10$'+'B'*53)
        assert seed.seed(connection,protocol,r.b.OP,allow_write=True)['mutations']==1
    # Deliberately skip connection.close/normal interpreter cleanup. No result
    # receipt or private protocol is printed. The parent retains its Popen.
    os._exit(0)


class OwnerLossSqliteTests(unittest.TestCase):
    def setUp(self):
        self.root=HERE/('synthetic-owner-loss-'+uuid.uuid4().hex);self.root.mkdir()
        self.path=self.root/'x-ui.db';self.connections=[];self.children=[];DIRECTORIES.append(self.root)
        self.addCleanup(self.cleanup_owned)
        connection=sqlite3.connect(self.path,isolation_level=None)
        try:
            self.assertEqual(connection.execute('PRAGMA journal_mode=WAL').fetchone(),('wal',))
            connection.execute('CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,password TEXT,login_epoch INTEGER DEFAULT 0)')
            self.assertEqual(connection.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone(),(0,0,0))
        finally:connection.close()

    def owner(self,phase):
        child=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--synthetic-owner',phase,str(self.path)],
            cwd=HERE,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.children.append(child);CHILDREN.append(child);stdout,stderr=child.communicate(timeout=10)
        self.assertEqual(child.returncode,0,'synthetic owner did not exit successfully')
        self.assertEqual(stdout,b'');self.assertEqual(stderr,b'')
        return child

    def read_only(self,*,immutable_negative_oracle=False):
        uri=self.path.as_uri()+'?mode=ro'+('&immutable=1' if immutable_negative_oracle else '')
        connection=sqlite3.connect(uri,uri=True,isolation_level=None,timeout=2);self.connections.append(connection)
        connection.execute('PRAGMA query_only=ON')
        before=connection.total_changes;state=seed.seed(connection,PROTOCOL,r.b.OP)['status']
        self.assertEqual(connection.total_changes,before);self.assertFalse(connection.in_transaction)
        return state

    def record_observation(self,state,*,unknown=False):
        value=r.b.journal(*(('intent','connection','result') if unknown else ('intent','connection')))
        before=copy.deepcopy(value.private.values)
        value.write('database.recovery.json',r.recovery(state))
        for key,row in before.items():self.assertEqual(value.private.values[key],row)
        if not unknown:self.assertNotIn('database.result.json',value.private.values)
        classification=value.observe_original('database')
        self.assertNotIn('KNOWN_COMMITTED',classification);self.assertNotIn('KNOWN_NOT_COMMITTED',classification)
        self.assertTrue(classification.endswith('NO_WRITE_AUTHORITY'))
        return value

    def cleanup_owned(self):
        for child in self.children:
            if child.poll() is None:child.terminate();child.wait(timeout=10)
            self.assertIsNotNone(child.poll())
            for pipe in (child.stdout,child.stderr):
                if pipe is not None:pipe.close()
        for connection in reversed(self.connections):connection.close()
        self.assertEqual(self.root.resolve().parent,HERE.resolve())
        self.assertTrue(self.root.name.startswith('synthetic-owner-loss-'));self.assertFalse(self.root.is_symlink())
        entries=list(self.root.iterdir());self.assertTrue({p.name for p in entries}<={'x-ui.db','x-ui.db-wal','x-ui.db-shm','x-ui.db-journal'})
        for path in entries:
            self.assertFalse(path.is_symlink());self.assertTrue(path.is_file());self.assertEqual(path.parent,self.root)
            path.unlink()
        self.root.rmdir()

    def test_owner_died_before_begin_missing_result_stays_missing(self):
        self.owner('before-begin');state=self.read_only();self.assertEqual(state,r.EMPTY)
        self.record_observation(state)

    def test_owner_died_with_uncommitted_insert_unknown_stays_unknown(self):
        self.owner('uncommitted');state=self.read_only();self.assertEqual(state,r.EMPTY)
        value=self.record_observation(state,unknown=True)
        self.assertEqual(value.read('database.result.json')['outcome'],'UNKNOWN')

    def test_committed_orphan_wal_visible_but_no_fabricated_original_result(self):
        self.owner('commit');wal=self.root/'x-ui.db-wal';self.assertGreater(wal.stat().st_size,32)
        self.assertEqual(self.read_only(immutable_negative_oracle=True),r.EMPTY)
        state=self.read_only();self.assertEqual(state,r.MATCH);self.record_observation(state)

    def test_competing_matching_writer_does_not_prove_original_commit(self):
        original=self.owner('before-begin');competitor=self.owner('commit')
        self.assertIsNot(original,competitor);self.assertIsNotNone(original.poll());self.assertIsNotNone(competitor.poll())
        state=self.read_only();self.assertEqual(state,r.MATCH)
        value=self.record_observation(state,unknown=True)
        self.assertEqual(value.read('database.result.json')['outcome'],'UNKNOWN')

    def test_foreign_verifier_refuses_without_recovery_receipt(self):
        self.owner('foreign-commit');value=r.b.journal('intent','connection','result')
        before=copy.deepcopy(value.private.values)
        with self.assertRaises(seed.SeedStop):self.read_only()
        self.assertEqual(value.private.values,before);self.assertNotIn('database.recovery.json',value.private.values)


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--synthetic-owner':synthetic_owner(sys.argv[2],sys.argv[3])
    else:
        program=unittest.main(verbosity=2,exit=False)
        print(json.dumps(dict(platform=sys.platform,tests=program.result.testsRun,childrenStarted=len(CHILDREN),
            allChildProcessesTerminal=all(c.poll() is not None for c in CHILDREN),
            allChildPipeHandlesClosed=all(c.stdout.closed and c.stderr.closed for c in CHILDREN),
            fixtureDirectories=len(DIRECTORIES),allOwnFixtureDirectoriesRemoved=all(not p.exists() for p in DIRECTORIES),
            actualLinuxOwnerAbsenceVerified=False,completeRecoveryReaderExercised=False)))
        sys.exit(0 if program.result.wasSuccessful() else 1)
