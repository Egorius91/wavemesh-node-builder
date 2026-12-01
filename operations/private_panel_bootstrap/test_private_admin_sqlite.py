"""Actual SQLite tests on synthetic local databases; no real password or host."""
import copy
import importlib.util
from pathlib import Path
import sqlite3
import unittest

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('private_sqlite_under_test',HERE/'private_admin_sqlite.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
OP='a'*64
PROTOCOL=dict(schema=1,operationSha256=OP,username='wm-edis-'+'A'*22,bcrypt='$2a$10$'+'A'*53)


def database():
    connection=sqlite3.connect(':memory:',isolation_level=None)
    connection.execute('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password TEXT, login_epoch INTEGER DEFAULT 0)')
    return connection


class PrivateSeedTests(unittest.TestCase):
    def setUp(self):self.connection=database()
    def tearDown(self):self.connection.close()

    def test_default_is_select_only_and_never_inserts(self):
        before=self.connection.total_changes
        self.assertEqual(m.seed(self.connection,PROTOCOL,OP)['status'],'EMPTY_FRESH_USERS_READ_ONLY')
        self.assertEqual(self.connection.total_changes,before)
        self.assertEqual(self.connection.execute('SELECT count(*) FROM users').fetchone(),(0,))

    def test_one_insert_and_later_idempotent_observation(self):
        result=m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.assertEqual(result,dict(status='PRIVATE_ADMIN_COMMITTED',mutations=1,credentialGeneration=0))
        before=self.connection.total_changes
        self.assertEqual(m.seed(self.connection,PROTOCOL,OP,allow_write=True)['mutations'],0)
        self.assertEqual(self.connection.total_changes,before)
        self.assertEqual(self.connection.execute('SELECT id,username,password,login_epoch FROM users').fetchall(),
            [(1,PROTOCOL['username'],PROTOCOL['bcrypt'],0)])

    def test_foreign_existing_user_never_rotated_or_overwritten(self):
        self.connection.execute("INSERT INTO users(username,password) VALUES ('existing','synthetic-original-verifier')")
        before=self.connection.execute('SELECT * FROM users').fetchall()
        with self.assertRaises(m.SeedStop):m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.assertEqual(self.connection.execute('SELECT * FROM users').fetchall(),before)

    def test_deleted_user_history_is_not_fresh(self):
        self.connection.execute("INSERT INTO users(username,password) VALUES ('old','synthetic')")
        self.connection.execute('DELETE FROM users')
        with self.assertRaises(m.SeedStop):m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.assertEqual(self.connection.execute('SELECT count(*) FROM users').fetchone(),(0,))

    def test_advanced_login_epoch_is_not_bootstrap(self):
        m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.connection.execute('UPDATE users SET login_epoch=1')
        with self.assertRaises(m.SeedStop):m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.assertEqual(self.connection.execute('SELECT login_epoch FROM users').fetchone(),(1,))

    def test_private_password_field_and_bad_binding_rejected_before_sql(self):
        for value,operation in ((dict(PROTOCOL,password='SYNTHETIC_PRIVATE_SENTINEL'),OP),(PROTOCOL,'b'*64),
                                (dict(PROTOCOL,operationSha256='é'*64),OP)):
            with self.assertRaises(m.SeedStop) as error:m.seed(self.connection,value,operation,allow_write=True)
            self.assertNotIn('SYNTHETIC_PRIVATE_SENTINEL',str(error.exception))
        self.assertEqual(self.connection.total_changes,0)

    def test_schema_or_trigger_drift_stops_before_insert(self):
        self.connection.execute('CREATE TRIGGER foreign_trigger AFTER INSERT ON users BEGIN SELECT 1; END')
        with self.assertRaises(m.SeedStop):m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.connection.execute('DROP TRIGGER foreign_trigger')
        self.connection.execute('ALTER TABLE users ADD COLUMN unexpected TEXT')
        with self.assertRaises(m.SeedStop):m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.assertEqual(self.connection.total_changes,0)

    def test_caller_transaction_and_implicit_write_value_refused(self):
        with self.assertRaises(m.SeedStop):m.seed(self.connection,PROTOCOL,OP,allow_write=1)
        self.connection.execute('BEGIN')
        with self.assertRaises(m.SeedStop):m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.assertTrue(self.connection.in_transaction)

    def test_two_different_bootstraps_cannot_both_win(self):
        m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        other=dict(PROTOCOL,username='wm-edis-'+'B'*22,bcrypt='$2a$10$'+'B'*53)
        with self.assertRaises(m.SeedStop):m.seed(self.connection,other,OP,allow_write=True)
        self.assertEqual(self.connection.execute('SELECT count(*) FROM users').fetchone(),(1,))

    def test_temporary_table_cannot_shadow_the_real_user_store(self):
        self.connection.execute("INSERT INTO main.users(username,password) VALUES ('existing','synthetic-original-verifier')")
        self.connection.execute('CREATE TEMP TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password TEXT, login_epoch INTEGER DEFAULT 0)')
        with self.assertRaises(m.SeedStop):m.seed(self.connection,PROTOCOL,OP,allow_write=True)
        self.assertEqual(self.connection.execute('SELECT username FROM main.users').fetchall(),[('existing',)])
        self.assertEqual(self.connection.execute('SELECT count(*) FROM temp.users').fetchone(),(0,))

    def test_lost_commit_reply_is_unknown_and_reconciles_without_second_insert(self):
        original=self.connection
        class LostCommitReply:
            def __getattr__(self,name):return getattr(original,name)
            def commit(self):
                original.commit()
                raise sqlite3.OperationalError('SYNTHETIC_PRIVATE_SENTINEL')
        with self.assertRaises(m.SeedUnknownCommit) as error:
            m.seed(LostCommitReply(),PROTOCOL,OP,allow_write=True)
        self.assertNotIn('SYNTHETIC_PRIVATE_SENTINEL',str(error.exception))
        before=original.total_changes
        self.assertEqual(m.seed(original,PROTOCOL,OP)['status'],'ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY')
        self.assertEqual(original.total_changes,before)


if __name__=='__main__':unittest.main(verbosity=2)
