"""Actual synthetic SQLite/WAL prestart-policy transactions; no panel/service."""
import copy
import importlib.util
from pathlib import Path
import sqlite3
import unittest
import uuid

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('public_settings_core',HERE/'private_admin_panel_settings.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
OP='a'*64;POLICY=dict(schema=1,operationSha256=OP,webPort=21553)


class Proxy:
    def __init__(self,connection,*,fail_write=None,commit_after=None):
        self.connection=connection;self.fail_write=fail_write;self.commit_after=commit_after;self.writes=0
    def __getattr__(self,name):return getattr(self.connection,name)
    def execute(self,sql,args=()):
        if sql.startswith(('INSERT INTO main.settings','UPDATE main.settings')):
            self.writes+=1
            if self.writes==self.fail_write:raise sqlite3.OperationalError('synthetic write failure')
        return self.connection.execute(sql,args)
    def commit(self):
        if self.commit_after is not None:
            if self.commit_after:self.connection.commit()
            raise sqlite3.OperationalError('synthetic lost COMMIT reply')
        return self.connection.commit()


class PanelSettingsTests(unittest.TestCase):
    def setUp(self):
        self.root=HERE/('synthetic-panel-settings-'+uuid.uuid4().hex);self.root.mkdir()
        self.path=self.root/'x-ui.db';self.connections=[];self.addCleanup(self.cleanup_owned)
        self.connection=self.keep(sqlite3.connect(self.path,isolation_level=None))
        self.assertEqual(self.connection.execute('PRAGMA journal_mode=WAL').fetchone(),('wal',))
        self.connection.execute('CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,password TEXT,login_epoch INTEGER DEFAULT 0)')
        self.connection.execute("INSERT INTO users(username,password) VALUES ('synthetic-admin','synthetic-verifier')")
        self.connection.execute('CREATE TABLE settings(id INTEGER PRIMARY KEY AUTOINCREMENT,key TEXT,value TEXT)')
        self.connection.execute('CREATE INDEX idx_settings_key ON settings(key)')
        self.users=self.connection.execute('SELECT * FROM users').fetchall()

    def keep(self,c):self.connections.append(c);return c
    def reader(self):
        c=self.keep(sqlite3.connect(self.path.as_uri()+'?mode=ro',uri=True,isolation_level=None,timeout=.1))
        c.execute('PRAGMA query_only=ON');return c
    def configure(self,c=None,**kwargs):return m.configure(self.connection if c is None else c,POLICY,OP,**kwargs)
    def rows(self):return self.connection.execute('SELECT id,key,value FROM settings ORDER BY id').fetchall()
    def assert_user_unchanged(self):self.assertEqual(self.connection.execute('SELECT * FROM users').fetchall(),self.users)
    def cleanup_owned(self):
        for c in reversed(self.connections):c.close()
        self.assertEqual(self.root.resolve().parent,HERE.resolve());self.assertTrue(self.root.name.startswith('synthetic-panel-settings-'))
        self.assertFalse(self.root.is_symlink());children=list(self.root.iterdir())
        self.assertTrue({c.name for c in children}<={'x-ui.db','x-ui.db-wal','x-ui.db-shm','x-ui.db-journal'})
        for child in children:
            self.assertFalse(child.is_symlink());self.assertTrue(child.is_file());self.assertEqual(child.parent,self.root);child.unlink()
        self.root.rmdir()

    def test_default_is_read_only_without_inserting_settings(self):
        before=self.connection.total_changes;out=self.configure()
        self.assertEqual(out,m.result(POLICY,'PUBLIC_PANEL_POLICY_NOT_CONFIGURED_READ_ONLY',0))
        self.assertEqual(self.connection.total_changes,before);self.assertEqual(self.rows(),[]);self.assert_user_unchanged()

    def test_one_atomic_policy_writes_only_five_fixed_keys(self):
        out=self.configure(allow_write=True)
        self.assertEqual(out,m.result(POLICY,'PUBLIC_PANEL_POLICY_COMMITTED',5))
        self.assertEqual(dict((r[1],r[2]) for r in self.rows()),m.desired(POLICY));self.assert_user_unchanged()
        self.assertEqual(m.observe(self.reader(),POLICY),'PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY')

    def test_pinned_defaults_are_updated_by_id_without_duplicate_keys(self):
        defaults=dict(webListen='',webPort='2053',webBasePath='/',subEnable='true',subListen='')
        self.connection.executemany('INSERT INTO settings(key,value) VALUES (?,?)',defaults.items())
        before={r[1]:r[0] for r in self.rows()};out=self.configure(allow_write=True)
        self.assertEqual(out['mutations'],4);self.assertEqual({r[1]:r[0] for r in self.rows()},before);self.assert_user_unchanged()

    def test_matching_policy_is_observation_not_new_commit(self):
        self.configure(allow_write=True);before=self.connection.total_changes
        self.assertEqual(self.configure(allow_write=True),m.result(POLICY,'PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY',0))
        self.assertEqual(self.connection.total_changes,before);self.assertFalse(self.connection.in_transaction)

    def test_partial_already_safe_values_only_insert_missing_keys(self):
        self.connection.executemany('INSERT INTO settings(key,value) VALUES (?,?)',[('webBasePath','/'),('webPort','21553')])
        out=self.configure(allow_write=True);self.assertEqual(out['mutations'],3);self.assertEqual(len(self.rows()),5)

    def test_policy_is_exact_public_shape_and_binds_operation(self):
        for value in (dict(POLICY,webListen='0.0.0.0'),dict(POLICY,password='private'),dict(POLICY,schema=True),
                      dict(POLICY,webPort=True),dict(POLICY,webPort=1023),dict(POLICY,webPort=65536),
                      dict(POLICY,operationSha256='b'*64),dict(POLICY,operationSha256='A'*64)):
            with self.assertRaises(m.SettingsStop):m.configure(self.connection,value,OP,allow_write=True)
        self.assertEqual(self.rows(),[]);self.assertFalse(self.connection.in_transaction)

    def test_non_boolean_write_mode_and_callers_active_transaction_refuse(self):
        with self.assertRaises(m.SettingsStop):self.configure(allow_write=1)
        self.connection.execute('BEGIN IMMEDIATE')
        with self.assertRaisesRegex(m.SettingsStop,'CALLER_SETTINGS_TRANSACTION'):self.configure(allow_write=True)
        self.assertTrue(self.connection.in_transaction);self.connection.rollback()

    def test_duplicate_setting_refuses_without_repair(self):
        self.connection.executemany('INSERT INTO settings(key,value) VALUES (?,?)',[('webListen',''),('webListen','127.0.0.1')])
        before=self.rows()
        with self.assertRaises(m.SettingsStop):self.configure(allow_write=True)
        self.assertEqual(self.rows(),before);self.assert_user_unchanged()

    def test_unexpected_public_value_refuses_without_value_in_error(self):
        sentinel='SYNTHETIC_UNEXPECTED_PRIVATE_PATH'
        self.connection.execute('INSERT INTO settings(key,value) VALUES (?,?)',('webBasePath',sentinel));before=self.rows()
        with self.assertRaises(m.SettingsStop) as error:self.configure(allow_write=True)
        self.assertNotIn(sentinel,str(error.exception));self.assertEqual(self.rows(),before)

    def test_unrelated_settings_and_user_are_preserved(self):
        self.connection.execute("INSERT INTO settings(key,value) VALUES ('syntheticUnrelated','sentinel')")
        self.configure(allow_write=True)
        self.assertEqual(self.connection.execute("SELECT value FROM settings WHERE key='syntheticUnrelated'").fetchall(),[('sentinel',)])
        self.assert_user_unchanged()

    def test_trigger_cannot_change_private_user(self):
        self.connection.execute("CREATE TRIGGER foreign_settings AFTER INSERT ON settings BEGIN UPDATE users SET password='changed'; END")
        with self.assertRaises(m.SettingsStop):self.configure(allow_write=True)
        self.assertEqual(self.rows(),[]);self.assert_user_unchanged()

    def test_schema_or_foreign_key_drift_refuses(self):
        self.connection.execute('ALTER TABLE settings ADD COLUMN hidden_other TEXT')
        with self.assertRaises(m.SettingsStop):self.configure(allow_write=True)
        self.connection.execute('DROP TABLE settings')
        self.connection.execute('CREATE TABLE settings(id INTEGER PRIMARY KEY AUTOINCREMENT,key TEXT REFERENCES users(username),value TEXT)')
        with self.assertRaises(m.SettingsStop):self.configure(allow_write=True)
        self.assert_user_unchanged()

    def test_temp_table_cannot_shadow_unsafe_main_settings(self):
        self.connection.execute("INSERT INTO main.settings(key,value) VALUES ('webListen','0.0.0.0')")
        self.connection.execute('CREATE TEMP TABLE settings(id INTEGER PRIMARY KEY,key TEXT,value TEXT)')
        self.connection.executemany('INSERT INTO temp.settings(key,value) VALUES (?,?)',m.desired(POLICY).items())
        with self.assertRaises(m.SettingsStop):self.configure(allow_write=True)
        self.assertEqual(self.connection.execute('SELECT value FROM main.settings').fetchall(),[('0.0.0.0',)])

    def test_failure_after_first_write_rolls_back_whole_policy(self):
        proxy=Proxy(self.connection,fail_write=2);before=self.rows()
        with self.assertRaises(m.SettingsStop):self.configure(proxy,allow_write=True)
        self.assertEqual(proxy.writes,2);self.assertEqual(self.rows(),before);self.assertFalse(self.connection.in_transaction);self.assert_user_unchanged()

    def test_lost_reply_after_real_commit_is_unknown_but_wal_reader_matches(self):
        proxy=Proxy(self.connection,commit_after=True)
        with self.assertRaises(m.SettingsUnknownCommit):self.configure(proxy,allow_write=True)
        self.assertEqual(proxy.writes,5);self.assertFalse(self.connection.in_transaction)
        self.assertEqual(m.observe(self.reader(),POLICY),'PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY');self.assert_user_unchanged()

    def test_commit_failure_with_active_transaction_is_not_rolled_back_or_empty_final(self):
        proxy=Proxy(self.connection,commit_after=False)
        with self.assertRaises(m.SettingsUnknownCommit):self.configure(proxy,allow_write=True)
        self.assertTrue(self.connection.in_transaction)
        self.assertEqual(m.observe(self.reader(),POLICY),'PUBLIC_PANEL_POLICY_NOT_CONFIGURED_READ_ONLY')
        self.assertEqual(m.observe(self.connection,POLICY),'PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY')
        self.connection.rollback();self.assertEqual(self.rows(),[]);self.assert_user_unchanged()

    def test_query_only_connection_cannot_apply_policy(self):
        with self.assertRaises(m.SettingsStop):self.configure(self.reader(),allow_write=True)
        self.assertEqual(self.rows(),[]);self.assert_user_unchanged()


if __name__=='__main__':unittest.main(verbosity=2)
