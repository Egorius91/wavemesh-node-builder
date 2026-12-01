"""Private first-user transaction core; no CLI, filesystem open, service, or entropy.

The including operator must establish the actual owner grant, source/binary pins,
fresh owned database, stopped service, writer flock, inode/mode custody, private
Go-worker protocol and durable original operation intent BEFORE calling write.
This module never reads the plaintext credential file or generates credentials.
"""
import hmac
import re
import sqlite3


class SeedStop(RuntimeError):
    pass


class SeedUnknownCommit(SeedStop):
    pass


def need(condition, reason):
    if not condition:
        raise SeedStop(reason)


def validate_protocol(value, expected_operation):
    need(type(value) is dict and set(value) == {'schema','operationSha256','username','bcrypt'}, 'PRIVATE_PROTOCOL_REFUSED')
    need(type(value['schema']) is int and value['schema'] == 1, 'PRIVATE_PROTOCOL_REFUSED')
    need(isinstance(expected_operation,str) and re.fullmatch('[a-f0-9]{64}',expected_operation), 'PUBLIC_OPERATION_REFUSED')
    need(type(value['operationSha256']) is str and re.fullmatch('[a-f0-9]{64}',value['operationSha256'])
         and hmac.compare_digest(value['operationSha256'],expected_operation), 'OPERATION_BINDING_REFUSED')
    need(type(value['username']) is str and re.fullmatch(r'wm-edis-[A-Za-z0-9_-]{22}',value['username']), 'PRIVATE_PROTOCOL_REFUSED')
    need(type(value['bcrypt']) is str and re.fullmatch(r'\$2a\$10\$[./A-Za-z0-9]{53}',value['bcrypt']), 'PRIVATE_PROTOCOL_REFUSED')


def verify_schema(connection):
    kind=connection.execute("SELECT type FROM main.sqlite_master WHERE name='users'").fetchall()
    need(kind == [('table',)], 'USER_SCHEMA_REFUSED')
    columns=connection.execute('PRAGMA main.table_xinfo(users)').fetchall()
    # Exact pinned model.User: Id, Username, Password, LoginEpoch(default0).
    expected=[('id','integer',1),('username','text',0),('password','text',0),('login_epoch','integer',0)]
    need([(r[1],r[2].lower(),r[5]) for r in columns] == expected
         and all(r[6] == 0 for r in columns), 'USER_SCHEMA_REFUSED')
    need(str(columns[3][4]).strip("'\"() ") == '0', 'USER_SCHEMA_REFUSED')
    need(not connection.execute("SELECT name FROM main.sqlite_master WHERE type='trigger' AND tbl_name='users'").fetchall(),
         'USER_TRIGGER_REFUSED')


def observe(connection, protocol):
    verify_schema(connection)
    rows=connection.execute('SELECT id,username,password,login_epoch FROM main.users ORDER BY id LIMIT 2').fetchall()
    need(len(rows) <= 1, 'MULTIPLE_USERS_REFUSED')
    if rows:
        row=rows[0]
        need(row[0] == 1 and type(row[1]) is str and type(row[2]) is str and row[3] == 0
             and hmac.compare_digest(row[1],protocol['username']) and hmac.compare_digest(row[2],protocol['bcrypt']),
             'EXISTING_USER_OR_EPOCH_REFUSED')
        return 'ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY'
    # An empty table after an earlier user was deleted is not fresh bootstrap.
    if connection.execute("SELECT 1 FROM main.sqlite_master WHERE name='sqlite_sequence' AND type='table'").fetchone():
        sequence=connection.execute("SELECT seq FROM main.sqlite_sequence WHERE name='users'").fetchall()
        need(not sequence or sequence == [(0,)], 'PRIOR_USER_HISTORY_REFUSED')
    return 'EMPTY_FRESH_USERS_READ_ONLY'


def seed(connection, protocol, expected_operation, *, allow_write=False):
    validate_protocol(protocol,expected_operation)
    need(type(allow_write) is bool, 'EXPLICIT_WRITE_MODE_REQUIRED')
    need(not connection.in_transaction, 'CALLER_TRANSACTION_REFUSED')
    if not allow_write:
        state=observe(connection,protocol)
        return dict(status=state,mutations=0,credentialGeneration=0)
    began=False
    commit_started=False
    try:
        connection.execute('BEGIN IMMEDIATE')
        began=True
        state=observe(connection,protocol)
        if state == 'ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY':
            connection.rollback()
            return dict(status=state,mutations=0,credentialGeneration=0)
        connection.execute('INSERT INTO main.users (username,password,login_epoch) VALUES (?,?,0)',
                           (protocol['username'],protocol['bcrypt']))
        need(observe(connection,protocol) == 'ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY', 'INSERT_READBACK_REFUSED')
        commit_started=True
        connection.commit()
    except Exception:
        if commit_started:
            # Never guess whether COMMIT took effect or repeat the INSERT. The
            # caller retains its original connection/process and reconciles it.
            raise SeedUnknownCommit('PRIVATE_ADMIN_COMMIT_UNKNOWN_RECONCILE_ORIGINAL') from None
        if began and connection.in_transaction:
            try:
                connection.rollback()
            except sqlite3.Error:
                raise SeedStop('PRIVATE_ADMIN_ROLLBACK_NOT_PROVEN') from None
        raise SeedStop('PRIVATE_ADMIN_INSERT_REFUSED') from None
    return dict(status='PRIVATE_ADMIN_COMMITTED',mutations=1,credentialGeneration=0)
