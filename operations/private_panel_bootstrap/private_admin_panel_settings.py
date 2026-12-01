"""Atomic public prestart settings core; no filesystem, service or credentials.

A future including owner must prove accepted original seed, stopped service,
custody, common lock and durable settings intent before enabling writes.
"""
import hashlib
import json
import re


class SettingsStop(RuntimeError):pass
class SettingsUnknownCommit(SettingsStop):pass


def need(condition,reason='PUBLIC_PANEL_SETTINGS_REFUSED'):
    if not condition:raise SettingsStop(reason)


def validate_policy(value,expected_operation=None):
    need(type(value) is dict and set(value)=={'schema','operationSha256','webPort'},'PUBLIC_PANEL_POLICY_SHAPE')
    need(type(value['schema']) is int and value['schema']==1,'PUBLIC_PANEL_POLICY_SCHEMA')
    need(type(value['operationSha256']) is str and re.fullmatch('[a-f0-9]{64}',value['operationSha256']) is not None,'PUBLIC_PANEL_OPERATION')
    if expected_operation is not None:need(value['operationSha256']==expected_operation,'PUBLIC_PANEL_OPERATION_BINDING')
    need(type(value['webPort']) is int and 1024<=value['webPort']<=65535,'PUBLIC_LOOPBACK_PORT_REQUIRED')
    return dict(value)


def policy_sha(value):
    return hashlib.sha256(json.dumps(validate_policy(value),sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()


def desired(value):
    value=validate_policy(value)
    # No caller-supplied listen address, subscription flag, route or extra key.
    return dict(webListen='127.0.0.1',webPort=str(value['webPort']),webBasePath='/',
                subEnable='false',subListen='127.0.0.1')


def verify_schema(connection):
    need(connection.execute("SELECT type FROM main.sqlite_master WHERE name='settings'").fetchall()==[('table',)],'SETTINGS_TABLE_REQUIRED')
    rows=connection.execute('PRAGMA main.table_xinfo(settings)').fetchall()
    need([(r[1],r[2].lower(),r[5]) for r in rows]==[('id','integer',1),('key','text',0),('value','text',0)]
         and all(r[6]==0 for r in rows),'PINNED_SETTINGS_SCHEMA_REQUIRED')
    need(not connection.execute("SELECT name FROM main.sqlite_master WHERE type='trigger' AND tbl_name='settings'").fetchall(),'SETTINGS_TRIGGER_REFUSED')
    need(not connection.execute('PRAGMA main.foreign_key_list(settings)').fetchall(),'SETTINGS_FOREIGN_KEY_REFUSED')


def inspect(connection,policy):
    verify_schema(connection);targets=desired(policy);values={};ready=True
    defaults=dict(webListen='',webPort='2053',webBasePath='/',subEnable='true',subListen='')
    for key,target in targets.items():
        rows=connection.execute('SELECT id,value FROM main.settings WHERE key=? ORDER BY id LIMIT 2',(key,)).fetchall()
        need(len(rows)<=1,'DUPLICATE_PUBLIC_SETTING_REFUSED')
        if not rows:values[key]=None;ready=False;continue
        row=rows[0]
        need(type(row[0]) is int and row[0]>0 and type(row[1]) is str,'PUBLIC_SETTING_VALUE_REFUSED')
        need(row[1] in (defaults[key],target),'UNEXPECTED_PUBLIC_SETTING_REFUSED')
        values[key]=row
        if row[1]!=target:ready=False
    return ready,values


def observe(connection,policy):
    ready,_=inspect(connection,policy)
    return 'PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY' if ready else 'PUBLIC_PANEL_POLICY_NOT_CONFIGURED_READ_ONLY'


def result(policy,status,mutations):
    return dict(status=status,mutations=mutations,userMutations=0,credentialGeneration=0,policySha256=policy_sha(policy))


def configure(connection,policy,expected_operation,*,allow_write=False):
    policy=validate_policy(policy,expected_operation)
    need(type(allow_write) is bool,'EXPLICIT_SETTINGS_WRITE_MODE_REQUIRED')
    need(not connection.in_transaction,'CALLER_SETTINGS_TRANSACTION_REFUSED')
    if not allow_write:return result(policy,observe(connection,policy),0)
    began=False;commit_started=False
    try:
        connection.execute('BEGIN IMMEDIATE');began=True
        ready,values=inspect(connection,policy)
        if ready:
            connection.rollback()
            return result(policy,'PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY',0)
        mutations=0
        for key,target in desired(policy).items():
            original=values[key]
            if original is None:
                cursor=connection.execute('INSERT INTO main.settings (key,value) VALUES (?,?)',(key,target))
            elif original[1]!=target:
                cursor=connection.execute('UPDATE main.settings SET value=? WHERE id=? AND key=? AND value=?',
                                          (target,original[0],key,original[1]))
            else:continue
            need(cursor.rowcount==1,'SINGLE_PUBLIC_SETTING_EFFECT_REQUIRED');mutations+=1
        need(1<=mutations<=5 and observe(connection,policy)=='PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY','PUBLIC_SETTINGS_POSTCONDITION_REFUSED')
        commit_started=True;connection.commit()
    except Exception:
        if commit_started:
            raise SettingsUnknownCommit('PUBLIC_SETTINGS_COMMIT_UNKNOWN_RETAIN_ORIGINAL_CONNECTION') from None
        if began and connection.in_transaction:
            try:connection.rollback()
            except Exception:pass
        raise SettingsStop('PUBLIC_SETTINGS_TRANSACTION_REFUSED_NO_REPLAY') from None
    return result(policy,'PUBLIC_PANEL_POLICY_COMMITTED',mutations)
