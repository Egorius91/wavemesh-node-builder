#!/usr/bin/env python3
"""Explicit Web image transaction; no default action, implicit rollback or retry.

The including operator owns grant/artifact/API acceptance and public route proof.
Private state is native evidence, never a portable authorization document.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

STAGE = Path(__file__).resolve().parent
STATE_ROOT = Path('/var/lib/wavevpn-staging-deployments')
DNS_FIELDS = ('Dns', 'DnsOptions', 'DnsSearch')
PRESTART_SHA256 = '0793202f9428b11bac12394957ca88fee98bf79284c8a1be85a7e89ccb753032'
SAFE_PATH = '/usr/bin:/bin:/usr/sbin:/sbin'


class Stop(RuntimeError):
    pass


def need(value):
    if not value:
        raise Stop('WEB_TRANSACTION_STOP_RECONCILE')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def require_prestart():
    # Bind the exact validator, including its explicit service-role contract.
    # A locally overlaid similar helper cannot silently admit publication/use.
    # Git text export normalizes this Windows working copy's CRLF to LF. Bind
    # only that known canonical derivative, never a merely similar helper.
    raw = (STAGE / 'verify-api-prestart-runtime-contract.py').read_bytes().replace(b'\r\n', b'\n')
    need(hashlib.sha256(raw).hexdigest()
         == PRESTART_SHA256)


def process_environment():
    result = dict(os.environ, PATH=SAFE_PATH)
    for name in ('BASH_ENV', 'ENV'):
        result.pop(name, None)
    return result


def require_local_daemon():
    # Same target invariant as the fixed owner operator, without repinning it.
    need(not os.environ.get('DOCKER_HOST') and not os.environ.get('DOCKER_CONTEXT'))
    for args, expected in ((['context', 'show'], b'default'),
            (['context', 'inspect', 'default', '--format', '{{(index .Endpoints "docker").Host}}'],
             b'unix:///var/run/docker.sock')):
        result = subprocess.run(['/usr/bin/docker', *args], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False, env=process_environment())
        need(result.returncode == 0 and result.stdout.strip() == expected)


def load_snapshot():
    spec = importlib.util.spec_from_file_location('web_snapshot', STAGE / 'write-api-rollback-override.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def process_ref(pid):
    # The start tick distinguishes reuse. Missing spawn acknowledgement is STOP.
    raw = Path('/proc') / str(pid) / 'stat'
    return dict(pid=pid, bootId=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                startTicks=int(raw.read_text().rsplit(')', 1)[1].split()[19]))


class Private:
    def __init__(self, path, *, create=False):
        self.path = Path(path)
        parent = self.path.parent.lstat()
        need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and parent.st_gid == 0
             and parent.st_mode & 0o022 == 0)
        if create:
            self.path.mkdir(mode=0o700)
        info = self.path.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
             and info.st_mode & 0o077 == 0)
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
            need((opened.st_dev, opened.st_ino, opened.st_uid, opened.st_gid, opened.st_mode)
                 == (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode))
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd

    def close(self):
        os.close(self.fd)

    def write(self, name, value):
        need('/' not in name and name.endswith('.json'))
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(canonical(value) + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(self.fd)

    def read(self, name):
        need('/' not in name and name.endswith('.json'))
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.fd)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
                 and info.st_nlink == 1 and info.st_mode & 0o077 == 0)
            return json.load(stream)

    def exists(self, name):
        return os.path.lexists(self.path / name)


def network_contract(row):
    result = {}
    for name, network in row['NetworkSettings']['Networks'].items():
        aliases = [v for v in network.get('Aliases') or [] if v not in (row['Id'], row['Id'][:12])]
        result[name] = (network['NetworkID'], sorted(aliases), network.get('Links'),
                        network.get('IPAMConfig'), network.get('DriverOpts'))
    return result


def static_config(row):
    result = copy.deepcopy(row['Config'])
    if result.get('Hostname') in (row['Id'], row['Id'][:12]):
        result.pop('Hostname')
    for name in ('Image', 'Env', 'Labels', 'Healthcheck'):
        result.pop(name, None)
    return result


def custom_labels(row):
    return {k: v for k, v in row['Config']['Labels'].items()
            if not k.startswith(('org.opencontainers.image.', 'com.docker.compose.'))}


def original_unchanged(before, current):
    # Health log entries advance without a recreation; identity/runtime do not.
    for key in ('Id', 'Image', 'Config', 'HostConfig', 'Mounts', 'NetworkSettings', 'RestartCount'):
        need(before[key] == current[key])
    for key in ('Status', 'Pid', 'Running', 'Paused'):
        need(before['State'][key] == current['State'][key])
    need(current['State'].get('Health', {}).get('Status') == 'healthy')


def healthy_runtime(row, *, zero_restarts=False):
    state = row['State']
    need(state['Running'] is True and state['Paused'] is False and state['Status'] == 'running'
         and type(state['Pid']) is int and state['Pid'] > 0
         and state.get('Health', {}).get('Status') == 'healthy')
    if zero_restarts:
        need(type(row['RestartCount']) is int and row['RestartCount'] == 0)


def runtime_contract(snapshot, baseline, current, expected, pin, provenance, dns_before, dns_after,
                     *, healthy=True):
    need(current['Image'] == pin['id'] and current['Config']['Image'] == pin['tag']
         and current['Config']['Labels'].get('org.opencontainers.image.revision') == pin['revision'])
    need(snapshot.rollback_override([current], pin['tag'], service='web') == expected)
    need(static_config(current) == static_config(baseline)
         and custom_labels(current) == custom_labels(baseline)
         and network_contract(current) == network_contract(baseline))
    labels = current['Config']['Labels']
    need(all(labels.get(k) == v for k, v in provenance.items()))
    old, new = copy.deepcopy(baseline['HostConfig']), copy.deepcopy(current['HostConfig'])
    # Bind syntax can differ after Compose; the complete accepted bind set was
    # compared by the canonical snapshot above, including explicit defaults.
    for host in (old, new):
        host.pop('Binds', None)
        host.pop('Mounts', None)
    if any(old.get(k) != new.get(k) for k in DNS_FIELDS):
        # Confined Sep29 compatibility: known present null/[] fields only, with
        # genuine unchanged native daemon/config/argv AND resolver evidence.
        need(dns_before is not None and dns_before == dns_after)
        for key in DNS_FIELDS:
            need(key in old and key in new and old[key] in (None, []) and new[key] in (None, []))
            old[key] = new[key] = []
    need(old == new)
    need(type(current['RestartCount']) is int and current['RestartCount'] == 0)
    if healthy:
        healthy_runtime(current)


def native_dns_proof(row, rendered_service):
    """Read only the confined nooverride proof; failures never permit normalization."""
    try:
        need(all(k in row['HostConfig'] and row['HostConfig'][k] in (None, []) for k in DNS_FIELDS))
        need(not any(k in rendered_service for k in ('dns', 'dns_opt', 'dns_search')))
        pid = int(Path('/run/docker.pid').read_text().strip())
        ref = process_ref(pid)
        need(Path('/proc', str(pid), 'exe').resolve().name == 'dockerd')
        argv = Path('/proc', str(pid), 'cmdline').read_bytes().split(b'\0')
        argv = [v.decode() for v in argv if v]
        need(not any(v == k or v.startswith(k + '=') for v in argv
                     for k in ('--dns', '--dns-opt', '--dns-search')))
        config = Path('/etc/docker/daemon.json')
        for index, value in enumerate(argv):
            if value == '--config-file':
                config = Path(argv[index + 1])
            elif value.startswith('--config-file='):
                config = Path(value.split('=', 1)[1])
        need(config.is_absolute())
        raw = b''
        if os.path.lexists(config):
            fd = os.open(config, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0)
                raw = stream.read()
            values = json.loads(raw)
            need(all(values.get(k) in (None, []) for k in ('dns', 'dns-opts', 'dns-search')))
        resolver = Path(row['ResolvConfPath'])
        need(resolver.is_absolute() and resolver.name == 'resolv.conf' and resolver.parent.name == row['Id'])
        fd = os.open(resolver, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'r') as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid == 0)
            semantic = [' '.join(line.split('#', 1)[0].split()) for line in stream]
        need(process_ref(pid) == ref)
        return dict(daemon=ref, argvSha256=digest(argv), configPathSha256=digest(str(config)),
                    configSha256=hashlib.sha256(raw).hexdigest(),
                    resolverSha256=digest([line for line in semantic if line]))
    except (OSError, ValueError, KeyError, IndexError, Stop):
        return None


class Native:
    def __init__(self, private, lock_fd):
        require_local_daemon()
        self.private, self.lock_fd = private, lock_fd
        self.snapshot = load_snapshot()
        self.project = os.environ.get('WAVEVPN_STAGING_PROJECT_NAME', 'wavevpn-stage')
        need(re.fullmatch('[a-z0-9][a-z0-9_-]*', self.project))
        self.web_name = self.project + '-web-1'

    def command(self, args, *, data=None):
        if args[0] == 'docker':
            args = ['/usr/bin/docker', *args[1:]]
        done = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              pass_fds=(self.lock_fd,), check=False, env=process_environment())
        need(done.returncode == 0)
        return done.stdout

    def inspect(self, name):
        values = json.loads(self.command(['docker', 'inspect', name]))
        need(isinstance(values, list) and len(values) == 1)
        return values[0]

    def image(self, pin):
        values = json.loads(self.command(['docker', 'image', 'inspect', pin['tag']]))
        need(len(values) == 1 and values[0]['Id'] == pin['id']
             and values[0]['Config']['Labels'].get('org.opencontainers.image.revision') == pin['revision'])

    def protected(self, web_id):
        ids = self.command(['docker', 'ps', '-aq', '--no-trunc']).decode().split()
        result = {}
        for container_id in sorted(ids):
            if container_id == web_id:
                continue
            row = self.inspect(container_id)
            result[container_id] = dict(Image=row['Image'], RestartCount=row['RestartCount'],
                state={k: row['State'][k] for k in ('Status', 'Pid', 'Running', 'Paused')},
                health=row['State'].get('Health', {}).get('Status'),
                config=digest(row['Config']), host=digest(row['HostConfig']), mounts=digest(row['Mounts']),
                networks=digest(row['NetworkSettings']))
        return result

    def compose(self, override, *args):
        # Preserve ALL canonical overlays and an existing API override. Adding a
        # Web -f does not replace WAVEVPN_STAGING_API_OVERRIDE or invoke API up.
        return ['bash', str(STAGE / 'compose-stack.sh'), '--profile', 'tools', '-f',
                str(self.private.path / override), *args]

    def prestart(self, name):
        rendered = json.loads(self.command(self.compose(name, 'config', '--format', 'json')))
        self.command(['python3', '-B', str(STAGE / 'verify-api-prestart-runtime-contract.py'),
                      '--service', 'web', str(self.private.path / name)], data=canonical(rendered))
        files = self.command(['bash', str(STAGE / 'compose-stack.sh'), '--wavevpn-input-files'])
        paths = [v.decode() for v in files.split(b'\0') if v]
        paths.append(str(self.private.path / name))
        provenance = {'com.docker.compose.project': self.project, 'com.docker.compose.service': 'web',
            'com.docker.compose.project.working_dir': str(STAGE.parent.parent),
            'com.docker.compose.project.config_files': ','.join(paths),
            'com.docker.compose.project.environment_file': os.environ.get(
                'WAVEVPN_STAGING_ENV_FILE', str(STAGE.parent.parent / '.env.staging'))}
        return rendered['services']['web'], provenance

    def mutate(self, phase, override, wait_seconds):
        self.private.write(phase + '.intent.json', dict(parent=process_ref(os.getpid()),
                           stateSha256=digest(self.private.read('state.json'))))
        args = self.compose(override, 'up', '-d', '--no-deps', '--force-recreate', '--no-build',
                            '--pull', 'never', '--wait', '--wait-timeout', str(wait_seconds), 'web')
        # No observer timeout or kill. The actual child holds the writer flock
        # even if its parent disappears; an acknowledgement gap remains UNKNOWN.
        child = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 pass_fds=(self.lock_fd,), env=process_environment())
        try:
            reference = process_ref(child.pid)
        except FileNotFoundError:
            # A positive wait below settles this already-exited child; never
            # infer an outcome from missing /proc alone.
            reference = dict(pid=child.pid, exitedBeforeReference=True)
        self.private.write(phase + '.process.json', reference)
        code = child.wait()
        self.private.write(phase + '.exit.json', dict(process=reference, returncode=code))
        need(code == 0)


def prepare(native, candidate, api_pin, wait_seconds):
    require_prestart()
    need(type(wait_seconds) is int and wait_seconds > 0)
    for pin in (candidate, api_pin):
        need(re.fullmatch('sha256:[a-f0-9]{64}', pin['id'])
             and re.fullmatch('[a-f0-9]{40}', pin['revision']))
    need(re.fullmatch(r'[^\s]+(?:@sha256:[a-f0-9]{64}|:[^\s]*[a-f0-9]{12,64})', candidate['tag']))
    native.image(candidate)
    old = native.inspect(native.web_name)
    healthy_runtime(old)
    api = native.inspect(native.project + '-api-1')
    healthy_runtime(api, zero_restarts=True)
    need(api['Image'] == api_pin['id'] and api['Config']['Labels'].get('org.opencontainers.image.revision')
         == api_pin['revision'])
    prior = dict(tag=old['Config']['Image'], id=old['Image'],
                 revision=old['Config']['Labels']['org.opencontainers.image.revision'])
    native.image(prior)
    protected = native.protected(old['Id'])
    for phase, pin in (('candidate', candidate), ('rollback', prior)):
        native.private.write(phase + '.override.json', native.snapshot.rollback_override([old], pin['tag'], service='web'))
    rendered, provenance = native.prestart('candidate.override.json')
    _, rollback_provenance = native.prestart('rollback.override.json')
    state = dict(version=1, baseline=old, candidate=candidate, rollback=prior, api=api_pin,
                 protected=protected, waitSeconds=wait_seconds,
                 dns=native_dns_proof(old, rendered), candidateProvenance=provenance,
                 rollbackProvenance=rollback_provenance)
    original_unchanged(old, native.inspect(native.web_name))
    need(native.protected(old['Id']) == protected)
    native.private.write('state.json', state)
    return 'WEB_TRANSACTION_PREPARED_NOT_DEPLOYED'


def prepared_prestart(native, state, phase):
    rendered, provenance = native.prestart(phase + '.override.json')
    need(provenance == state[phase + 'Provenance'])
    return rendered, provenance


def check(native, state, phase, *, healthy=True):
    current = native.inspect(native.web_name)
    need(native.protected(current['Id']) == state['protected'])
    rendered, provenance = prepared_prestart(native, state, phase)
    expected = native.snapshot.rollback_override([state['baseline']], state[phase]['tag'], service='web')
    need(native.private.read(phase + '.override.json') == expected)
    runtime_contract(native.snapshot, state['baseline'], current,
        expected, state[phase], provenance,
        state['dns'], native_dns_proof(current, rendered), healthy=healthy)
    return current


def run(action, native):
    require_prestart()
    state = native.private.read('state.json')
    need(state['version'] == 1)
    for phase in ('candidate', 'rollback'):
        need(native.private.read(phase + '.override.json') == native.snapshot.rollback_override(
            [state['baseline']], state[phase]['tag'], service='web'))
    for phase in ('candidate', 'rollback'):
        if native.private.exists(phase + '.intent.json'):
            need(native.private.read(phase + '.intent.json')['stateSha256'] == digest(state))
        if native.private.exists(phase + '.receipt.json'):
            need(native.private.read(phase + '.receipt.json') == dict(stateSha256=digest(state), status='VERIFIED'))
    if action == 'reconcile':
        # No private writes or budget renewal. Positive target proof does not
        # replace the original subprocess acknowledgement/exit receipt.
        for phase in ('candidate', 'rollback'):
            try:
                check(native, state, phase)
                return 'WEB_' + phase.upper() + '_VERIFIED_READ_ONLY'
            except (Stop, KeyError):
                pass
        raise Stop('WEB_TRANSACTION_UNKNOWN_RECONCILE')
    need(action in ('candidate', 'rollback'))
    if native.private.exists(action + '.intent.json'):
        # Repeated verified completion is read-only, never another recreation.
        need(native.private.exists(action + '.receipt.json'))
        check(native, state, action)
        return 'WEB_' + action.upper() + '_ALREADY_VERIFIED'
    if action == 'candidate':
        need(not native.private.exists('rollback.intent.json'))
        current = native.inspect(native.web_name)
        original_unchanged(state['baseline'], current)
        need(native.protected(current['Id']) == state['protected'])
    else:
        # Old/absent containers alone never establish nonexecution. Missing exit
        # evidence (including spawn-ack gaps) forbids this dependent mutation.
        need(native.private.exists('candidate.intent.json') and native.private.exists('candidate.process.json')
             and native.private.exists('candidate.exit.json'))
        exit_receipt = native.private.read('candidate.exit.json')
        need(exit_receipt['process'] == native.private.read('candidate.process.json')
             and type(exit_receipt['returncode']) is int)
        check(native, state, 'candidate', healthy=False)
    native.image(state[action])
    prepared_prestart(native, state, action)
    native.mutate(action, action + '.override.json', state['waitSeconds'])
    check(native, state, action)
    native.private.write(action + '.receipt.json', dict(stateSha256=digest(state), status='VERIFIED'))
    return 'WEB_' + action.upper() + '_VERIFIED'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    for action in ('prepare', 'candidate', 'reconcile', 'rollback'):
        item = sub.add_parser(action)
        item.add_argument('--state-dir', type=Path, required=True)
        if action == 'prepare':
            for name in ('image', 'image-id', 'revision', 'api-image-id', 'api-revision'):
                item.add_argument('--' + name, required=True)
            item.add_argument('--wait-seconds', type=int, required=True)
    args = parser.parse_args()
    need(os.name == 'posix' and os.geteuid() == 0 and args.state_dir.is_absolute()
         and args.state_dir.parent.resolve() == STATE_ROOT)
    # Admission itself inspects Docker, so bind the local target before calling
    # it, not merely later in Native.__init__.
    require_local_daemon()
    import fcntl
    lock = os.environ.get('WAVEVPN_STAGING_WATCHDOG_LOCK_FILE', '/run/lock/wavevpn-staging-api-drift.lock')
    subprocess.run(['python3', '-B', str(STAGE / 'financial_writer_admission.py'),
                    '--check-lock-path', lock], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   env=process_environment())
    fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW)
    private = None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        subprocess.run(['python3', '-B', str(STAGE / 'financial_writer_admission.py'), '--lock-fd', str(fd)],
                       pass_fds=(fd,), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env=process_environment())
        private = Private(args.state_dir, create=args.action == 'prepare')
        native = Native(private, fd)
        if args.action == 'prepare':
            status = prepare(native, dict(tag=args.image, id=args.image_id, revision=args.revision),
                             dict(id=args.api_image_id, revision=args.api_revision), args.wait_seconds)
        else:
            status = run(args.action, native)
        print(status)
    finally:
        if private is not None:
            private.close()
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('WEB_TRANSACTION_STOP_RECONCILE', file=sys.stderr)
        sys.exit(1)
