#!/usr/bin/env python3
"""Plan or install Контур DNS on a fresh Ubuntu/Debian host."""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
spec = importlib.util.spec_from_file_location('prepare_host', HERE / 'prepare-host.py')
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


def command(args, *, capture=False, timeout=1200):
    result = subprocess.run(args, cwd=PROJECT, text=True, capture_output=capture, timeout=timeout)
    if result.returncode:
        raise RuntimeError('Command failed: ' + args[0] + ' (exit ' + str(result.returncode) + ')')
    return result.stdout.strip() if capture else ''


def data_paths(directory, analytics):
    root = directory.with_name('data' if directory.name == 'private' else directory.name + '-data')
    names = ['api-state', 'dns-config', 'dns-status', 'tls-config', 'tls-status']
    if analytics == 'local':
        names.append('clickhouse-data')
    return root, {name: root / ('clickhouse' if name == 'clickhouse-data' else name) for name in names}


def prepare_data(directory, analytics):
    root, paths = data_paths(directory, analytics)
    root.mkdir(mode=0o700)
    volumes = {}
    for name, path in paths.items():
        path.mkdir(mode=0o700)
        # Preserve Docker's initial copy and ownership of the container mount point.
        volumes[name] = {'driver': 'local', 'driver_opts': {
            'type': 'none', 'o': 'bind', 'device': str(path).replace('$', '$$')}}
    (directory / 'compose.site.yml').write_text(json.dumps({'volumes': volumes}, indent=2) + '\n')


def compose(directory, project_name):
    return ['docker', 'compose', '--project-name', project_name, '--env-file', str(directory / 'host.env'),
            '-f', str(HERE / 'compose.yml'), '-f', str(HERE / 'compose.lan.yml'),
            '-f', str(directory / 'compose.site.yml')]


def host_checks(address, web_port):
    release = {}
    for line in Path('/etc/os-release').read_text().splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            release[key] = value.strip('"')
    if release.get('ID') not in {'ubuntu', 'debian'}:
        raise ValueError('This installer supports Ubuntu and Debian')
    command(['docker', 'info'], capture=True, timeout=15)
    command(['docker', 'compose', 'version'], capture=True, timeout=15)
    addresses = json.loads(command(['ip', '-j', '-4', 'address', 'show'], capture=True, timeout=10))
    if address not in {item['local'] for interface in addresses for item in interface.get('addr_info', [])}:
        raise ValueError('The chosen address is not assigned to this host')
    for bind_address, port, kind in [(address, 53, socket.SOCK_DGRAM), (address, 53, socket.SOCK_STREAM),
                                      (address, 9443, socket.SOCK_STREAM), (address, web_port, socket.SOCK_STREAM), ('127.0.0.1', web_port, socket.SOCK_STREAM)]:
        with socket.socket(socket.AF_INET, kind) as probe:
            try:
                probe.bind((bind_address, port))
            except OSError as error:
                raise ValueError(f'Address/port unavailable: {bind_address}:{port}; existing services were not stopped') from error


def install(address, network, web_port, directory, project_name, *, apply=False, images_archive=None, analytics="local"):
    address, network, web_port = host.validate(address, network, web_port)
    if analytics not in {"local", "external", "disabled", "replica"} or web_port == 9443:
        raise ValueError("Invalid analytics mode or reserved cluster port 9443")
    database = ["clickhouse"] if analytics == "local" else []
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,62}', project_name):
        raise ValueError('Invalid Compose project name')
    directory = Path(directory).resolve()
    data_root, paths = data_paths(directory, analytics)
    if data_root.exists() or data_root.is_symlink():
        raise ValueError(f'Data directory already exists: {data_root}')
    manifest_path = PROJECT / 'release-manifest.json'
    released = manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text()) if released else {}
    local_images = manifest.get('local_images', {})
    image_step = 'load' if local_images else 'pull' if released else 'build'
    if images_archive and (not local_images or Path(images_archive).name != manifest.get('image_archive')):
        raise ValueError('Image archive must match the selected release')
    plan = host.prepare(address, network, web_port, directory)
    plan.update({'data_directory': str(data_root), 'analytics': analytics, 'project': project_name, 'apply': apply, 'panel': f'https://{address}:{web_port}',
        'stages': ['Check Ubuntu/Debian, Docker, local IP and free ports', 'Create fresh private credentials and TLS',
                   {'load': 'Load release images from archive', 'pull': 'Pull release images', 'build': 'Build images'}[image_step],
                   ('Start and wait for ClickHouse, API and DNS' if database else 'Start API and DNS without local ClickHouse'), 'Link private API key to nginx',
                   'Start and wait for HTTPS panel', 'Check DNS over UDP and TCP'],
        'next': 'Log in locally using the private password file, import an encrypted backup if migrating, then validate before changing DHCP/DNS clients.'})
    if analytics == "replica":
        plan["next"] = "Open the DNS nodes panel, select replica and paste the invitation from the master."
    if not apply:
        return plan
    if local_images and (not images_archive or not Path(images_archive).is_file()):
        raise ValueError('Pass the verified image file with --images-archive')
    if directory.exists():
        raise ValueError('Installation directory exists; use its Compose commands to inspect or continue; credentials will not be overwritten')
    host_checks(address, web_port)
    # Refuse an existing project even when its ports happen to be free.
    if command(['docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + project_name], capture=True, timeout=15):
        raise ValueError('Compose project already exists; choose another name or inspect the existing installation')
    existing = command(['docker', 'volume', 'ls', '-q'], capture=True, timeout=15).splitlines()
    if any(f'{project_name}_{key}' in existing for key in paths):
        raise ValueError('Existing project volumes detected; migrate the installation before continuing')
    host.prepare(address, network, web_port, directory, write=True)
    prepare_data(directory, analytics)
    with (directory / 'host.env').open('a', encoding='utf-8') as env:
        env.write('DNS_SECURITY_CONTROL_SCHEMA=1\n')
        env.write(f'DNS_SECURITY_ANALYTICS={analytics}\n')
    state = {'data_directory': str(data_root), 'bundle': str(PROJECT.resolve()), 'project': project_name, 'stage': 'prepared', 'status': 'running', 'analytics': analytics}
    def save(stage, status='running'):
        state.update(stage=stage, status=status, updated_at=datetime.now(timezone.utc).isoformat())
        temporary = directory / '.install-state.tmp'
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(state, stream, ensure_ascii=False, indent=2)
        temporary.replace(directory / 'install-state.json')
    args = compose(directory, project_name)
    try:
        save(image_step)
        if local_images:
            command(['docker', 'load', '-i', str(Path(images_archive).resolve())])
            command(['docker', 'image', 'inspect', *local_images.values()], capture=True, timeout=20)
        else:
            command(args + (['pull', *database, 'api', 'dns-recursor', 'web'] if released else ['build']))
        save('services')
        command(args + ['up', '-d', '--no-build', '--wait', '--wait-timeout', '180', *database, 'api', 'dns-recursor'])
        save('link-panel')
        host.link_panel(directory, PROJECT, project_name)
        save('panel')
        panel_services = ['web', 'dns-ingress']
        command(args + ['up', '-d', '--no-deps', '--wait', '--wait-timeout', '90', *panel_services])
        save('dns-check')
        command(['python3', str(HERE / 'preflight.py'), '--resolver', address, '--port', '53',
                 '--output', str(directory / 'dns-check.json')], capture=True, timeout=60)
        if released:
            updater = directory / 'update.sh'
            updater.write_bytes((HERE / 'update-production.sh').read_bytes())
            updater.chmod(0o700)
            (directory / 'Update.sh').symlink_to('update.sh')
        save('ready-for-setup', 'ready')
    except Exception:
        save(state['stage'], 'failed')
        raise
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--address', required=True)
    parser.add_argument('--network', required=True)
    parser.add_argument('--web-port', type=int, default=18741)
    parser.add_argument('--directory', type=Path, default=Path('/opt/kontur-dns/private'))
    parser.add_argument('--project-name', default='kontur-dns')
    parser.add_argument('--analytics', choices=['local', 'external', 'disabled', 'replica'], default='local')
    parser.add_argument('--apply', action='store_true', help='execute the plan on this fresh host')
    parser.add_argument('--images-archive', type=Path, help='verified Docker image archive from GitHub Releases')
    args = parser.parse_args()
    try:
        result = install(args.address, args.network, args.web_port, args.directory, args.project_name,
                         apply=args.apply, images_archive=args.images_archive, analytics=args.analytics)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(2, str(error) + '\n')
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
