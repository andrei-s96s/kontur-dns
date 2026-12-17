"""Installer orchestration is verified without changing a host or starting Docker."""
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('installer', Path(__file__).with_name('install.py'))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def test_default_only_plans_without_commands_or_writes(self):
        with TemporaryDirectory() as temporary, patch.object(installer, 'command') as command, patch.object(installer, 'host_checks') as checks:
            directory = Path(temporary) / 'private'
            result = installer.install('192.168.50.10', '192.168.50.0/24', 18741, directory, 'kontur-dns')
            self.assertFalse(result['apply'])
            self.assertFalse(directory.exists())
            command.assert_not_called()
            checks.assert_not_called()

    def test_existing_directory_or_invalid_project_cannot_be_overwritten(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'password').write_text('existing')
            with self.assertRaises(ValueError):
                installer.install('192.168.50.10', '192.168.50.0/24', 18741, directory, 'kontur-dns', apply=True)
            self.assertEqual((directory / 'password').read_text(), 'existing')
            with self.assertRaises(ValueError):
                installer.install('192.168.50.10', '192.168.50.0/24', 18741, directory / 'new', '../wrong')

    def run_install(self, *, fail=False, released=False, analytics="local"):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name) / 'installation'
        project = Path(temporary.name)
        if released:
            (project / 'release-manifest.json').write_text('{}')
        real_prepare = installer.host.prepare
        def prepare(*args, **kwargs):
            if kwargs.get('write'):
                directory.mkdir(mode=0o700)
                (directory / 'password').write_text('FixtureBootstrapSecret')
                return {}
            return real_prepare(*args, **kwargs)
        calls = []
        def command(args, **kwargs):
            calls.append(args)
            if fail and args[-1] == 'build':
                raise RuntimeError('fixture build failure')
            return ''
        with patch.object(installer, 'PROJECT', project), patch.object(installer, 'command', side_effect=command), patch.object(installer, 'host_checks'), patch.object(installer.host, 'prepare', side_effect=prepare), patch.object(installer.host, 'link_panel') as link:
            if fail:
                with self.assertRaises(RuntimeError):
                    installer.install('192.168.50.10', '192.168.50.0/24', 18741, directory, 'kontur-test', apply=True)
            else:
                result = installer.install('192.168.50.10', '192.168.50.0/24', 18741, directory, 'kontur-test', apply=True, analytics=analytics)
                self.assertNotIn('FixtureBootstrapSecret', json.dumps(result))
                link.assert_called_once_with(directory, installer.PROJECT, 'kontur-test')
        state = json.loads((directory / 'install-state.json').read_text())
        if released and state['status'] == 'ready':
            self.assertEqual(state['bundle'], str(project.resolve()))
            self.assertTrue((directory / 'Update.sh').samefile(directory / 'update.sh'))
            self.assertEqual((directory / 'update.sh').stat().st_mode & 0o777, 0o700)
        self.assertEqual((directory / 'install-state.json').stat().st_mode & 0o777, 0o600)
        return calls, state

    def test_waits_for_services_before_panel_and_runs_dns_check(self):
        calls, state = self.run_install()
        self.assertEqual(state['status'], 'ready')
        service_start = next(index for index, args in enumerate(calls) if args[-3:] == ['clickhouse', 'api', 'dns-recursor'])
        panel_start = next(index for index, args in enumerate(calls) if args[-2:] == ['web', 'dns-ingress'])
        self.assertLess(service_start, panel_start)
        self.assertIn('--wait', calls[service_start])
        self.assertTrue(any('preflight.py' in ' '.join(args) for args in calls))

    def test_host_data_paths_are_bound_and_private(self):
        for mode in ('local', 'replica', 'external', 'disabled'):
            with self.subTest(mode=mode):
                calls, state = self.run_install(released=True, analytics=mode)
                data = Path(state['data_directory'])
                overlay = data.parent / 'installation/compose.site.yml'
                volumes = json.loads(overlay.read_text())['volumes']
                self.assertEqual('clickhouse-data' in volumes, mode == 'local')
                self.assertEqual((data / 'clickhouse').is_dir(), mode == 'local')
                self.assertEqual(data.stat().st_mode & 0o777, 0o700)
                for name, spec in volumes.items():
                    dest = data / ('clickhouse' if name == 'clickhouse-data' else name)
                    self.assertEqual(spec['driver_opts']['device'], str(dest))
                    self.assertTrue(dest.is_dir())
                self.assertTrue(all(str(overlay) in args for args in calls if 'compose' in args))

    def test_existing_data_is_not_reused(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'data').mkdir()
            with self.assertRaisesRegex(ValueError, 'Data directory'):
                installer.install('192.168.50.10', '192.168.50.0/24', 18741, root / 'private', 'dns')
            self.assertFalse((root / 'private').exists())

    def test_failure_retains_credentials_and_explicit_failed_stage(self):
        calls, state = self.run_install(fail=True)
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(state['stage'], 'build')
        self.assertFalse(any('up' in args for args in calls))

    def test_replica_skips_clickhouse(self):
        calls, state = self.run_install(released=True, analytics="replica")
        self.assertEqual(state["status"], "ready")
        self.assertFalse(any("clickhouse" in args for args in calls))

    def test_release_pulls_all_images_without_building_from_source(self):
        calls, state = self.run_install(released=True)
        self.assertEqual(state['status'], 'ready')
        self.assertTrue(any(args[-5:] == ['pull', 'clickhouse', 'api', 'dns-recursor', 'web'] for args in calls))
        self.assertFalse(any('build' in args for args in calls))


if __name__ == '__main__':
    unittest.main()
