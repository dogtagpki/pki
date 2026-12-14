# Copyright Red Hat, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later
"""Test default-off CAA migration without an installed PKI service.

The shipped upgrade script and configuration template operate on real temporary
files. External services are stubbed; rollback bookkeeping, the planner and
version handling use the real upgrade framework. Cases cover preservation of
administrator policy, links, repeat execution and visible migration failures.
Installed upgrade transactions require separate system testing.
"""

import importlib.util
from pathlib import Path
import shutil
import tempfile
import types
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / 'base/server/upgrade/11.9.2/01-AddACMECAAConfig.py'
TEMPLATE = ROOT / 'base/acme/conf/caa.conf'


def load_upgrade_framework(pki, modules):
    """Load bookkeeping and version handling without installed service modules."""
    pki.SHARE_DIR = '/usr/share/pki'
    pki.LOG_DIR = '/var/log/pki'
    pki.CONF_DIR = '/etc/pki'
    for name in ('util', 'upgrade'):
        spec = importlib.util.spec_from_file_location(
            'pki.' + name, ROOT / 'base/common/python/pki' / (name + '.py'))
        module = importlib.util.module_from_spec(spec)
        setattr(pki, name, module)
        modules['pki.' + name] = module
        spec.loader.exec_module(module)


class ACMECAAUpgradeTest(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='caa-upgrade-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.template = self.root / 'share/acme/conf/caa.conf'
        self.template.parent.mkdir(parents=True)
        shutil.copyfile(TEMPLATE, self.template)
        self.destination = self.root / 'instance/acme/caa.conf'
        self.destination.parent.mkdir(parents=True)

        # Exercise the shipped migration and rollback against real files,
        # while isolating installed-service imports and instance operations.
        pki = types.ModuleType('pki')
        pki.server = types.ModuleType('pki.server')
        pki.server.PKIServer = types.SimpleNamespace(SHARE_DIR=str(self.root / 'share'))
        pki.server.upgrade = types.ModuleType('pki.server.upgrade')
        spec = importlib.util.spec_from_file_location('add_acme_caa_config', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        modules = {'pki': pki, 'pki.server': pki.server,
                   'pki.server.upgrade': pki.server.upgrade}
        # Fresh-install configuration uses the real subsystem method, with
        # unrelated service imports and instance operations stubbed out.
        for dependency in ('ldap', 'ldap.filter', 'requests', 'pki.nssdb', 'pki.system'):
            modules[dependency] = types.ModuleType(dependency)
        install_spec = importlib.util.spec_from_file_location(
            'caa_subsystem', ROOT / 'base/server/python/pki/server/subsystem.py')
        install_module = importlib.util.module_from_spec(install_spec)
        with patch.dict('sys.modules', modules) as active_modules:
            load_upgrade_framework(pki, active_modules)
            pki.server.upgrade.PKIServerUpgradeScriptlet = pki.upgrade.PKIUpgradeScriptlet
            spec.loader.exec_module(module)
            install_spec.loader.exec_module(install_module)
        self.create_conf = install_module.ACMESubsystem.create_conf
        self.migration = module.AddACMECAAConfig()
        self.backup_dir = self.root / 'backup'
        self.migration.get_backup_dir = lambda: str(self.backup_dir)
        self.upgrader = pki.upgrade.PKIUpgrader(str(ROOT / 'base/server/upgrade'))
        self.upgrader.record = Mock(wraps=self.upgrader.record)
        self.migration.upgrader = self.upgrader
        self.instance = types.SimpleNamespace(
            copyfile=Mock(side_effect=lambda source, dest, **kwargs: shutil.copyfile(source, dest)))
        self.instance.makedirs = Mock()
        self.instance.symlink = Mock()
        self.instance.copy = Mock(side_effect=self.copy_install_configuration)
        self.subsystem = types.SimpleNamespace(
            name='acme', caa_conf=str(self.destination), instance=self.instance,
            conf_dir=str(self.destination.parent), base_dir=str(self.root / 'acme'),
            database_conf='database.conf', issuer_conf='issuer.conf', realm_conf='realm.conf')

    def upgrade(self):
        self.migration.upgrade_subsystem(self.instance, self.subsystem)

    def install(self):
        self.create_conf(self.subsystem, exist_ok=True)

    def copy_install_configuration(self, source, dest, **kwargs):
        # Only caa.conf is under test; other subsystem templates are unrelated.
        # The instance helper honors exist_ok before the file helper applies
        # force. A forced copy without exist_ok overwrites through live links.
        if Path(source).name == 'caa.conf':
            if Path(dest).exists() and (kwargs.get('exist_ok') or not kwargs.get('force')):
                return
            self.instance.copyfile(source, dest, **kwargs)

    def assert_no_staging(self):
        self.assertEqual([], list(self.destination.parent.glob('.caa-conf-*')))

    def test_missing_configuration_uses_default_off_template_and_instance_copy(self):
        self.upgrade()
        self.assertEqual(self.template.read_bytes(), self.destination.read_bytes())
        settings = dict(line.split('=', 1) for line in self.destination.read_text().splitlines()
                        if line and not line.startswith('#'))
        self.assertEqual({'enabled': 'false'}, settings)
        self.upgrader.record.assert_called_once_with(self.migration, str(self.destination))
        # The real instance helper supplies standard ownership and permissions.
        self.assertEqual(1, self.instance.copyfile.call_count)
        # Staging publishes the complete file and leaves nothing behind.
        self.assert_no_staging()
        self.upgrader.revert_scriptlet(self.migration)
        self.assertFalse(self.destination.exists())

    def test_existing_enabled_or_disabled_policy_is_preserved(self):
        """
        Run the same migration against both administrator choices without replacing content or
        permissions.
        """
        for enabled in ('true', 'false'):
            with self.subTest(enabled=enabled):
                content = f'# Administrator policy\nenabled={enabled}\nissuerIdentifiers=ca.example.com\n'
                self.destination.write_text(content)
                self.destination.chmod(0o600)
                self.upgrade()
                self.assertEqual(content, self.destination.read_text())
                self.assertEqual(0o600, self.destination.stat().st_mode & 0o777)
        self.upgrader.record.assert_not_called()
        self.instance.copyfile.assert_not_called()

    def test_repeated_upgrade_does_not_replace_newly_configured_policy(self):
        self.upgrade()
        self.destination.write_text('enabled=true\n# Configured after migration\n')
        self.upgrade()
        self.assertEqual('enabled=true\n# Configured after migration\n', self.destination.read_text())
        self.assertEqual(1, self.instance.copyfile.call_count)

    def test_non_acme_subsystems_do_not_require_acme_attributes_or_template(self):
        self.template.unlink()
        for name in ('ca', 'kra', 'ocsp', 'est'):
            self.migration.upgrade_subsystem(self.instance, types.SimpleNamespace(name=name))
        self.instance.copyfile.assert_not_called()
        self.upgrader.record.assert_not_called()

    def test_existing_symlink_is_not_replaced(self):
        target = self.root / 'administrator.conf'
        target.write_text('enabled=true\n')
        self.destination.symlink_to(target)
        self.upgrade()
        self.assertTrue(self.destination.is_symlink())
        self.assertEqual('enabled=true\n', target.read_text())
        self.instance.copyfile.assert_not_called()

    def test_dangling_symlink_is_not_followed_or_replaced(self):
        self.destination.symlink_to(self.root / 'missing-administrator.conf')
        self.upgrade()
        self.assertTrue(self.destination.is_symlink())
        self.instance.copyfile.assert_not_called()

    def test_missing_template_failure_is_not_hidden(self):
        self.template.unlink()
        with self.assertRaises(FileNotFoundError):
            self.upgrade()
        self.assertFalse(self.destination.exists())

    def test_interrupted_copy_leaves_no_partial_configuration(self):
        """Both install paths must clean up a failed copy and allow a complete retry."""
        def partial_copy(source, dest, **kwargs):
            Path(dest).write_text('enabled=f')
            raise OSError('No space left on device')

        for publish in (self.upgrade, self.install):
            with self.subTest(path=publish.__name__):
                self.instance.copyfile = Mock(side_effect=partial_copy)
                with self.assertRaises(OSError):
                    publish()
                self.assertFalse(self.destination.exists())
                self.assert_no_staging()

                self.instance.copyfile = Mock(side_effect=shutil.copyfile)
                publish()
                self.assertEqual(self.template.read_bytes(), self.destination.read_bytes())
                self.assert_no_staging()
                self.destination.unlink()

    def test_configuration_created_during_copy_survives_publication_and_rollback(self):
        """Publication and rollback must preserve concurrent administrator files and links."""
        for publish in (self.upgrade, self.install):
            for symlink in (False, True):
                with self.subTest(path=publish.__name__, symlink=symlink):
                    target = self.root / 'administrator.conf'

                    def copy_then_configure(source, dest, **kwargs):
                        shutil.copyfile(source, dest)
                        if symlink:
                            self.destination.symlink_to(target)
                        else:
                            self.destination.write_text('enabled=true\n')

                    self.instance.copyfile = Mock(side_effect=copy_then_configure)
                    publish()
                    self.upgrader.record.assert_not_called()
                    self.upgrader.revert_scriptlet(self.migration)
                    if symlink:
                        self.assertTrue(self.destination.is_symlink())
                        self.assertEqual(target, self.destination.readlink())
                        self.assertFalse(target.exists())
                    else:
                        self.assertEqual('enabled=true\n', self.destination.read_text())
                    self.assert_no_staging()
                    self.destination.unlink()

    def test_existing_temporary_symlink_is_not_used(self):
        """An old predictable staging link must remain untouched at either boundary."""
        target = self.root / 'unrelated.conf'
        target.write_text('administrator data\n')
        old_staging = Path(str(self.destination) + '.tmp')
        old_staging.symlink_to(target)
        for publish in (self.upgrade, self.install):
            with self.subTest(path=publish.__name__):
                publish()
                self.assertEqual('administrator data\n', target.read_text())
                self.assertTrue(old_staging.is_symlink())
                self.assertFalse(self.destination.is_symlink())
                self.assertEqual(self.template.read_bytes(), self.destination.read_bytes())
                self.assert_no_staging()
                self.destination.unlink()

    def test_fresh_install_preserves_existing_policy_links(self):
        target = self.root / 'administrator.conf'
        for dangling in (False, True):
            with self.subTest(dangling=dangling):
                if not dangling:
                    target.write_text('enabled=true\n')
                self.destination.symlink_to(target)
                self.install()
                self.assertTrue(self.destination.is_symlink())
                self.assertEqual(target, self.destination.readlink())
                self.instance.copyfile.assert_not_called()
                if not dangling:
                    self.assertEqual('enabled=true\n', target.read_text())
                    target.unlink()
                else:
                    self.assertFalse(target.exists())
                self.destination.unlink()
                self.assert_no_staging()

    def test_forced_creation_preserves_existing_policy(self):
        """acme-create --force must not replace an administrator CAA policy."""
        target = self.root / 'administrator.conf'
        for linked in (False, True):
            with self.subTest(linked=linked):
                target.write_text('enabled=true\n')
                if linked:
                    self.destination.symlink_to(target)
                else:
                    self.destination.write_text('enabled=true\n')
                policy = target if linked else self.destination

                self.create_conf(self.subsystem, force=True)

                if linked:
                    self.assertTrue(self.destination.is_symlink())
                    self.assertEqual(target, self.destination.readlink())
                self.assertEqual('enabled=true\n', policy.read_text())
                self.instance.copyfile.assert_not_called()
                self.assert_no_staging()
                self.destination.unlink()
                target.unlink()

        # A missing policy still installs the shipped default under --force.
        self.create_conf(self.subsystem, force=True)
        self.assertEqual(self.template.read_bytes(), self.destination.read_bytes())
        self.assert_no_staging()

    def test_rollback_record_failure_is_reported_after_publication(self):
        self.upgrader.record.side_effect = OSError('Rollback record unavailable')
        with self.assertRaises(OSError):
            self.upgrade()
        # Keep the complete default rather than risk deleting a concurrent edit.
        self.assertEqual(self.template.read_bytes(), self.destination.read_bytes())
        self.assert_no_staging()


class ACMECAAUpgradePlanTest(unittest.TestCase):

    def test_existing_versions_select_the_caa_migration(self):
        """Exercise the real planner without importing installed PKI services."""
        pki = types.ModuleType('pki')
        with patch.dict('sys.modules', {'pki': pki}) as modules:
            load_upgrade_framework(pki, modules)

            planner = pki.upgrade.PKIUpgrader(str(ROOT / 'base/server/upgrade'))
            for current in ('11.6.0', '11.9.0', '11.9.1', '11.9.2'):
                with self.subTest(current=current):
                    with patch.object(planner, 'get_current_version',
                                      return_value=pki.util.Version(current)), \
                            patch.object(planner, 'get_target_version',
                                         return_value=pki.util.Version('11.9.2')):
                        selected = [Path(planner.version_dir(version)) / SCRIPT.name
                                    for version in planner.versions()]
                    self.assertIn(SCRIPT, selected)
                    self.assertTrue(SCRIPT.is_file())


if __name__ == '__main__':
    unittest.main()
