# Copyright Red Hat, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

import logging
import os
import tempfile

import pki.server.upgrade

logger = logging.getLogger(__name__)


class AddACMECAAConfig(pki.server.upgrade.PKIServerUpgradeScriptlet):
    """Add the CAA configuration template to existing ACME installations.

    Upgrade policy:
    - Leave non-ACME subsystems unchanged.
    - Preserve any existing destination, including administrator files and
      symbolic links whose targets no longer exist.
    - Copy the shipped enabled=false template only when the path is absent.

    The engine treats an absent file as disabled, but rejects a dangling link.
    Adding this template does not enable CAA or require installation of an
    optional DNS provider.
    """

    def __init__(self):
        super().__init__()
        self.message = 'Add default-off ACME CAA configuration'

    def upgrade_subsystem(self, instance, subsystem):
        """Create a missing ACME policy using the standard instance copy helper.

        - Record a newly published file for rollback only after publication
          succeeds, so a concurrent administrator file is not a rollback target.
        - Stage the complete file before publishing it. A partial file at the
          destination would be preserved as administrator configuration on a
          retry and could keep the ACME engine from starting.
        - Use instance.copyfile() for normal ownership and permissions.
        - Propagate copy and rollback-recording failures. If recording fails
          after publication, leave the complete configuration in place.
        """
        if subsystem.name != 'acme':
            return

        path = subsystem.caa_conf
        # lexists() also sees dangling symbolic links. Treat them as
        # administrator configuration rather than replacing their path.
        if os.path.lexists(path):
            return

        logger.info('Creating default-off ACME CAA configuration: %s', path)
        # A private directory prevents a pre-existing staging link from being
        # followed. Keep it beside the destination so publication stays on the
        # same filesystem and preserves the copied ownership and permissions.
        with tempfile.TemporaryDirectory(prefix='.caa-conf-', dir=os.path.dirname(path)) as directory:
            staged = os.path.join(directory, 'caa.conf')
            instance.copyfile(
                os.path.join(pki.server.PKIServer.SHARE_DIR, 'acme', 'conf', 'caa.conf'),
                staged)
            try:
                # link() publishes the complete file atomically without
                # replacing a policy or link created while copying.
                os.link(staged, path)
            except FileExistsError:
                logger.info('Preserving administrator configuration: %s', path)
            else:
                # Only a file published here belongs to this migration.
                # A recording failure propagates; keep the complete file.
                self.upgrader.makedirs(self.get_backup_dir(), exist_ok=True)
                self.upgrader.record(self, path)
