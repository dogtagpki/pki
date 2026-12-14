#!/usr/bin/env python3
# Copyright Red Hat, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later
"""Fail validation when a required CAA suite is absent, incomplete, failed or skipped."""

import argparse
from pathlib import Path
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[2]
PREFIX = 'org.dogtagpki.acme.'
# Required suites for each independently checked test selection.
SUITES = {
    'unit': {
        'base/acme': [
            'caa.CAAContractsTest',
            'caa.CAADNSClientLoaderTest',
            'caa.CAAIssuanceGateTest',
            'caa.CAASanBudgetTest',
            'caa.DefaultCAAValidatorTest',
            'caa.CAALookupBudgetTest',
            'issuer.CAAPKIIssuerTest',
            'database.CAALDAPPublicationTest',
            'database.CAAPostgreSQLDatabaseTest',
            'server.ACMEEngineCAATest',
            'server.ACMEOrderServletCAATest',
        ],
        'base/acme/caa-plugins/dnsjava': [
            'caa.dnsjava.DNSJavaCAAProviderTest',
            'caa.dnsjava.DNSJavaCAALimitsTest',
            'caa.dnsjava.DNSJavaCAATcpClientTest',
        ],
        'tests/caa-plugin': ['caa.CAAProcessCleanupTest'],
    },
    'dnssec': {'tests/caa-plugin': ['caa.CAADNSSECIntegrationTest']},
    'operational': {'tests/caa-plugin': ['caa.CAAOperationalTest']},
}
# Exact counts also catch filters that execute only part of a suite.
# Update these when test methods are added or removed.
EXPECTED_TESTS = {
    'caa.CAAContractsTest': 29,
    'caa.CAADNSClientLoaderTest': 9,
    'caa.CAAIssuanceGateTest': 27,
    'caa.CAASanBudgetTest': 14,
    'caa.DefaultCAAValidatorTest': 49,
    'caa.CAALookupBudgetTest': 5,
    'caa.dnsjava.DNSJavaCAAProviderTest': 84,
    'caa.dnsjava.DNSJavaCAALimitsTest': 8,
    'caa.dnsjava.DNSJavaCAATcpClientTest': 7,
    'caa.CAAProcessCleanupTest': 3,
    'caa.CAADNSSECIntegrationTest': 6,
    'caa.CAAOperationalTest': 6,
    'issuer.CAAPKIIssuerTest': 8,
    'database.CAALDAPPublicationTest': 2,
    'database.CAAPostgreSQLDatabaseTest': 1,
    'server.ACMEEngineCAATest': 36,
    'server.ACMEOrderServletCAATest': 22,
}


def reports(selection):
    """Locate each required Surefire report and its expected test count."""
    for module, suites in SUITES[selection].items():
        for suite in suites:
            report = ROOT / module / 'target/surefire-reports' / f'TEST-{PREFIX}{suite}.xml'
            yield suite, EXPECTED_TESTS[suite], report


def prepare(selection):
    """Remove required reports before Maven so an omitted suite cannot reuse one."""
    for _, _, report in reports(selection):
        report.unlink(missing_ok=True)


def check(selection):
    """Require every selected suite to run completely without skips."""
    total = 0
    for suite, expected, report in reports(selection):
        result = ET.parse(report).getroot()
        tests = int(result.attrib['tests'])
        if tests != expected or any(int(result.attrib.get(key, 0))
                                    for key in ('failures', 'errors', 'skipped')):
            raise SystemExit(f'Required suite did not run completely: {report}')
        print(f'{suite}: {tests} passed')
        total += tests
    print(f'{selection}: {total} tests passed, no skips')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('selection', choices=SUITES)
    parser.add_argument('--prepare', action='store_true',
                        help='Remove required reports before running Maven')
    args = parser.parse_args()
    if args.prepare:
        prepare(args.selection)
    else:
        check(args.selection)
