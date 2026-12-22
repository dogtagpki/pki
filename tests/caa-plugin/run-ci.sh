#!/bin/bash
# Copyright Red Hat, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

# Usage: bash tests/caa-plugin/run-ci.sh [Maven arguments]
# Run required CAA suites with native JSS, BIND signing tools, Unbound, Python
# and xmlstarlet installed. Prepare matching Maven artifacts first.
# DNSJAVA_VERSION selects the Maven dependency; the default is public 3.7.1.
# Additional arguments go to Maven, for example -o after dependencies are cached.
# Reports survive failures under tests/caa-plugin/target/ci-reports.
# See docs/development/Testing-ACME-CAA.adoc for reproduction and report handling.
# pipefail preserves test failures when output is also captured by tee.
set -euo pipefail

cd "$(dirname "$0")/../.."
report_dir=tests/caa-plugin/target/ci-reports
mkdir -p "$report_dir"

# Security-sensitive: export reports only, never fixture directories, which
# contain generated DNSSEC private keys. Preserve reports on failure.
collect_reports() {
    for module in base/acme base/acme/caa-plugins/dnsjava tests/caa-plugin; do
        source_dir="$module/target/surefire-reports"
        if [ -d "$source_dir" ]; then
            destination="$report_dir/$module"
            mkdir -p "$destination"
            find "$source_dir" -maxdepth 1 -type f \( -name 'TEST-*.xml' -o -name '*.txt' \) \
                -exec cp -t "$destination" {} +
        fi
    done
}
trap collect_reports EXIT

# Open-ended dependency ranges must not select a different native JSS API.
jss_version=$(xmlstarlet sel -t -v '/_:project/_:version' \
    /usr/share/maven-poms/jss/jss-parent.pom)

python3 -m unittest discover -s tests/caa-plugin/upgrade -p 'test_*.py' \
    2>&1 | tee "$report_dir/upgrade-helpers.log"
python3 -m unittest discover -s tests/caa-plugin -p test_reports.py \
    2>&1 | tee "$report_dir/report-checker.log"

python3 tests/caa-plugin/check-reports.py unit --prepare
python3 tests/caa-plugin/check-reports.py operational --prepare
mvn -B -ntp "$@" -Pacme-dnsjava,acme-caa-tests \
    -pl tests/caa-plugin -am \
    -Djss.version="$jss_version" \
    -Ddnsjava.version="${DNSJAVA_VERSION:-3.7.1}" \
    -Dtest='CAA*Test,DefaultCAAValidatorTest,DNSJavaCAAProviderTest,DNSJavaCAALimitsTest,DNSJavaCAATcpClientTest,ACMEEngineCAATest,ACMEOrderServletCAATest,!CAADNSSECIntegrationTest' \
    -Dsurefire.failIfNoSpecifiedTests=false test \
    2>&1 | tee "$report_dir/unit-operational.log"
python3 tests/caa-plugin/check-reports.py unit
python3 tests/caa-plugin/check-reports.py operational

python3 tests/caa-plugin/check-reports.py dnssec --prepare
mvn -B -ntp "$@" -Pacme-dnsjava,acme-caa-tests \
    -pl tests/caa-plugin -am \
    -Djss.version="$jss_version" \
    -Ddnsjava.version="${DNSJAVA_VERSION:-3.7.1}" \
    -Dtest=CAADNSSECIntegrationTest -Dcaa.test.dnssec=true \
    -Dsurefire.failIfNoSpecifiedTests=false test \
    2>&1 | tee "$report_dir/dnssec.log"
python3 tests/caa-plugin/check-reports.py dnssec
