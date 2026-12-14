#!/bin/bash
# Copyright Red Hat, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

# Usage: bash tests/caa-plugin/prepare-ci.sh [Maven arguments]
# Requires the Fedora builder's JSS RPMs, Maven and xmvn-resolve. Import matching
# JSS artifacts because public repositories do not supply every Tomcat artifact.
# Only the selected Maven local repository changes; source POMs stay untouched.
# See docs/development/Testing-ACME-CAA.adoc for setup and troubleshooting.
set -euo pipefail

cd "$(dirname "$0")/../.."

# Keep Java and native JSS from the same installed build. Use the supplied
# POMs so coordinates and dependencies are preserved; install nothing globally.
mvn -B -ntp -N "$@" org.apache.maven.plugins:maven-install-plugin:3.1.2:install-file \
    -Dfile=/usr/share/maven-poms/jss/jss-parent.pom \
    -DpomFile=/usr/share/maven-poms/jss/jss-parent.pom
# RHEL 8 supplies Tomcat 9 integration; newer builders supply Tomcat 10.1.
# Import only artifacts provided by the installed JSS package set.
for artifact in jss-base jss-tomcat jss-tomcat-9.0 jss-tomcat-10.1; do
    if [[ "$artifact" == jss-tomcat-* ]] &&
            [ ! -f "/usr/share/maven-poms/jss/$artifact.pom" ]; then
        continue
    fi
    jar=$(xmvn-resolve "org.dogtagpki.jss:$artifact")
    mvn -B -ntp -N "$@" org.apache.maven.plugins:maven-install-plugin:3.1.2:install-file \
        -Dfile="$jar" -DpomFile="/usr/share/maven-poms/jss/$artifact.pom"
done
