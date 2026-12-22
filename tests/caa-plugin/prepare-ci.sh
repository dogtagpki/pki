#!/bin/bash
# Copyright Red Hat, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

# Usage: bash tests/caa-plugin/prepare-ci.sh [Maven arguments]
# Requires the builder's JSS/JAX-RS RPMs, Maven, xmvn-resolve and javax2jakarta.
# Import matching JSS artifacts and the branch's migrated JAX-RS dependency.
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

# RPM preparation supplies this private coordinate after migrating JAX-RS.
# Plain Maven tests need the same input without modifying the system JAR.
temporary_dir=$(mktemp -d)
trap 'rm -rf "$temporary_dir"' EXIT
jaxrs=$(xmvn-resolve org.jboss.spec.javax.ws.rs:jboss-jaxrs-api_2.0_spec)
javax2jakarta -profile=EE "$jaxrs" "$temporary_dir/jaxrs.jar"
mvn -B -ntp -N "$@" org.apache.maven.plugins:maven-install-plugin:3.1.2:install-file \
    -Dfile="$temporary_dir/jaxrs.jar" \
    -DgroupId=pki-local -DartifactId=jboss-jaxrs-api_2.0_spec \
    -Dversion=1.0.0.Final -Dpackaging=jar -DgeneratePom=true
