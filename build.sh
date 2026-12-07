#!/bin/bash -e

# BEGIN COPYRIGHT BLOCK
# (C) 2018 Red Hat, Inc.
# All rights reserved.
# END COPYRIGHT BLOCK

SCRIPT_PATH=$(readlink -f "$0")
SCRIPT_NAME=$(basename "$SCRIPT_PATH")
SRC_DIR=$(dirname "$SCRIPT_PATH")

NAME=pki
PRODUCT_NAME=
PRODUCT_ID=
PRODUCT_VERSION=
THEME=

WORK_DIR=

PREFIX_DIR="/usr"
INCLUDE_DIR="/usr/include"

if [ "$HOSTTYPE" = "x86_64" ]; then
   LIB_DIR="/usr/lib64"
else
   LIB_DIR="/usr/lib"
fi
SBIN_DIR="/usr/sbin"

SYSCONF_DIR="/etc"
SHARE_DIR="/usr/share"

CMAKE="cmake"
C_FLAGS=
CXX_FLAGS=

JNI_DIR="/usr/lib/java"
UNIT_DIR="/usr/lib/systemd/system"

PYTHON=
PYTHON_DIR=

INSTALL_DIR=

SOURCE_TAG=
SPEC_TEMPLATE="$SRC_DIR/pki.spec"
SPEC_FILE=

WITH_TIMESTAMP=
WITH_COMMIT_ID=
DIST=

WITH_JAVA=true
WITH_CONSOLE=
WITH_ACME_DNSJAVA=false
RUN_TESTS=true

WITH_APIV1=true

PKG_LIST="base, server, ca, kra, ocsp, tks, tps, acme, est, javadoc, theme, meta, tests, debug"
ALL_PKGS=( $(echo "$PKG_LIST" | sed 's/ *, */ /g') )

WITH_PKGS=
WITHOUT_PKGS=

VERBOSE=
DEBUG=

usage() {
    echo "Usage: $SCRIPT_NAME [OPTIONS] <target>"
    echo
    echo "Options:"
    echo "    --name=<name>                Package name (default: $NAME)."
    echo "    --product-name=<name>        Use the specified product name."
    echo "    --product-id=<ID>            Use the specified product ID."
    echo "    --product-version=<version>  Use the specified product version."
    echo "    --theme=<name>               Use the specified theme."
    echo "    --work-dir=<path>            Working directory (default: ~/build/$NAME)."
    echo "    --prefix-dir=<path>          Prefix directory (default: $PREFIX_DIR)"
    echo "    --include-dir=<path>         Include directory (default: $INCLUDE_DIR)"
    echo "    --lib-dir=<path>             Library directory (default: $LIB_DIR)"
    echo "    --sbin-dir=<path>            Superuser binary directory (default: $SBIN_DIR)"
    echo "    --sysconf-dir=<path>         System configuration directory (default: $SYSCONF_DIR)"
    echo "    --share-dir=<path>           Share directory (default: $SHARE_DIR)"
    echo "    --cmake=<path>               Path to CMake executable"
    echo "    --c-flags=<flags>            C compiler flags"
    echo "    --java-home=<path>           Java home directory"
    echo "    --jni-dir=<path>             JNI directory (default: $JNI_DIR)"
    echo "    --unit-dir=<path>            Systemd unit directory (default: $UNIT_DIR)"
    echo "    --python=<path>              Path to Python executable (default: $PYTHON)"
    echo "    --python-dir=<path>          Path to Python modules"
    echo "    --install-dir=<path>         Installation directory"
    echo "    --source-tag=<tag>           Generate RPM sources from a source tag."
    echo "    --spec=<file>                Use the specified RPM spec (default: $SPEC_TEMPLATE)."
    echo "    --with-timestamp             Append timestamp to RPM version number."
    echo "    --with-commit-id             Append commit ID to RPM version number."
    echo "    --dist=<name>                Distribution name (e.g. fc28)."
    echo "    --without-java               Do not build Java binaries."
    echo "    --with-console               Build console package."
    echo "    --with-acme-dnsjava          Build the optional ACME dnsjava CAA adapter."
    echo "    --with-pkgs=<list>           Build packages specified in comma-separated list only."
    echo "    --without-pkgs=<list>        Build everything except packages specified in comma-separated list."
    echo "    --without-test               Do not run unit tests."
    echo "    --without-apiv1              Do not build API V1 in any of the subpackages."
    echo " -v,--verbose                    Run in verbose mode."
    echo "    --debug                      Run in debug mode."
    echo "    --help                       Show help message."
    echo
    echo "Packages:"
    echo "    $PKG_LIST"
    echo
    echo "Target:"
    echo "    dist     Build PKI binaries (default)."
    echo "    install  Install PKI binaries."
    echo "    src      Generate RPM sources."
    echo "    spec     Generate RPM spec."
    echo "    srpm     Build SRPM package."
    echo "    rpm      Build RPM packages."
}

# Binary and source-only builds need this check too; RPM prep checks separately.
validate_dnsjava_version() {
    local upstream="${1%%.redhat-*}"
    local major minor patch
    IFS=. read -r major minor patch <<< "$upstream"
    if (( major < 3 || (major == 3 && (minor < 7 || (minor == 7 && patch < 1))) )); then
        echo "ERROR: dnsjava 3.7.1 or newer is required: $1" >&2
        exit 1
    fi
}

generate_rpm_sources() {

    PREFIX="pki-$FULL_VERSION"
    TARBALL="$PREFIX.tar.gz"

    # Read prepared inputs only for enabled builds. One matching JAR/POM pair
    # makes the generated source archive independent of the developer's cache.
    DNSJAVA_INPUTS=()
    if [ "$WITH_ACME_DNSJAVA" = true ] ; then
        local jars=("$SRC_DIR"/base/acme/lib/dnsjava-*.jar)
        if [ "${#jars[@]}" -ne 1 ] || [ ! -f "${jars[0]}" ] ; then
            echo "ERROR: Supply exactly one dnsjava runtime JAR in base/acme/lib."
            exit 1
        fi
        local jar_name="${jars[0]##*/}"
        DNSJAVA_VERSION="${jar_name#dnsjava-}"
        DNSJAVA_VERSION="${DNSJAVA_VERSION%.jar}"
        if [[ ! "$DNSJAVA_VERSION" =~ ^([0-9]+\.[0-9]+\.[0-9]+)(\.redhat-[0-9]+)?$ ]] ; then
            echo "ERROR: Unsupported dnsjava version: $DNSJAVA_VERSION"
            exit 1
        fi
        DNSJAVA_UPSTREAM_VERSION="${BASH_REMATCH[1]}"
        validate_dnsjava_version "$DNSJAVA_VERSION"
        local pom="base/acme/lib/dnsjava-$DNSJAVA_VERSION.pom"
        if [ ! -f "$SRC_DIR/$pom" ] ; then
            echo "ERROR: Supply the matching dnsjava POM: $pom"
            exit 1
        fi
        DNSJAVA_INPUTS=("base/acme/lib/$jar_name" "$pom")
    fi

    if [ "$SOURCE_TAG" != "" ] ; then

        if [ "$VERBOSE" = true ] ; then
            echo "Generating $TARBALL from $SOURCE_TAG tag"
        fi

        git -C "$SRC_DIR" \
            archive \
            --format=tar \
            --prefix "$PREFIX/" \
            -o "$WORK_DIR/SOURCES/$PREFIX.tar" \
            "$SOURCE_TAG"

        if [ "$SOURCE_TAG" != "HEAD" ] ; then

            TAG_ID="$(git -C "$SRC_DIR" rev-parse "$SOURCE_TAG")"
            HEAD_ID="$(git -C "$SRC_DIR" rev-parse HEAD)"

            if [ "$TAG_ID" != "$HEAD_ID" ] ; then
                generate_patch
            fi
        fi

    else

        if [ "$VERBOSE" = true ] ; then
            echo "Generating $TARBALL"
        fi

        tar cf "$WORK_DIR/SOURCES/$PREFIX.tar" \
            --transform "s,^./,$PREFIX/," \
            --exclude .git \
            --exclude ./base/acme/lib \
            --exclude .svn \
            --exclude .swp \
            --exclude .metadata \
            --exclude .tox \
            --exclude build \
            --exclude dist \
            --exclude target \
            --exclude MANIFEST \
            --exclude *.pyc \
            --exclude __pycache__ \
            -C "$SRC_DIR" \
            .
    fi

    # Append the selected dependency before compression, including with
    # --source-tag. Default builds omit prepared dnsjava inputs.
    if [ "$WITH_ACME_DNSJAVA" = true ] ; then
        # Match git archive ownership and archive the selected file contents,
        # including when the prepared inputs are symlinks.
        tar --append --dereference --owner=0 --group=0 \
            --transform "s,^,$PREFIX/," \
            --file "$WORK_DIR/SOURCES/$PREFIX.tar" \
            -C "$SRC_DIR" "${DNSJAVA_INPUTS[@]}"
    fi
    gzip -n -c "$WORK_DIR/SOURCES/$PREFIX.tar" > "$WORK_DIR/SOURCES/$TARBALL"
    rm "$WORK_DIR/SOURCES/$PREFIX.tar"
}

get_tomcat_app_server() {
    release_file="/etc/os-release"   
    fedora_cutoff=$1
    rhel_cutoff=$2
    app_server_9=tomcat-9.0
    app_server_10=tomcat-10.1
    app_server=""
    distro=""
    ver=""
    ID=""
    VERSION_ID=""

    ID=$(sed -n  's/^ID=//p;' $release_file | tr -d '"')
    # Get only the OS major version. No tomcat change in minor versions are expected
    VERSION_ID=$(sed -n  's/^VERSION_ID="\?\([0-9]*\).*/\1/p;' $release_file)

    case "$ID" in
         "rhel")
             distro="rhel"
             ver=$VERSION_ID
             ;;
         "fedora")
             distro="fedora"
             ver=$VERSION_ID
             ;;
         "ol")
             distro="rhel"
             ver=$VERSION_ID
             ;;
         "centos")
             distro="rhel"
             ver=$VERSION_ID
             ;;
         "rocky")
             distro="rhel"
             ver=$VERSION_ID
             ;;
         "eln")
             distro="rhel"
             ver=$VERSION_ID
             ;;
         *)
             echo $app_server_9
             return
             ;;
     esac      

     if [ "$distro" = "fedora" ]; then
         if [ $ver -ge $fedora_cutoff ]; then
             app_server=$app_server_10
         else
             app_server=$app_server_9
         fi
     else
	 if [ $ver -ge $rhel_cutoff ]; then
             app_server=$app_server_10
         else
             app_server=$app_server_9
         fi
     fi

     echo $app_server
}

generate_patch() {

    PATCH="pki-$FULL_VERSION.patch"

    if [ "$VERBOSE" = true ] ; then
        echo "Generating $PATCH for all changes since $SOURCE_TAG tag"
    fi

    git -C "$SRC_DIR" \
        format-patch \
        --stdout \
        "$SOURCE_TAG" \
        > "$WORK_DIR/SOURCES/$PATCH"
}

generate_rpm_spec() {

    SPEC_FILE="$WORK_DIR/SPECS/$NAME.spec"

    if [ "$VERBOSE" = true ] ; then
        echo "Creating $SPEC_FILE"
    fi

    cp "$SPEC_TEMPLATE" "$SPEC_FILE"

    # hard-code package name
    sed -i "s/^\(Name: *\).*\$/\1${NAME}/g" "$SPEC_FILE"

    # hard-code product name
    sed -i "s/^\(%global *product_name *\).*\$/\1$PRODUCT_NAME/g" "$SPEC_FILE"

    # hard-code product ID
    sed -i "s/^\(%global *product_id *\).*\$/\1$PRODUCT_ID/g" "$SPEC_FILE"

    # hard-code product version
    sed -i "s/^\(%global *product_version *\).*\$/\1$PRODUCT_VERSION/g" "$SPEC_FILE"
    sed -i "s/%undefine *product_version/%global product_version $PRODUCT_VERSION/g" "$SPEC_FILE"

    # hard-code theme
    sed -i "s/^\(%global *theme *\).*\$/\1$THEME/g" "$SPEC_FILE"

    # hard-code timestamp
    if [ "$TIMESTAMP" != "" ] ; then
        sed -i "s/%undefine *timestamp/%global timestamp $TIMESTAMP/g" "$SPEC_FILE"
    fi

    # hard-code commit ID
    if [ "$COMMIT_ID" != "" ] ; then
        sed -i "s/%undefine *commit_id/%global commit_id $COMMIT_ID/g" "$SPEC_FILE"
    fi

    # hard-code patch
    if [ "$PATCH" != "" ] ; then
        sed -i "s/# Patch: pki-VERSION-RELEASE.patch/Patch: $PATCH/g" "$SPEC_FILE"
    fi

    if [ "$WITH_CONSOLE" = true ] ; then
        # convert bcond_with into bcond_without to build console by default
        sed -i "s/%bcond_with *console\$/%bcond_without console/g" "$SPEC_FILE"
    fi

    if [ "$WITH_ACME_DNSJAVA" = true ] ; then
        sed -i "s/%bcond_with *acme_dnsjava\$/%bcond_without acme_dnsjava/g" "$SPEC_FILE"
        sed -i "s/^%global *dnsjava_version .*\$/%global dnsjava_version $DNSJAVA_VERSION/" "$SPEC_FILE"
        sed -i "s/^%global *dnsjava_upstream_version .*\$/%global dnsjava_upstream_version $DNSJAVA_UPSTREAM_VERSION/" "$SPEC_FILE"
    fi

    # hard-code packages to build
    for package in "${PKGS_TO_SKIP[@]}"
    do
        # convert bcond_without into bcond_with to skip the package by default
        sed -i "s/^%bcond_without *\($package\)\$/%bcond_with \1/g" "$SPEC_FILE"
    done

    if [ "$RUN_TESTS" = false ] ; then
        # convert bcond_without into bcond_with to skip unit tests by default
        sed -i "s/%bcond_without *test\$/%bcond_with test/g" "$SPEC_FILE"
    fi

    # rpmlint "$SPEC_FILE"
}

while getopts v-: arg ; do
    case $arg in
    v)
        VERBOSE=true
        ;;
    -)
        LONG_OPTARG="${OPTARG#*=}"

        case $OPTARG in
        name=?*)
            NAME="$LONG_OPTARG"
            ;;
        product-name=?*)
            PRODUCT_NAME="$LONG_OPTARG"
            ;;
        product-id=?*)
            PRODUCT_ID="$LONG_OPTARG"
            ;;
        product-version=?*)
            PRODUCT_VERSION="$LONG_OPTARG"
            ;;
        theme=?*)
            THEME="$LONG_OPTARG"
            ;;
        work-dir=?*)
            WORK_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        prefix-dir=?*)
            PREFIX_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        include-dir=?*)
            INCLUDE_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        lib-dir=?*)
            LIB_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        sbin-dir=?*)
            SBIN_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        sysconf-dir=?*)
            SYSCONF_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        share-dir=?*)
            SHARE_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        cmake=?*)
            CMAKE=$(readlink -f "$LONG_OPTARG")
            ;;
        c-flags=?*)
            C_FLAGS="$LONG_OPTARG"
            ;;
        cxx-flags=?*)
            CXX_FLAGS="$LONG_OPTARG"
            ;;
        java-home=?*)
            # Don't convert Java home into an absolute path since that
            # will prevent PKI from running with other OpenJDK releases.
            JAVA_HOME="$LONG_OPTARG"
            ;;
        jni-dir=?*)
            JNI_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        unit-dir=?*)
            UNIT_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        python=?*)
            PYTHON=$(readlink -f "$LONG_OPTARG")
            ;;
        python-dir=?*)
            PYTHON_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        install-dir=?*)
            INSTALL_DIR=$(readlink -f "$LONG_OPTARG")
            ;;
        source-tag=?*)
            SOURCE_TAG="$LONG_OPTARG"
            ;;
        spec=?*)
            SPEC_TEMPLATE="$LONG_OPTARG"
            ;;
        with-timestamp)
            WITH_TIMESTAMP=true
            ;;
        with-commit-id)
            WITH_COMMIT_ID=true
            ;;
        dist=?*)
            DIST="$LONG_OPTARG"
            ;;
        without-java)
            WITH_JAVA=false
            ;;
        with-console)
            WITH_CONSOLE=true
            ;;
        with-acme-dnsjava)
            WITH_ACME_DNSJAVA=true
            ;;
        with-pkgs=?*)
            if [ "$WITHOUT_PKGS" != "" ]; then
                echo "ERROR: The --with-pkgs and --without-pkgs options are mutually exclusive" >&2
                exit 1
            fi
            WITH_PKGS="$LONG_OPTARG"
            ;;
        without-pkgs=?*)
            if [ "$WITH_PKGS" != "" ]; then
                echo "ERROR: The --with-pkgs and --without-pkgs options are mutually exclusive" >&2
                exit 1
            fi
            WITHOUT_PKGS="$LONG_OPTARG"
            ;;
        without-test)
            RUN_TESTS=false
            ;;
        without-apiv1)
            WITH_APIV1=false
            ;;
        verbose)
            VERBOSE=true
            ;;
        debug)
            VERBOSE=true
            DEBUG=true
            ;;
        help)
            usage
            exit
            ;;
        '')
            break # "--" terminates argument processing
            ;;
        name* | product-name* | product-id* | product-version* | theme* | work-dir* | \
        prefix-dir* | include-dir* | lib-dir* | sysconf-dir* | share-dir* | \
        cmake* | c-flags* | java-home* | jni-dir* | \
        unit-dir* | python* | python-dir* | install-dir* | \
        source-tag* | spec* | with-pkgs* | without-pkgs* | dist* )
            echo "ERROR: Missing argument for --$OPTARG option" >&2
            exit 1
            ;;
        *)
            echo "ERROR: Illegal option --$OPTARG" >&2
            exit 1
            ;;
        esac
        ;;
    \?)
        exit 1 # getopts already reported the illegal option
        ;;
    esac
done

# remove parsed options and args from $@ list
shift $((OPTIND-1))

if [ "$#" -lt 1 ] ; then
    BUILD_TARGET=dist
else
    BUILD_TARGET=$1
fi

if [ "$WORK_DIR" = "" ] ; then
    WORK_DIR="$HOME/build/$NAME"
fi

if [ "$WITH_PKGS" != "" ] ; then

    PKGS_TO_BUILD=( $(echo "$WITH_PKGS" | sed 's/ *, */ /g') )
    PKGS_TO_SKIP=()

    for package in "${ALL_PKGS[@]}"
    do
        # if package is not in PKGS_TO_BUILD, skip
        if [[ ! " ${PKGS_TO_BUILD[*]} " =~ " $package " ]]; then
            PKGS_TO_SKIP+=($package)
        fi
    done

else
    PKGS_TO_SKIP=( $(echo "$WITHOUT_PKGS" | sed 's/ *, */ /g') )
    PKGS_TO_BUILD=()

    for package in "${ALL_PKGS[@]}"
    do
        # if package is not in PKGS_TO_SKIP, build
        if [[ ! " ${PKGS_TO_SKIP[*]} " =~ " $package " ]]; then
            PKGS_TO_BUILD+=($package)
        fi
    done
fi

if [ "$DEBUG" = true ] ; then
    echo "NAME: $NAME"
    echo "WORK_DIR: $WORK_DIR"
    echo "PREFIX_DIR: $PREFIX_DIR"
    echo "INCLUDE_DIR: $INCLUDE_DIR"
    echo "LIB_DIR: $LIB_DIR"
    echo "SBIN_DIR: $SBIN_DIR"
    echo "SYSCONF_DIR: $SYSCONF_DIR"
    echo "SHARE_DIR: $SHARE_DIR"
    echo "CMAKE: $CMAKE"
    echo "C_FLAGS: $C_FLAGS"
    echo "CXX_FLAGS: $CXX_FLAGS"
    echo "JAVA_HOME: $JAVA_HOME"
    echo "JNI_DIR: $JNI_DIR"
    echo "PYTHON: $PYTHON"
    echo "PYTHON_DIR: $PYTHON_DIR"
    echo "UNIT_DIR: $UNIT_DIR"
    echo "INSTALL_DIR: $INSTALL_DIR"
    echo "BUILD_TARGET: $BUILD_TARGET"
fi

if [ "$BUILD_TARGET" != "dist" ] &&
        [ "$BUILD_TARGET" != "install" ] &&
        [ "$BUILD_TARGET" != "src" ] &&
        [ "$BUILD_TARGET" != "spec" ] &&
        [ "$BUILD_TARGET" != "srpm" ] &&
        [ "$BUILD_TARGET" != "rpm" ] ; then
    echo "ERROR: Invalid build target: $BUILD_TARGET" >&2
    exit 1
fi

################################################################################
# Initialization
################################################################################

if [ "$VERBOSE" = true ] ; then
    echo "Initializing $WORK_DIR"
fi

mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

spec=$(<"$SPEC_TEMPLATE")

if [ "$PRODUCT_NAME" = "" ] ; then
    # if product name not specified, get from spec template

    regex=$'%global *product_name *([^\n]+)'
    if [[ $spec =~ $regex ]] ; then
        PRODUCT_NAME="${BASH_REMATCH[1]}"
    else
        echo "ERROR: Missing product_name macro in $SPEC_TEMPLATE"
        exit 1
    fi
fi

if [ "$DEBUG" = true ] ; then
    echo "PRODUCT_NAME: $PRODUCT_NAME"
fi

if [ "$PRODUCT_ID" = "" ] ; then
    # if product ID not specified, get from spec template

    regex=$'%global *product_id *([^\n]+)'
    if [[ $spec =~ $regex ]] ; then
        PRODUCT_ID="${BASH_REMATCH[1]}"
    else
        echo "ERROR: Missing product_id macro in $SPEC_TEMPLATE"
        exit 1
    fi
fi

if [ "$DEBUG" = true ] ; then
    echo "PRODUCT_ID: $PRODUCT_ID"
fi

if [ "$THEME" = "" ] ; then
    # if theme not specified, get from spec template

    regex=$'%global *theme *([^\n]+)'
    if [[ $spec =~ $regex ]] ; then
        THEME="${BASH_REMATCH[1]}"
    else
        echo "ERROR: Missing theme macro in $SPEC_TEMPLATE"
        exit 1
    fi
fi

if [ "$DEBUG" = true ] ; then
    echo "THEME: $THEME"
fi

regex=$'%global *major_version *([^\n]+)'
if [[ $spec =~ $regex ]] ; then
    MAJOR_VERSION="${BASH_REMATCH[1]}"
else
    echo "ERROR: Missing major_version macro in $SPEC_TEMPLATE"
    exit 1
fi

regex=$'%global *minor_version *([^\n]+)'
if [[ $spec =~ $regex ]] ; then
    MINOR_VERSION="${BASH_REMATCH[1]}"
else
    echo "ERROR: Missing minor_version macro in $SPEC_TEMPLATE"
    exit 1
fi

regex=$'%global *update_version *([^\n]+)'
if [[ $spec =~ $regex ]] ; then
    UPDATE_VERSION="${BASH_REMATCH[1]}"
else
    echo "ERROR: Missing update_version macro in $SPEC_TEMPLATE"
    exit 1
fi

VERSION="$MAJOR_VERSION.$MINOR_VERSION.$UPDATE_VERSION"

if [ "$DEBUG" = true ] ; then
    echo "VERSION: $VERSION"
fi

if [ "$PRODUCT_VERSION" = "" ] ; then
    # if product version not specified, get from spec template

    regex=$'%global *product_version *([^\n]+)'
    if [[ $spec =~ $regex ]] ; then
        PRODUCT_VERSION="${BASH_REMATCH[1]}"
    else
        PRODUCT_VERSION="$VERSION"
    fi
fi

if [ "$DEBUG" = true ] ; then
    echo "PRODUCT_VERSION: $PRODUCT_VERSION"
fi

regex=$'%global *phase *([^\n]+)'
if [[ $spec =~ $regex ]] ; then
    PHASE="${BASH_REMATCH[1]}"
fi

if [ "$DEBUG" = true ] ; then
    echo "PHASE: $PHASE"
fi

if [ "$WITH_TIMESTAMP" = true ] ; then
    TIMESTAMP=$(date -u +"%Y%m%d%H%M%S")
fi

if [ "$DEBUG" = true ] ; then
    echo "TIMESTAMP: $TIMESTAMP"
fi

if [ "$WITH_COMMIT_ID" = true ]; then
    COMMIT_ID=$(git -C "$SRC_DIR" rev-parse --short=8 HEAD)
fi

if [ "$DEBUG" = true ] ; then
    echo "COMMIT_ID: $COMMIT_ID"
fi

if [ "$PHASE" = "" ]; then
    FULL_VERSION="$VERSION"
else
    FULL_VERSION="$VERSION-$PHASE"
fi

if [ "$DEBUG" = true ] ; then
    echo "FULL_VERSION: $FULL_VERSION"
fi

regex=$'%global *p11_kit_trust *([^\n]+)'
if [[ $spec =~ $regex ]] ; then
    P11_KIT_TRUST="${BASH_REMATCH[1]}"
else
    echo "ERROR: Missing p11_kit_trust macro in $SPEC_TEMPLATE"
    exit 1
fi

if [ "$DEBUG" = true ] ; then
    echo "P11_KIT_TRUST: $P11_KIT_TRUST"
fi

#First arg is fedora cutoff, second is rhel cutoff.
APP_SERVER=$(get_tomcat_app_server 43 10)

export APP_SERVER_CM=$APP_SERVER

if [ "$DEBUG" = true ] ; then
    echo "APP_SERVER: $APP_SERVER"
fi

################################################################################
# Build PKI
################################################################################

if [ "$BUILD_TARGET" = "dist" ] ; then

    if [ "$VERBOSE" = true ] ; then
        echo "Building $NAME"
    fi

    OPTIONS=()

    OPTIONS+=(-S $SRC_DIR)
    OPTIONS+=(-B $WORK_DIR)

    # Set environment variables for CMake
    # (see /usr/lib/rpm/macros.d/macros.cmake)

    OPTIONS+=(-DCMAKE_C_FLAGS_RELEASE:STRING=-DNDEBUG)
    OPTIONS+=(-DCMAKE_CXX_FLAGS_RELEASE:STRING=-DNDEBUG)
    OPTIONS+=(-DCMAKE_Fortran_FLAGS_RELEASE:STRING=-DNDEBUG)
    OPTIONS+=(-DCMAKE_VERBOSE_MAKEFILE:BOOL=ON)
    OPTIONS+=(-DCMAKE_INSTALL_DO_STRIP:BOOL=OFF)
    OPTIONS+=(-DCMAKE_INSTALL_PREFIX:PATH=$PREFIX_DIR)

    OPTIONS+=(-DINCLUDE_INSTALL_DIR:PATH=$INCLUDE_DIR)
    OPTIONS+=(-DLIB_INSTALL_DIR:PATH=$LIB_DIR)
    OPTIONS+=(-DSBIN_INSTALL_DIR:PATH=$SBIN_DIR)
    OPTIONS+=(-DSYSCONF_INSTALL_DIR:PATH=$SYSCONF_DIR)
    OPTIONS+=(-DSHARE_INSTALL_PREFIX:PATH=$SHARE_DIR)

    OPTIONS+=(-DLIB_SUFFIX=64)
    OPTIONS+=(-DBUILD_SHARED_LIBS:BOOL=ON)
    OPTIONS+=(-DCMAKE_C_FLAGS:STRING="$C_FLAGS")
    OPTIONS+=(-DCMAKE_CXX_FLAGS:STRING="$CXX_FLAGS")

    if [ "$VERBOSE" = true ] ; then
        OPTIONS+=(-DCMAKE_JAVA_COMPILE_FLAGS:STRING="-Xlint:deprecation")
        OPTIONS+=(-DCMAKE_INSTALL_MESSAGE:STRING=ALWAYS)
    fi

    OPTIONS+=(--no-warn-unused-cli)
    OPTIONS+=(-DPRODUCT_NAME="$PRODUCT_NAME")
    OPTIONS+=(-DPRODUCT_VERSION="$PRODUCT_VERSION")
    OPTIONS+=(-DTHEME=$THEME)
    OPTIONS+=(-DVERSION=$VERSION)

    if [ "$PHASE" != "" ] ; then
        OPTIONS+=(-DPHASE=$PHASE)
    fi

    OPTIONS+=(-DVAR_INSTALL_DIR:PATH=/var)
    OPTIONS+=(-DP11_KIT_TRUST=$P11_KIT_TRUST)

    if [ "$JAVA_HOME" != "" ] ; then
        OPTIONS+=(-DJAVA_HOME=$JAVA_HOME)
    fi

    OPTIONS+=(-DJAVA_LIB_INSTALL_DIR=$JNI_DIR)
    OPTIONS+=(-DAPP_SERVER=$APP_SERVER)

    if [ "$PYTHON" != "" ] ; then
        OPTIONS+=(-DPYTHON_EXECUTABLE=$PYTHON)
    fi

    if [ "$PYTHON_DIR" != "" ] ; then
        OPTIONS+=(-DPYTHON3_SITE_PACKAGES=$PYTHON_DIR)
    fi

    OPTIONS+=(-DSYSTEMD_LIB_INSTALL_DIR=$UNIT_DIR)

    if [ "$WITH_JAVA" = false ] ; then
        OPTIONS+=(-DWITH_JAVA=FALSE)
    fi

    for package in "${PKGS_TO_SKIP[@]}"
    do
        package=${package^^}
        OPTIONS+=(-DWITH_$package:BOOL=OFF)
    done

    for package in "${PKGS_TO_BUILD[@]}"
    do
        package=${package^^}
        OPTIONS+=(-DWITH_$package:BOOL=ON)
    done

    if [ "$WITH_CONSOLE" = true ] ; then
        OPTIONS+=(-DWITH_CONSOLE:BOOL=ON)
    fi

    # Reset the cached selection too when reusing a previously enabled build.
    OPTIONS+=(-DWITH_ACME_DNSJAVA:BOOL=$WITH_ACME_DNSJAVA)

    if [ "$RUN_TESTS" = false ] ; then
        OPTIONS+=(-DRUN_TESTS:BOOL=OFF)
    fi

    if [ "$WITH_APIV1" = false ] ; then
        OPTIONS+=(-DWITH_APIV1:BOOL=OFF)
    fi

    $CMAKE "${OPTIONS[@]}"

    OPTIONS=()

    if [ "$VERBOSE" = true ] ; then
        OPTIONS+=(VERBOSE=1)
    fi

    OPTIONS+=(CMAKE_NO_VERBOSE=1)
    OPTIONS+=(--no-print-directory)

    if [ "$WITH_JAVA" = true ] ; then
        # build Java binaries
        make "${OPTIONS[@]}" java
    fi

    if [ "$THEME" != "" ] ; then
        # build PKI theme
        make "${OPTIONS[@]}" theme
    fi

    if [[ " ${PKGS_TO_BUILD[*]} " =~ " javadoc " ]]; then
        # build Javadoc
        make "${OPTIONS[@]}" javadoc
    fi

    # build native binaries
    make "${OPTIONS[@]}" all

    if [ "$RUN_TESTS" = true ] ; then
        ctest --output-on-failure
    fi

    echo
    echo "Build artifacts:"

    if [ "$WITH_JAVA" = true ] ; then
        echo "- Java binaries:"
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " base " ]]; then
            echo "    $WORK_DIR/dist/pki-common.jar"
            echo "    $WORK_DIR/dist/pki-tools.jar"
        fi
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " server " ]]; then
            echo "    $WORK_DIR/dist/pki-tomcat.jar"
            echo "    $WORK_DIR/dist/pki-tomcat-9.0.jar"
            echo "    $WORK_DIR/dist/pki-server.jar"
            echo "    $WORK_DIR/dist/pki-server-webapp.jar"
        fi
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " ca " ]]; then
            echo "    $WORK_DIR/dist/pki-ca.jar"
        fi
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " kra " ]]; then
            echo "    $WORK_DIR/dist/pki-kra.jar"
        fi
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " ocsp " ]]; then
            echo "    $WORK_DIR/dist/pki-ocsp.jar"
        fi
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " tks " ]]; then
            echo "    $WORK_DIR/dist/pki-tks.jar"
        fi
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " tps " ]]; then
            echo "    $WORK_DIR/dist/pki-tps.jar"
        fi
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " acme " ]]; then
            echo "    $WORK_DIR/dist/pki-acme.jar"
        fi
        if [[ " ${PKGS_TO_BUILD[*]} " =~ " est " ]]; then
            echo "    $WORK_DIR/dist/pki-est.jar"
        fi
        if [ "$WITH_CONSOLE" = true ] ; then
            echo "    $WORK_DIR/dist/pki-console.jar"
        fi
    fi

    echo "- native binaries:"
    echo "    $WORK_DIR/base/tools/src/main/native/pistool/src/pistool"
    echo "    $WORK_DIR/base/tools/src/main/native/setpin/setpin"
    echo "    $WORK_DIR/base/tools/src/main/native/tkstool/tkstool"
    echo "    $WORK_DIR/base/tools/src/main/native/tpsclient/src/libpki-tps.so"
    echo "    $WORK_DIR/base/tools/src/main/native/tpsclient/tools/raclient/tpsclient"

    echo "- documentation:"
    echo "    $WORK_DIR/base/common/python/man"
    echo "    $WORK_DIR/base/common/man"
    echo "    $WORK_DIR/base/tools/src/main/native/tpsclient/man"
    echo "    $WORK_DIR/base/tools/man"
    echo "    $WORK_DIR/base/server/man"
    echo "    $WORK_DIR/base/tps/man"
    echo "    $WORK_DIR/base/common/python/html"
    if [[ " ${PKGS_TO_BUILD[*]} " =~ " javadoc " ]]; then
        echo "    $WORK_DIR/base/javadoc/javadoc/pki"
    fi

    echo
    echo "To install the build: $0 install"
    echo "To create RPM packages: $0 rpm"
    echo

    exit
fi

################################################################################
# Install PKI
################################################################################

if [ "$BUILD_TARGET" = "install" ] ; then

    if [ "$VERBOSE" = true ] ; then
        echo "Installing $NAME"
    fi

    OPTIONS=()

    if [ "$VERBOSE" = true ] ; then
        OPTIONS+=(VERBOSE=1)
    fi

    OPTIONS+=(CMAKE_NO_VERBOSE=1)
    OPTIONS+=(DESTDIR=$INSTALL_DIR)
    OPTIONS+=(INSTALL="install -p")
    OPTIONS+=(--no-print-directory)

    make "${OPTIONS[@]}" install

    exit
fi

################################################################################
# Prepare RPM build
################################################################################

echo "Building $NAME-$FULL_VERSION"

rm -rf BUILD
rm -rf BUILDROOT
rm -rf RPMS
rm -rf SOURCES
rm -rf SPECS
rm -rf SRPMS

mkdir BUILD
mkdir BUILDROOT
mkdir RPMS
mkdir SOURCES
mkdir SPECS
mkdir SRPMS

################################################################################
# Generate RPM sources
################################################################################

generate_rpm_sources

echo "RPM sources:"
find "$WORK_DIR/SOURCES" -type f -printf " %p\n"

if [ "$BUILD_TARGET" = "src" ] ; then
    exit
fi

################################################################################
# Generate RPM spec
################################################################################

generate_rpm_spec

echo "RPM spec:"
find "$WORK_DIR/SPECS" -type f -printf " %p\n"

if [ "$BUILD_TARGET" = "spec" ] ; then
    exit
fi

################################################################################
# Build source package
################################################################################

OPTIONS=()

OPTIONS+=(--quiet)
OPTIONS+=(--define "_topdir ${WORK_DIR}")

if [ "$DIST" != "" ] ; then
    OPTIONS+=(--define "dist .$DIST")
fi

if [ "$RUN_TESTS" = false ] ; then
    OPTIONS+=(--without test)
fi

if [ "$WITH_APIV1" = false ] ; then
    OPTIONS+=(--without apiv1)
fi

if [ "$DEBUG" = true ] ; then
    echo "rpmbuild -bs" "${OPTIONS[@]}" " $SPEC_FILE"
fi

# build SRPM with user-provided options
rpmbuild -bs "${OPTIONS[@]}" "$SPEC_FILE"

rc=$?

if [ $rc != 0 ]; then
    echo "ERROR: Unable to build SRPM package"
    exit 1
fi

SRPM="$(find "$WORK_DIR/SRPMS" -type f)"

echo "SRPM package:"
echo " $SRPM"

if [ "$BUILD_TARGET" = "srpm" ] ; then
    exit
fi

################################################################################
# Build binary packages
################################################################################

OPTIONS=()

if [ "$VERBOSE" = true ] ; then
    OPTIONS+=(--define "_verbose 1")
fi

OPTIONS+=(--define "_topdir ${WORK_DIR}")

if [ "$WITH_APIV1" = false ] ; then
    OPTIONS+=(--without apiv1)
fi

if [ "$DEBUG" = true ] ; then
    echo "rpmbuild --rebuild" "${OPTIONS[@]}" "$SRPM"
fi

# rebuild RPM with hard-coded options in SRPM
rpmbuild --rebuild "${OPTIONS[@]}" "$SRPM"

rc=$?

if [ $rc != 0 ]; then
    echo "ERROR: Unable to build RPM packages"
    exit 1
fi

# install SRPM to restore sources and spec file removed during rebuild
rpm -i --define "_topdir $WORK_DIR" "$SRPM"

# flatten folder
find "$WORK_DIR/RPMS" -mindepth 2 -type f -exec mv -i '{}' "$WORK_DIR/RPMS" ';'

# remove empty subfolders
find "$WORK_DIR/RPMS" -mindepth 1 -type d -delete

echo "RPM packages:"
find "$WORK_DIR/RPMS" -type f -printf " %p\n"
