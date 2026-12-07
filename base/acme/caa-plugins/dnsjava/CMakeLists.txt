project(acme-dnsjava NONE)

# base/CMakeLists.txt resolves DNSJAVA_JAR from base/acme/lib (bundled) or from
# the system/XMVN artifact. Keep the adapter optional so default builds do not
# require dnsjava.
if(NOT IS_ABSOLUTE "${DNSJAVA_JAR}" OR NOT EXISTS "${DNSJAVA_JAR}")
    message(FATAL_ERROR "The ACME dnsjava adapter requires dnsjava 3.7.1 or newer; put it in base/acme/lib or set DNSJAVA_JAR to an absolute JAR path")
endif()

# Read the artifact before using filename fallbacks: system JARs and explicit
# overrides can use an unversioned dnsjava.jar name. This checks compatibility;
# artifact approval and checksum verification belong to the input supply process.
set(_dnsjava_manifest_dir "${CMAKE_CURRENT_BINARY_DIR}/dnsjava-manifest")
file(REMOVE_RECURSE "${_dnsjava_manifest_dir}")
file(ARCHIVE_EXTRACT INPUT "${DNSJAVA_JAR}"
    DESTINATION "${_dnsjava_manifest_dir}"
    PATTERNS "META-INF/MANIFEST.MF")
set(_dnsjava_manifest "${_dnsjava_manifest_dir}/META-INF/MANIFEST.MF")
set(_dnsjava_upstream "")
if(EXISTS "${_dnsjava_manifest}")
    file(STRINGS "${_dnsjava_manifest}" _dnsjava_version_lines REGEX "^Bundle-Version:[ \t]*")
    if(_dnsjava_version_lines)
        list(GET _dnsjava_version_lines 0 _dnsjava_version_line)
        string(REGEX REPLACE "^Bundle-Version:[ \t]*" "" _dnsjava_version_value "${_dnsjava_version_line}")
        string(REGEX MATCH "^([0-9]+\\.[0-9]+\\.[0-9]+)" _dnsjava_upstream "${_dnsjava_version_value}")
    endif()
endif()
file(REMOVE_RECURSE "${_dnsjava_manifest_dir}")

# Older repackaged inputs may omit Bundle-Version but retain a versioned filename.
if(NOT _dnsjava_upstream)
    get_filename_component(_dnsjava_name "${DNSJAVA_JAR}" NAME)
    if(_dnsjava_name MATCHES "^dnsjava-([0-9]+)\\.([0-9]+)\\.([0-9]+)(\\.redhat-[0-9]+)?\\.jar$")
        set(_dnsjava_upstream "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.${CMAKE_MATCH_3}")
    elseif(DEFINED DNSJAVA_VERSION AND NOT DNSJAVA_VERSION STREQUAL "")
        string(REGEX MATCH "^([0-9]+\\.[0-9]+\\.[0-9]+)" _dnsjava_upstream "${DNSJAVA_VERSION}")
    endif()
endif()

if(NOT _dnsjava_upstream)
    message(FATAL_ERROR "Cannot determine dnsjava version from ${DNSJAVA_JAR}; supply a JAR with Bundle-Version metadata")
endif()
if("${_dnsjava_upstream}" VERSION_LESS "3.7.1")
    message(FATAL_ERROR "The ACME dnsjava adapter requires dnsjava 3.7.1 or newer: ${DNSJAVA_JAR}")
endif()

javac(pki-acme-dnsjava-classes
    SOURCES src/main/java/*.java
    CLASSPATH ${PKI_ACME_JAR} ${DNSJAVA_JAR} ${SLF4J_API_JAR}
    OUTPUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/classes
    DEPENDS pki-acme-jar
)
add_dependencies(java pki-acme-dnsjava-classes)

set(PKI_ACME_DNSJAVA_JAR ${CMAKE_BINARY_DIR}/dist/pki-acme-dnsjava.jar
    CACHE INTERNAL "pki-acme-dnsjava.jar"
)
jar(pki-acme-dnsjava-jar
    CREATE ${PKI_ACME_DNSJAVA_JAR}
    INPUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/classes
    DEPENDS pki-acme-dnsjava-classes
)
add_dependencies(java pki-acme-dnsjava-jar)

add_custom_target(pki-acme-dnsjava-links ALL
    COMMENT "Creating links for the optional ACME DNS adapter")
file(RELATIVE_PATH DNSJAVA_ADAPTER_LINK
    "${DATA_INSTALL_DIR}/acme/webapps/acme/WEB-INF/lib"
    "${JAVA_JAR_INSTALL_DIR}/pki/pki-acme-dnsjava.jar")
add_custom_command(
    TARGET pki-acme-dnsjava-links POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory webapp/lib
    COMMAND ln -sf "${DNSJAVA_ADAPTER_LINK}" webapp/lib/pki-acme-dnsjava.jar
)

# A bundled JAR is installed privately in the ACME webapp. A system JAR stays
# external and is linked from its installed location.
if(DNSJAVA_BUNDLED)
    # Remove any link left by a previous system-mode configuration so the
    # directory install cannot replace the bundled file with a stale link.
    file(REMOVE "${CMAKE_CURRENT_BINARY_DIR}/webapp/lib/dnsjava.jar")
    add_custom_command(
        TARGET pki-acme-dnsjava-links POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E rm -f webapp/lib/dnsjava.jar
    )

    get_filename_component(DNSJAVA_BUNDLED_JAR "${DNSJAVA_JAR}" REALPATH)
    install(FILES "${DNSJAVA_BUNDLED_JAR}"
        DESTINATION ${DATA_INSTALL_DIR}/acme/webapps/acme/WEB-INF/lib
        RENAME dnsjava.jar)
    install(
        DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/webapp/lib/
        DESTINATION ${DATA_INSTALL_DIR}/acme/webapps/acme/WEB-INF/lib
        PATTERN "dnsjava.jar" EXCLUDE)
else()
    add_custom_command(
        TARGET pki-acme-dnsjava-links POST_BUILD
        COMMAND ln -sf ${DNSJAVA_LINK} webapp/lib/dnsjava.jar
    )
    install(
        DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/webapp/lib/
        DESTINATION ${DATA_INSTALL_DIR}/acme/webapps/acme/WEB-INF/lib)
endif()

if(WITH_JAVA)
    install(FILES ${PKI_ACME_DNSJAVA_JAR} DESTINATION ${JAVA_JAR_INSTALL_DIR}/pki)
endif()
