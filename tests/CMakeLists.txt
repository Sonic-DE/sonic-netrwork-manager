include(ECMAddTests)

find_package(Qt6 ${QT_MIN_VERSION} NO_MODULE REQUIRED Test)
set_package_properties(Qt6Test PROPERTIES PURPOSE "Required for autotests")

# The smoke tests run the kcmshell6 of the KCMUtils built against, never another desktop's on PATH.
find_program(KCMSHELL6_EXECUTABLE kcmshell6
    PATHS ${KF6KCMUtils_DIR}/../../../bin ${KF6KCMUtils_DIR}/../../../../bin
    NO_DEFAULT_PATH REQUIRED
)

ecm_add_test(
    simpleipv6test.cpp
    LINK_LIBRARIES Qt::Test plasmanm_editor
)

ecm_add_test(
    simpleipv4test.cpp
    LINK_LIBRARIES Qt::Test plasmanm_editor
)

ecm_add_test(
    simpleiplisttest.cpp
    LINK_LIBRARIES Qt::Test plasmanm_editor
)

# Built against a fixture instead of the installed provider database, whose contents change.
ecm_add_test(
    mobileproviderstest.cpp
    ${CMAKE_SOURCE_DIR}/libs/editor/mobileproviders.cpp
    ${CMAKE_BINARY_DIR}/libs/editor/plasma_nm_editor.cpp
    TEST_NAME mobileproviderstest
    LINK_LIBRARIES Qt::Test Qt::Xml KF6::NetworkManagerQt
)
target_include_directories(mobileproviderstest PRIVATE ${CMAKE_SOURCE_DIR}/libs/editor ${CMAKE_BINARY_DIR}/libs/editor)
target_compile_definitions(mobileproviderstest PRIVATE BROADBANDPROVIDER_DATABASE="${CMAKE_CURRENT_SOURCE_DIR}/data/serviceproviders.xml")

if(WITH_MODEMMANAGER_SUPPORT)
    add_test(NAME kcm_cellular_network_smoketest COMMAND ${KCMSHELL6_EXECUTABLE} --smoke-test kcm_cellular_network)
    set_tests_properties(kcm_cellular_network_smoketest PROPERTIES
        ENVIRONMENT_MODIFICATION QT_PLUGIN_PATH=path_list_prepend:${CMAKE_BINARY_DIR}/bin
    )
endif()

add_test(NAME kcm_networkmanagement_smoketest COMMAND ${KCMSHELL6_EXECUTABLE} --smoke-test kcm_networkmanagement)
set_tests_properties(kcm_networkmanagement_smoketest PROPERTIES
    ENVIRONMENT_MODIFICATION QT_PLUGIN_PATH=path_list_prepend:${CMAKE_BINARY_DIR}/bin
)

add_test(NAME kcm_mobile_hotspot_smoketest COMMAND ${KCMSHELL6_EXECUTABLE} --smoke-test kcm_mobile_hotspot)
set_tests_properties(kcm_mobile_hotspot_smoketest PROPERTIES
    ENVIRONMENT_MODIFICATION QT_PLUGIN_PATH=path_list_prepend:${CMAKE_BINARY_DIR}/bin
)

add_test(NAME kcm_mobile_wifi_smoketest COMMAND ${KCMSHELL6_EXECUTABLE} --smoke-test kcm_mobile_wifi)
set_tests_properties(kcm_mobile_wifi_smoketest PROPERTIES
    ENVIRONMENT_MODIFICATION QT_PLUGIN_PATH=path_list_prepend:${CMAKE_BINARY_DIR}/bin
)

add_test(NAME kcm_mobile_wired_smoketest COMMAND ${KCMSHELL6_EXECUTABLE} --smoke-test kcm_mobile_wired)
set_tests_properties(kcm_mobile_wired_smoketest PROPERTIES
    ENVIRONMENT_MODIFICATION QT_PLUGIN_PATH=path_list_prepend:${CMAKE_BINARY_DIR}/bin
)
