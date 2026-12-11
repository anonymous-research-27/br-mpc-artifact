find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)
find_library(SECP256K1_LIBRARY NAMES secp256k1 REQUIRED)
find_path(SECP256K1_INCLUDE_DIR secp256k1.h REQUIRED)
find_library(UUID_LIBRARY NAMES uuid REQUIRED)
find_path(UUID_INCLUDE_DIR uuid/uuid.h REQUIRED)

add_library(br_mpc_core STATIC
    crypto_utils.cpp
    sqlite_store.cpp
    wire_ipc.cpp
)

target_include_directories(br_mpc_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/src/common
    ${SECP256K1_INCLUDE_DIR}
    ${UUID_INCLUDE_DIR}
)

target_link_libraries(br_mpc_core PUBLIC
    cosigner
    SQLite::SQLite3
    OpenSSL::Crypto
    ${SECP256K1_LIBRARY}
    ${UUID_LIBRARY}
    Threads::Threads
)

target_compile_options(br_mpc_core PRIVATE -Wall -Wextra -Wno-missing-field-initializers)

add_executable(br_mpc_party party_server.cpp)
target_link_libraries(br_mpc_party PRIVATE br_mpc_core)
target_compile_definitions(br_mpc_party PRIVATE BR_MPC_ENABLE_TEST_HOOKS=1)

add_executable(br_mpc_party_release party_server.cpp)
target_link_libraries(br_mpc_party_release PRIVATE br_mpc_core)
target_compile_definitions(br_mpc_party_release PRIVATE BR_MPC_ENABLE_TEST_HOOKS=0)

add_executable(br_mpc_approver approver_server.cpp)
target_link_libraries(br_mpc_approver PRIVATE br_mpc_core)

add_executable(br_mpc_runner experiment_runner.cpp)
target_link_libraries(br_mpc_runner PRIVATE br_mpc_core)

add_executable(br_mpc_tests acceptance_tests.cpp)
target_link_libraries(br_mpc_tests PRIVATE br_mpc_core)

add_executable(br_mpc_malicious_probe adversarial_probe.cpp)
target_link_libraries(br_mpc_malicious_probe PRIVATE br_mpc_core)

add_executable(br_mpc_nb_auth_tests nb_auth_security_tests.cpp)
target_link_libraries(br_mpc_nb_auth_tests PRIVATE br_mpc_core)

add_executable(br_mpc_v4_security_tests v4_security_tests.cpp)
target_link_libraries(br_mpc_v4_security_tests PRIVATE br_mpc_core)
