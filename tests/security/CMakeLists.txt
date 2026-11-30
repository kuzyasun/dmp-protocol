# Link tests/security to the provider adapter already compiled into libdmp.
find_package(Git REQUIRED)
set(DMP_NOISE_PIN "c40f2dca78eee064e521233a5d884853d471028a")
set(DMP_SODIUM_PIN "40c22448d6e8f42be56c45f739b52a5c8d21c8ca")
set(DMP_LIBSODIUM_PIN "d24faf56214469b354b01c8ba36257e04737101e")

function(dmp_require_revision directory expected)
    set(_gitfile "${directory}/.git")
    if(EXISTS "${_gitfile}" AND NOT IS_DIRECTORY "${_gitfile}")
        file(READ "${_gitfile}" _gitfile_contents)
        string(REGEX MATCH "^gitdir:[ \t]*([^\r\n]+)" _gitfile_match "${_gitfile_contents}")
        if(NOT _gitfile_match)
            message(FATAL_ERROR "Invalid Git directory pointer at ${_gitfile}")
        endif()
        get_filename_component(_gitdir "${CMAKE_MATCH_1}" ABSOLUTE BASE_DIR "${directory}")
        execute_process(COMMAND "${GIT_EXECUTABLE}" "--git-dir=${_gitdir}"
            "--work-tree=${directory}" rev-parse HEAD
            OUTPUT_VARIABLE actual OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE result)
    else()
        execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${directory}" rev-parse HEAD
            OUTPUT_VARIABLE actual OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE result)
    endif()
    if(NOT result EQUAL 0 OR NOT actual STREQUAL expected)
        message(FATAL_ERROR "Unexpected provider source revision at ${directory}: ${actual}")
    endif()
endfunction()
dmp_require_revision("${PROJECT_SOURCE_DIR}/third_party/noise-c" "${DMP_NOISE_PIN}")
dmp_require_revision("${DMP_SODIUM_SOURCE_DIR}" "${DMP_SODIUM_PIN}")
dmp_require_revision("${DMP_SODIUM_SOURCE_DIR}/libsodium" "${DMP_LIBSODIUM_PIN}")

set(_checked_dir "${CMAKE_CURRENT_BINARY_DIR}/checked-sodium")
set(_patch_dir "${PROJECT_SOURCE_DIR}/tests/provider/backend")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${_patch_dir}/checked-init.patch" "${_patch_dir}/inputs.json"
    "${_patch_dir}/prepare_checked_sodium.py")
execute_process(COMMAND "${Python3_EXECUTABLE}"
    "${_patch_dir}/prepare_checked_sodium.py"
    --source "${DMP_SODIUM_SOURCE_DIR}" --output "${_checked_dir}"
    RESULT_VARIABLE _checked_result
    OUTPUT_VARIABLE _checked_output ERROR_VARIABLE _checked_error)
if(NOT _checked_result EQUAL 0)
    message(FATAL_ERROR "Checked backend preparation failed: ${_checked_output}${_checked_error}")
endif()

# The opt-in Noise experiments have already imported this pinned source tree.
if(NOT DMP_NOISE_EXPERIMENTS)
    add_subdirectory("${DMP_SODIUM_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}/sodium-import" EXCLUDE_FROM_ALL)
endif()
get_target_property(_sodium_sources sodium SOURCES)
list(TRANSFORM _sodium_sources PREPEND "${DMP_SODIUM_SOURCE_DIR}/")
foreach(_file core utils)
    list(REMOVE_ITEM _sodium_sources
        "${DMP_SODIUM_SOURCE_DIR}/libsodium/src/libsodium/sodium/${_file}.c")
    list(APPEND _sodium_sources
        "${_checked_dir}/libsodium/src/libsodium/sodium/${_file}.c")
endforeach()
get_target_property(_sodium_includes sodium INCLUDE_DIRECTORIES)
get_target_property(_sodium_options sodium COMPILE_OPTIONS)
add_library(dmp_p01b_sodium STATIC ${_sodium_sources})
target_include_directories(dmp_p01b_sodium PUBLIC ${_sodium_includes} "${_patch_dir}")
target_compile_options(dmp_p01b_sodium PRIVATE ${_sodium_options})
target_compile_definitions(dmp_p01b_sodium PRIVATE CONFIGURED=1 DMP_SODIUM_CHECKED_INIT=1)

set(_noise_root "${PROJECT_SOURCE_DIR}/third_party/noise-c")
set(_noise_sources
    src/backend/openssl/cipher-aesgcm.c
    src/backend/ref/cipher-aesgcm.c
    src/backend/ref/cipher-chachapoly.c
    src/backend/ref/dh-curve25519.c
    src/backend/ref/hash-blake2b.c
    src/backend/ref/hash-blake2s.c
    src/backend/ref/hash-sha256.c
    src/backend/sodium/cipher-aesgcm.c
    src/backend/sodium/cipher-chachapoly.c
    src/backend/sodium/dh-curve25519.c
    src/backend/sodium/hash-blake2b.c
    src/backend/sodium/hash-sha256.c
    src/crypto/aes/rijndael-alg-fst.c
    src/crypto/blake2/blake2b.c
    src/crypto/blake2/blake2s.c
    src/crypto/chacha/chacha.c
    src/crypto/donna/curve25519-donna-c64.c
    src/crypto/donna/curve25519-donna.c
    src/crypto/donna/poly1305-donna.c
    src/crypto/sha2/sha256.c
    src/crypto/sha2/sha512.c
    src/crypto/x25519/x25519.c
    src/protocol/cipherstate.c
    src/protocol/dhstate.c
    src/protocol/errors.c
    src/protocol/handshakestate.c
    src/protocol/hashstate.c
    src/protocol/internal.c
    src/protocol/names-single.c
    src/protocol/patterns-single.c
    src/protocol/names.c
    src/protocol/patterns.c
    src/protocol/rand_os.c
    src/protocol/rand_sodium.c
    src/protocol/randstate.c
    src/protocol/signstate.c
    src/protocol/symmetricstate.c
    src/protocol/util.c)
list(TRANSFORM _noise_sources PREPEND "${_noise_root}/")
add_library(dmp_p01b_noise STATIC ${_noise_sources})
target_include_directories(dmp_p01b_noise PUBLIC
    "${_noise_root}/include" "${_noise_root}/src")
target_compile_definitions(dmp_p01b_noise PRIVATE
    NOISE_USE_CUSTOM_RAND=1 NOISE_USE_SODIUM_RAND=0 NOISE_REQUIRE_FALLIBLE_RAND=1
    NOISE_USE_CUSTOM_ALLOCATOR=1 NOISE_USE_LIBSODIUM=1 NOISE_USE_REFERENCE_BACKEND=0
    NOISE_USE_AES=0 NOISE_USE_OPENSSL=0 NOISE_USE_PTHREAD=0
    NOISE_REQUIRE_SODIUM_FAST_PATH)
target_link_libraries(dmp_p01b_noise PUBLIC dmp_p01b_sodium)

# Compile the consumer with only the library's public include path. The
# executable separately links the libraries required by the SEC-1 archive.
add_library(dmp_public_admission_consumer OBJECT
    "${PROJECT_SOURCE_DIR}/tests/endpoint/test_public_admission_storage.c")
target_link_libraries(dmp_public_admission_consumer PRIVATE dmp::dmp)
set_target_properties(dmp_public_admission_consumer PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
dmp_strict_target(dmp_public_admission_consumer)
add_executable(dmp_test_public_admission_storage $<TARGET_OBJECTS:dmp_public_admission_consumer>)
dmp_link_rescan(dmp_test_public_admission_storage libdmp dmp_p01b_noise dmp_p01b_sodium)
add_test(NAME endpoint.security.public_admission_storage COMMAND dmp_test_public_admission_storage)
set_tests_properties(endpoint.security.public_admission_storage PROPERTIES
    TIMEOUT 30 LABELS "endpoint;security;capacity")

set(_fixture_header "${CMAKE_CURRENT_BINARY_DIR}/noise_fixture_probe.h")
add_custom_command(OUTPUT "${_fixture_header}"
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/provider/generate_noise_fixture_header.py"
        --input "${PROJECT_SOURCE_DIR}/docs/DMP_v2_Security_Test_Vectors.json"
        --output "${_fixture_header}"
    DEPENDS "${PROJECT_SOURCE_DIR}/tests/provider/generate_noise_fixture_header.py"
        "${PROJECT_SOURCE_DIR}/docs/DMP_v2_Security_Test_Vectors.json"
    VERBATIM)
add_custom_target(dmp_security_fixture DEPENDS "${_fixture_header}")

add_executable(dmp_test_handshake test_handshake.c)
# The replay-capture cases use a separate handshake object with capture enabled.
# Its definitions satisfy the handshake references before the archive is scanned.
add_executable(dmp_test_handshake_capture test_handshake.c
    "${PROJECT_SOURCE_DIR}/src/security/handshake.c")
target_compile_definitions(dmp_test_handshake_capture PRIVATE DMP_ENABLE_TEST_APIS=1)
foreach(_target IN ITEMS dmp_test_handshake dmp_test_handshake_capture)
    add_dependencies(${_target} dmp_security_fixture)
    target_include_directories(${_target} PRIVATE
        "${PROJECT_SOURCE_DIR}/src/security" "${CMAKE_CURRENT_BINARY_DIR}")
    dmp_link_rescan(${_target} libdmp dmp_p01b_noise dmp_p01b_sodium)
    set_target_properties(${_target} PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    dmp_strict_target(${_target})
endforeach()
add_test(NAME security.handshake_shared COMMAND dmp_test_handshake shared)
set_tests_properties(security.handshake_shared PROPERTIES
    TIMEOUT 60 LABELS "handshake;shared-admission")
add_test(NAME security.handshake_capture_shared COMMAND dmp_test_handshake_capture capture-shared)
set_tests_properties(security.handshake_capture_shared PROPERTIES
    TIMEOUT 60 LABELS "handshake;shared-admission;test-api")
if(DMP_HS_SHARED_ADMISSION_ONLY)
    return()
endif()
add_test(NAME security.handshake_capture COMMAND dmp_test_handshake_capture capture)
set_tests_properties(security.handshake_capture PROPERTIES
    TIMEOUT 60 LABELS "handshake;test-api")
add_test(NAME security.handshake COMMAND dmp_test_handshake)
set_tests_properties(security.handshake PROPERTIES
    TIMEOUT 60 LABELS "handshake")
add_test(NAME security.handshake_transport COMMAND dmp_test_handshake transport)
set_tests_properties(security.handshake_transport PROPERTIES
    TIMEOUT 30 LABELS "handshake;transport")

# P23's protected endpoint runner selects the exact profile by its frozen
# manifest digest. Generate these expected hashes from the same manifest
# sources used by the independent peer and CMake's fixture definitions.
set(_p23_profile_rows
    "radio_selective|radio-nnpsk0.json"
    "radio_retry_all|test-radio-retry-all-nnpsk0.json"
    "stream_r|test-peer-tcp-stream-r-nnpsk0.json"
    "mixed|test-mixed-tcp-stream-r-sim-packet-nnpsk0.json"
    "stream_r_sample20|test-peer-tcp-stream-r-sample20-nnpsk0.json"
    "direct_nnpsk0|direct-nnpsk0.json"
    "direct_xx|direct-xx.json"
    "radio_xx|radio-xx.json"
    "retry_all_xx|test-radio-retry-all-xx.json")
set(_p23_hash_header "${CMAKE_CURRENT_BINARY_DIR}/p23_profile_hashes.h")
set(_p23_hash_content "/* Generated from profiles/deployments at configure time. */\n")
foreach(_row IN LISTS _p23_profile_rows)
    string(REPLACE "|" ";" _parts "${_row}")
    list(GET _parts 0 _symbol)
    list(GET _parts 1 _manifest_name)
    set(_manifest "${PROJECT_SOURCE_DIR}/profiles/deployments/${_manifest_name}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_manifest}")
    file(SHA256 "${_manifest}" _digest)
    string(APPEND _p23_hash_content "static const uint8_t p23_hash_${_symbol}[32] = {\n    ")
    foreach(_offset RANGE 0 62 2)
        string(SUBSTRING "${_digest}" ${_offset} 2 _byte)
        string(APPEND _p23_hash_content "0x${_byte}")
        if(NOT _offset EQUAL 62)
            string(APPEND _p23_hash_content ", ")
        endif()
        math(EXPR _column "(${_offset} / 2) % 8")
        if(_column EQUAL 7 AND NOT _offset EQUAL 62)
            string(APPEND _p23_hash_content "\n    ")
        endif()
    endforeach()
    string(APPEND _p23_hash_content "\n};\n")
endforeach()
file(WRITE "${_p23_hash_header}" "${_p23_hash_content}")

set(_recovery_header "${CMAKE_CURRENT_BINARY_DIR}/frag_status_aead_vectors.h")
add_custom_command(OUTPUT "${_recovery_header}"
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/provider/generate_frag_status_aead_header.py"
        "${PROJECT_SOURCE_DIR}/docs/DMP_v2_Recovery_Test_Vectors.json"
        "${PROJECT_SOURCE_DIR}/docs/DMP_v2_Security_Test_Vectors.json"
        "${_recovery_header}"
    DEPENDS "${PROJECT_SOURCE_DIR}/tests/provider/generate_frag_status_aead_header.py"
        "${PROJECT_SOURCE_DIR}/docs/DMP_v2_Recovery_Test_Vectors.json"
        "${PROJECT_SOURCE_DIR}/docs/DMP_v2_Security_Test_Vectors.json"
    VERBATIM)
add_executable(dmp_test_provider test_provider.c "${_recovery_header}")
add_dependencies(dmp_test_provider dmp_security_fixture)
target_include_directories(dmp_test_provider PRIVATE
    "${PROJECT_SOURCE_DIR}/src/security" "${CMAKE_CURRENT_BINARY_DIR}")
dmp_link_rescan(dmp_test_provider libdmp dmp_p01b_noise dmp_p01b_sodium)
set_target_properties(dmp_test_provider PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
dmp_strict_target(dmp_test_provider)
add_test(NAME security.provider_adapter COMMAND dmp_test_provider)
set_tests_properties(security.provider_adapter PROPERTIES
    TIMEOUT 60 LABELS "provider-adapter")

# endpoint.o now calls the handshake record path, so the plaintext endpoint
# binary needs the same Noise link group.
if(TARGET dmp_test_endpoint)
    dmp_link_rescan(dmp_test_endpoint libdmp dmp_p01b_noise dmp_p01b_sodium)
endif()

add_executable(dmp_test_endpoint_sec
    "${PROJECT_SOURCE_DIR}/tests/endpoint/test_endpoint_sec.c")
add_dependencies(dmp_test_endpoint_sec dmp_security_fixture)
# Use the active deployment's SAMPLE-1 initialization budget in protected
# endpoint regressions too; changing the manifest reconfigures this target.
set(_sample_manifest "${PROJECT_SOURCE_DIR}/profiles/deployments/direct-nnpsk0.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_sample_manifest}")
file(READ "${_sample_manifest}" _sample_manifest_json)
string(JSON _sample_init_attempts GET "${_sample_manifest_json}" sample init_attempts)
string(JSON _sample_init_retry_ms GET "${_sample_manifest_json}" sample init_retry_ms)
string(JSON _sample_init_deadline_ms GET "${_sample_manifest_json}" sample init_deadline_ms)
string(JSON _sample_no_sample_status GET "${_sample_manifest_json}" sample no_sample_status)
string(JSON _sample_result_deadline_ms GET "${_sample_manifest_json}" timing result_deadline_ms)
target_compile_definitions(dmp_test_endpoint_sec PRIVATE
    SAMPLE_INIT_ATTEMPTS=${_sample_init_attempts}
    SAMPLE_INIT_RETRY_MS=${_sample_init_retry_ms}
    SAMPLE_INIT_DEADLINE_MS=${_sample_init_deadline_ms}
    SAMPLE_NO_SAMPLE=${_sample_no_sample_status}
    SAMPLE_RESULT_DEADLINE_MS=${_sample_result_deadline_ms})
target_include_directories(dmp_test_endpoint_sec PRIVATE
    "${PROJECT_SOURCE_DIR}/src/security"
    "${PROJECT_SOURCE_DIR}/tests/endpoint"
    "${CMAKE_CURRENT_BINARY_DIR}")
dmp_link_rescan(dmp_test_endpoint_sec libdmp_sample1 libdmp dmp_p01b_noise dmp_p01b_sodium)
set_target_properties(dmp_test_endpoint_sec PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
dmp_strict_target(dmp_test_endpoint_sec)
if(MSVC)
    target_compile_definitions(dmp_test_endpoint_sec PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
# The four-peer endpoint acceptance runs against its own manifest v1.0 hash.
# Keep the ordinary endpoint scenarios bound to DIRECT-1 below.
set(_multi_peer_manifest
    "${PROJECT_SOURCE_DIR}/profiles/deployments/test-direct-multi-peer-nnpsk0.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_multi_peer_manifest}")
file(READ "${_multi_peer_manifest}" _multi_peer_json)
file(SHA256 "${_multi_peer_manifest}" _multi_peer_profile_hash)
string(JSON _multi_peer_count GET "${_multi_peer_json}" limits peers)
string(JSON _multi_peer_operations_per_service GET "${_multi_peer_json}" limits operations_per_service)
string(JSON _multi_peer_message_bytes GET "${_multi_peer_json}" limits message_bytes)
string(JSON _multi_peer_chunk_bytes GET "${_multi_peer_json}" limits chunk_bytes)
string(JSON _multi_peer_fragments GET "${_multi_peer_json}" limits fragments)
string(JSON _multi_peer_sender_slots GET "${_multi_peer_json}" limits sender_slots)
string(JSON _multi_peer_pending_attempts GET "${_multi_peer_json}" multi_peer shared_endpoint pending_attempts)
string(JSON _multi_peer_application_operations GET "${_multi_peer_json}" multi_peer shared_endpoint application_operations)
string(JSON _multi_peer_serial_crypto_slots GET "${_multi_peer_json}" multi_peer sensitivity_rows 0 crypto_slots)
string(JSON _multi_peer_parallel_crypto_slots GET "${_multi_peer_json}" multi_peer sensitivity_rows 1 crypto_slots)
set(_multi_peer_test_definitions
    DMP_MULTI_PEER_HASH=\"${_multi_peer_profile_hash}\"
    DMP_MULTI_PEER_COUNT=${_multi_peer_count}
    DMP_MULTI_PEER_OPERATIONS_PER_SERVICE=${_multi_peer_operations_per_service}
    DMP_MULTI_PEER_MESSAGE_BYTES=${_multi_peer_message_bytes}
    DMP_MULTI_PEER_CHUNK_BYTES=${_multi_peer_chunk_bytes}
    DMP_MULTI_PEER_FRAGMENTS=${_multi_peer_fragments}
    DMP_MULTI_PEER_SENDER_SLOTS=${_multi_peer_sender_slots}
    DMP_MULTI_PEER_PENDING_ATTEMPTS=${_multi_peer_pending_attempts}
    DMP_MULTI_PEER_APPLICATION_OPERATIONS=${_multi_peer_application_operations}
    DMP_MULTI_PEER_SERIAL_CRYPTO_SLOTS=${_multi_peer_serial_crypto_slots}
    DMP_MULTI_PEER_PARALLEL_CRYPTO_SLOTS=${_multi_peer_parallel_crypto_slots})
target_compile_definitions(dmp_test_endpoint_sec PRIVATE
    ${_multi_peer_test_definitions})

function(dmp_add_p23_gate case_name)
    add_test(NAME "peer.p23_${case_name}"
        COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/peer/tests/test_p23_${case_name}.py")
    set_tests_properties("peer.p23_${case_name}" PROPERTIES
        TIMEOUT 90 LABELS "peer;interop;endpoint"
        ENVIRONMENT
            "DMP_P23_ENDPOINT_SEC_EXE=$<TARGET_FILE:dmp_test_endpoint_sec>;PYTHONPATH=${PROJECT_SOURCE_DIR}/tests/peer")
endfunction()

add_test(NAME endpoint.security.admission_storage COMMAND dmp_test_endpoint_sec admission_storage)
set_tests_properties(endpoint.security.admission_storage PROPERTIES LABELS "endpoint;security;capacity")

if(NOT DMP_ENABLE_ENDPOINT_STREAM_R)
    dmp_add_p23_gate(radio_endpoint_interop)
    return()
endif()
foreach(name activation transport_reject_retry alter loss result_loss receipt_loss sample_invalid_request sample_no_sample sample_initialization service2_immediate single_peer_bounds different_sender multi_peer_routing sample1_epoch_endpoint sample_late_assoc sample_superseded sample_init_timeout sample_invalid_result sample_invalid_status_result sample_invalid_telem sample_fragmented_result sample_invalid_fragmented_result sample_invalid_error_result sample_invalid_fragmented_error_result err_status_contract validator_duplicate_skipped retained_rejection_reassembly freshness_terminal_rejection isolate reassembly ttl acl rotation result fragdeny drain context repair)
    add_test(NAME endpoint.protected_${name} COMMAND dmp_test_endpoint_sec ${name})
    set_tests_properties(endpoint.protected_${name} PROPERTIES TIMEOUT 60 LABELS "endpoint")
endforeach()

add_test(NAME endpoint.security.ttl COMMAND dmp_test_endpoint_sec ttl)
set_tests_properties(endpoint.security.ttl PROPERTIES TIMEOUT 60 LABELS "endpoint;security")

add_test(NAME endpoint.security.aad_mutations COMMAND dmp_test_endpoint_sec aad_mutations)
set_tests_properties(endpoint.security.aad_mutations PROPERTIES TIMEOUT 60 LABELS "endpoint;security")

add_test(NAME endpoint.security.control_reserve COMMAND dmp_test_endpoint_sec control_reserve)
set_tests_properties(endpoint.security.control_reserve PROPERTIES TIMEOUT 60 LABELS "endpoint;security")

# Reuse the SEC-1 endpoint scenarios with the separately hashed two-attempt
# SAMPLE-1 test manifest. DIRECT-1 remains compiled and exercised above.
set(_sample_retry_manifest
    "${PROJECT_SOURCE_DIR}/profiles/deployments/test-direct-sample-retry-2-nnpsk0.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_sample_retry_manifest}")
file(READ "${_sample_retry_manifest}" _sample_retry_json)
string(JSON _retry_init_attempts GET "${_sample_retry_json}" sample init_attempts)
string(JSON _retry_init_delay GET "${_sample_retry_json}" sample init_retry_ms)
string(JSON _retry_init_deadline GET "${_sample_retry_json}" sample init_deadline_ms)
string(JSON _retry_no_sample GET "${_sample_retry_json}" sample no_sample_status)
string(JSON _retry_result_deadline GET "${_sample_retry_json}" timing result_deadline_ms)
file(SHA256 "${_sample_retry_manifest}" _retry_profile_hash)
add_executable(dmp_test_endpoint_sample_retry
    "${PROJECT_SOURCE_DIR}/tests/endpoint/test_endpoint.c")
target_compile_definitions(dmp_test_endpoint_sample_retry PRIVATE
    SAMPLE_INIT_ATTEMPTS=${_retry_init_attempts}
    SAMPLE_INIT_RETRY_MS=${_retry_init_delay}
    SAMPLE_INIT_DEADLINE_MS=${_retry_init_deadline}
    SAMPLE_RESULT_DEADLINE_MS=${_retry_result_deadline}
    SAMPLE_NO_SAMPLE=${_retry_no_sample})
set_target_properties(dmp_test_endpoint_sample_retry PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
dmp_strict_target(dmp_test_endpoint_sample_retry)
dmp_link_rescan(dmp_test_endpoint_sample_retry libdmp dmp_p01b_noise dmp_p01b_sodium)
if(MSVC)
    target_compile_definitions(dmp_test_endpoint_sample_retry PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME endpoint.sample_retry_exhaustion
    COMMAND dmp_test_endpoint_sample_retry sample_init_retry_budget)
set_tests_properties(endpoint.sample_retry_exhaustion PROPERTIES
    TIMEOUT 30 LABELS "endpoint;sample1;manifest")
add_executable(dmp_test_endpoint_sec_sample_retry
    "${PROJECT_SOURCE_DIR}/tests/endpoint/test_endpoint_sec.c")
add_dependencies(dmp_test_endpoint_sec_sample_retry dmp_security_fixture)
target_include_directories(dmp_test_endpoint_sec_sample_retry PRIVATE
    "${PROJECT_SOURCE_DIR}/src/security"
    "${PROJECT_SOURCE_DIR}/tests/endpoint"
    "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_definitions(dmp_test_endpoint_sec_sample_retry PRIVATE
    ${_multi_peer_test_definitions}
    SAMPLE_INIT_ATTEMPTS=${_retry_init_attempts}
    SAMPLE_INIT_RETRY_MS=${_retry_init_delay}
    SAMPLE_INIT_DEADLINE_MS=${_retry_init_deadline}
    SAMPLE_NO_SAMPLE=${_retry_no_sample}
    SAMPLE_RESULT_DEADLINE_MS=${_retry_result_deadline}
    DMP_SAMPLE_RETRY_HASH=\"${_retry_profile_hash}\")
dmp_link_rescan(dmp_test_endpoint_sec_sample_retry
    libdmp_sample1 libdmp dmp_p01b_noise dmp_p01b_sodium)
set_target_properties(dmp_test_endpoint_sec_sample_retry PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
dmp_strict_target(dmp_test_endpoint_sec_sample_retry)
if(MSVC)
    target_compile_definitions(dmp_test_endpoint_sec_sample_retry PRIVATE
        _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME endpoint.protected_sample_retry_two_attempts
    COMMAND dmp_test_endpoint_sec_sample_retry sample_init_retry_two_attempts)
set_tests_properties(endpoint.protected_sample_retry_two_attempts PROPERTIES
    TIMEOUT 60 LABELS "endpoint;sample1;manifest")

foreach(_p23_gate IN ITEMS
        c_endpoint_interop
        radio_endpoint_interop
        mixed_endpoint_path
        r7_interop
        security_negative_interop
        s10_bootstrap_budget_interop
        s10_buffer_interop
        s10_confirmation_interop
        s10_mutation_interop
        s10_packet_number_interop
        s10_rotation_interop)
    dmp_add_p23_gate("${_p23_gate}")
endforeach()
foreach(_p23_peer_case IN ITEMS fresh_data freshness_lifecycle)
    add_test(NAME "peer.p23_${_p23_peer_case}"
        COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/peer/tests/test_p23_${_p23_peer_case}.py")
    set_tests_properties("peer.p23_${_p23_peer_case}" PROPERTIES
        TIMEOUT 90 LABELS "peer;interop;endpoint"
        ENVIRONMENT "PYTHONPATH=${PROJECT_SOURCE_DIR}/tests/peer")
endforeach()
