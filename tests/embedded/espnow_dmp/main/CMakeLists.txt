get_filename_component(DMP_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)

option(DMP_QUAL_STARTUP_TEST "Build the offline ESP-NOW qualifier startup regression" OFF)
if(DMP_QUAL_STARTUP_TEST)
    set(qualification_main "test_qualifier_startup.c")
else()
    set(qualification_main "main.c")
endif()

idf_component_register(
    SRCS
        "${qualification_main}"
        "qual_console_line.c"
        "qual_handshake_frame.c"
        "qual_handshake_readiness.c"
        "qual_tx_completion.c"
        "qual_transport_outcome.c"
        "${DMP_ROOT}/tests/provider/noise_checked_no_legacy_rng.c"
    INCLUDE_DIRS
        "."
        "${DMP_ROOT}/include"
        "${DMP_ROOT}/src/application"
        "${DMP_ROOT}/src/security"
        "${DMP_ROOT}/tests/provider/backend"
    REQUIRES
        dmp
        esp_event
        esp_netif
        esp_timer
        esp_wifi
    heap
        nvs_flash
)

target_compile_features(${COMPONENT_LIB} PRIVATE c_std_11)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
target_link_options(${COMPONENT_LIB} INTERFACE
    "-Wl,--wrap=randombytes_stir"
    "-Wl,--wrap=randombytes_buf")
if(DMP_QUAL_STARTUP_TEST AND IDF_TARGET STREQUAL "esp32c3")
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=adc2_cal_include")
endif()
