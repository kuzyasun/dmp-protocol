/* Opt-in offline ESP-IDF/QEMU guest. Compile the real command handlers and
 * substitute only the startup failure, diagnostic input and console capture. */
#include "esp_random.h"
#include "sample1_endpoint.h"

#include <stdarg.h>
#include <stdio.h>

#if defined(DMP_QUAL_FIXED_RETRY2_CONTROLLER) || defined(DMP_QUAL_FIXED_RETRY2_PEER)
#include "esp_now.h"
#include "handshake_transport.h"

static bool test_esp_now_is_peer_exist(const uint8_t *mac);
static esp_err_t test_esp_now_add_peer(const esp_now_peer_info_t *peer);
static esp_err_t test_esp_now_del_peer(const uint8_t *mac);
static dmp_hs_tx_status test_hs_tx_init(dmp_hs_tx *state, dmp_hs *handshake,
                                       dmp_transport *transport, const dmp_hs_tx_config *config,
                                       dmp_hs_tx_lifetime *lifetime,
                                       const dmp_hs_tx_buffer buffers[DMP_HS_TX_SLOT_MAX]);

#define esp_now_is_peer_exist test_esp_now_is_peer_exist
#define esp_now_add_peer test_esp_now_add_peer
#define esp_now_del_peer test_esp_now_del_peer
#define dmp_hs_tx_init test_hs_tx_init
#endif
#ifdef DMP_QUAL_FIXED_RETRY2_PEER
#include "nvs.h"
static esp_err_t test_nvs_open(const char *name, nvs_open_mode_t mode, nvs_handle_t *handle);
#define nvs_open test_nvs_open
#endif

static int test_printf(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void test_fill_random(void *bytes, size_t size);
static dmp_sample1_owner_result test_publish(dmp_sample1_endpoint *sample, uint32_t value,
                                             dmp_time_ms now);

#define app_main qualifier_firmware_main
#define dmp_sample1_endpoint_publish test_publish
#define esp_fill_random test_fill_random
#define printf(...) test_printf(__VA_ARGS__)
#include "main.c"
#undef printf
#undef esp_fill_random
#undef dmp_sample1_endpoint_publish
#undef app_main
#undef nvs_open
#undef dmp_hs_tx_init
#undef esp_now_del_peer
#undef esp_now_add_peer
#undef esp_now_is_peer_exist

#if CONFIG_IDF_TARGET_ESP32C3
/* Keep the ADC2 calibration constructor out of the C3 QEMU guest. Its
 * analog conversion cannot complete in the emulator. */
void __wrap_adc2_cal_include(void)
{
}
#endif

typedef enum {
    USE_SDK_ENTROPY,
    USE_BALANCED_SAMPLES,
    USE_CONSTANT_SAMPLES,
} test_entropy_input;

static test_entropy_input entropy_input;
static bool capture_event, fail_initial_publish, saw_active_owner;
static bool saw_expected_event;
static const char *expected_event;
static size_t sample_calls;
static char event[512];

static void check(bool condition, const char *description)
{
    if (!condition) {
        printf("DMP_QUAL_STARTUP_TEST FAIL %s\n", description);
        (void)fflush(stdout);
        abort();
    }
}

#ifdef DMP_QUAL_FIXED_RETRY2
/* Keep ESP-NOW enrollment local to this offline guest. Handshake setup is real. */
static bool fail_driver_add, fail_handshake_tx, driver_peer_registered;
static uint8_t driver_peer_mac[6];

static bool test_esp_now_is_peer_exist(const uint8_t *mac)
{
    return driver_peer_registered && memcmp(mac, driver_peer_mac, sizeof(driver_peer_mac)) == 0;
}

static esp_err_t test_esp_now_add_peer(const esp_now_peer_info_t *peer)
{
    if (fail_driver_add) {
        return ESP_ERR_NO_MEM;
    }
    check(!driver_peer_registered && peer->channel == QUAL_CHANNEL &&
          peer->ifidx == WIFI_IF_STA && !peer->encrypt, "register one ESP-NOW peer");
    memcpy(driver_peer_mac, peer->peer_addr, sizeof(driver_peer_mac));
    driver_peer_registered = true;
    return ESP_OK;
}

static esp_err_t test_esp_now_del_peer(const uint8_t *mac)
{
    check(test_esp_now_is_peer_exist(mac), "rollback removes registered ESP-NOW peer");
    driver_peer_registered = false;
    return ESP_OK;
}

static dmp_hs_tx_status test_hs_tx_init(dmp_hs_tx *state, dmp_hs *handshake,
                                       dmp_transport *transport, const dmp_hs_tx_config *config,
                                       dmp_hs_tx_lifetime *lifetime,
                                       const dmp_hs_tx_buffer buffers[DMP_HS_TX_SLOT_MAX])
{
    return dmp_hs_tx_init(state, handshake, transport, fail_handshake_tx ? NULL : config,
                          lifetime, buffers);
}
#endif
#ifdef DMP_QUAL_FIXED_RETRY2_PEER
static size_t nvs_open_calls;

static esp_err_t test_nvs_open(const char *name, nvs_open_mode_t mode, nvs_handle_t *handle)
{
    ++nvs_open_calls;
    return nvs_open(name, mode, handle);
}
#endif

static int test_printf(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int written = capture_event ? vsnprintf(event, sizeof(event), format, args)
                                : vprintf(format, args);
    va_end(args);
    if (capture_event) {
        check(written >= 0 && (size_t)written < sizeof(event), "console capture overflow");
        if (strstr(event, expected_event) != NULL) {
            saw_expected_event = true;
        }
        (void)fputs(event, stdout);
    }
    return written;
}

static void test_fill_random(void *bytes, size_t size)
{
    if (entropy_input == USE_SDK_ENTROPY) {
        esp_fill_random(bytes, size);
        return;
    }
    check(bytes == g_command_scratch.entropy.samples && size == 2048U && sample_calls < 2U,
          "entropy sample spans");
    uint8_t *out = bytes;
    for (size_t i = 0U; i < size; ++i) {
        out[i] = entropy_input == USE_CONSTANT_SAMPLES ? 77U
                                                       : (uint8_t)(i % 128U + sample_calls * 128U);
    }
    ++sample_calls;
}

static dmp_sample1_owner_result test_publish(dmp_sample1_endpoint *sample, uint32_t value,
                                             dmp_time_ms now)
{
    if (!fail_initial_publish) {
        return dmp_sample1_endpoint_publish(sample, value, now);
    }
    saw_active_owner = sample->initialized != 0U && sample->owner.active && sample->owner.epoch != 0U;
    check(saw_active_owner && sample->hooks.schedule_flush != NULL, "inject late publish failure");
    sample->hooks.schedule_flush(sample->hooks.user);
    return DMP_SAMPLE1_OWNER_BUSY;
}

static void command(const char *line, const char *expected)
{
    event[0] = '\0';
    expected_event = expected;
    saw_expected_event = false;
    capture_event = true;
    handle_command(line);
    capture_event = false;
    check(saw_expected_event, line);
}

static bool role_unset(void)
{
    return !g_state.stack_initialized && g_state.role == ROLE_UNSET &&
           g_state.active_profile == NULL && g_state.local_node_id == 0U;
}

static void check_profile(const char *name, uint32_t consumer, uint32_t peers, qual_role role)
{
    const qual_profile *manifest = lookup_profile(name);
    dmp_config expected = manifest->config;
    expected.node_id[0] = manifest->producer;
    expected.node_id[1] = consumer;
    expected.peers = peers;
    expected.assembly_slots = peers * expected.assemblies_per_peer;
    expected.assembly_tombstone_slots = peers * expected.assembly_tombstones_per_peer;

    check(g_endpoint.mem.profile == &g_endpoint.profile &&
          dmp_config_equal(g_endpoint.mem.profile, &expected), "endpoint owns the effective profile");
    check(g_endpoint.mem.peer_state_capacity == peers &&
          g_endpoint.mem.assembly_capacity == expected.assembly_slots &&
          g_endpoint.mem.tombstone_capacity == expected.assembly_tombstone_slots,
          "effective endpoint storage quotas");
    const dmp_identity_context_config *context = &g_endpoint.mem.context;
    check(g_endpoint.profile.security_mode == DMP_PROFILE_SECURITY_SEC1 && context->security == 1U &&
          context->local.namespace_id == expected.namespace_id &&
          context->peer.namespace_id == expected.namespace_id &&
          context->local.origin_id == (role == ROLE_CONTROLLER ? manifest->producer : consumer) &&
          context->peer.origin_id == (role == ROLE_CONTROLLER ? consumer : manifest->producer),
          "effective SEC-1 identity context");
}

#ifndef DMP_QUAL_FIXED_RETRY2
static void check_universal_backing(void)
{
    qual_profile oversized = *lookup_profile("retry-2");
    oversized.config.result_slots = QUAL_ARRAY_COUNT(g_results) + 1U;
    dmp_admitted_profile admitted;
    check(dmp_config_admit(&oversized.config, &admitted) == DMP_OK,
          "oversized result quota is valid in the portable endpoint profile");
    check(!init_dmp_stack(&oversized, ROLE_CONTROLLER, oversized.producer, 1U) &&
          !init_dmp_stack(&oversized, ROLE_PEER, oversized.consumers[0], 1U) &&
          g_provider == NULL && g_state.maximum_grant_count == 0U && role_unset(),
          "oversized result quota is rejected before universal setup");
}

static void check_startup(void)
{
    static const char peer[] = "PEER 02:00:00:00:00:01";
    static const char controller_role[] = "ROLE controller multi-peer 20 2";
    check_universal_backing();
    command("SESSION 0102030405060708", "\"event\":\"session_set\"");
    command("PROFILE retry-2", "\"event\":\"profile_set\"");
    command("ROLE peer unknown 20 1", "\"reason\":\"unknown-profile\"");
    command(peer, "\"reason\":\"role-or-session-not-set\"");
    check(role_unset() && g_state.peer_count == 0U, "rejected role unpublished");
    command("ROLE controller multi-peer 4294967316 2", "\"reason\":\"role-usage\"");

    entropy_input = USE_BALANCED_SAMPLES;
    command("ENTROPY_DIAGNOSTIC", "\"status\":\"fail_closed\",\"entropy_ready\":false");
    check(sample_calls == 0U, "unready diagnostic consumed entropy");
    entropy_input = USE_SDK_ENTROPY;
    command("ROLE peer retry-2 20 1", "\"event\":\"role_failed\"");
    check(role_unset() && g_provider == NULL, "provider failure retryable");

    g_entropy_ready = true;
    check(nvs_flash_init() == ESP_OK, "initialize emulated NVS");
    fail_initial_publish = true;
    command(controller_role, "\"event\":\"role_failed\"");
    dmp_provider *provider = g_provider;
    check(provider != NULL && saw_active_owner && role_unset(), "late controller failure");
    check(g_sample_endpoint.initialized == 0U && !g_sample_endpoint.owner.active &&
          !g_sample1_active && !g_state.sample_flush_pending, "discard unpublished SAMPLE-1 owner");
    memset(&g_command_scratch, 0xA5, sizeof(g_command_scratch));
    check_profile("multi-peer", 10U, 4U, ROLE_CONTROLLER);

    saw_active_owner = false;
    command("ROLE controller retry-2 10 1", "\"event\":\"role_failed\"");
    fail_initial_publish = false;
    check(saw_active_owner && role_unset(), "late controller failure after scratch reuse");
    memset(&g_command_scratch, 0xA5, sizeof(g_command_scratch));
    check_profile("retry-2", 20U, 1U, ROLE_CONTROLLER);
    check(strcmp(g_state.profile_name, "retry-2") == 0, "keep staged PROFILE on failure");
    command(peer, "\"reason\":\"role-or-session-not-set\"");

    command("ROLE peer multi-peer 35 1", "\"event\":\"role_set\"");
    check(g_state.stack_initialized && g_state.role == ROLE_PEER &&
          g_state.active_profile == lookup_profile("multi-peer") && g_state.local_node_id == 35U &&
          g_state.handshake_scratch_slots == 1U && g_provider == provider, "publish retry settings");
    check_profile("multi-peer", 35U, 1U, ROLE_PEER);
    const dmp_endpoint_notice credit = {.event = DMP_ENDPOINT_DATA_CREDIT};
    const dmp_endpoint_notice released = {.event = DMP_ENDPOINT_DATA_RELEASED};
    on_endpoint_notice(NULL, &released);
    on_endpoint_notice(NULL, &credit);
    check(g_sample_endpoint.initialized == 0U && !g_sample_endpoint.owner.active &&
          !g_state.sample_flush_pending, "peer retry has no stale SAMPLE-1 dispatch");
    command(controller_role, "\"reason\":\"already-initialized\"");
    check(g_state.role == ROLE_PEER && strcmp(g_state.profile_name, "multi-peer") == 0,
          "repeated ROLE leaves published settings");
}
#else
static void check_fixed_storage(void)
{
    const qual_profile *manifest = lookup_profile("retry-2");
    dmp_endpoint_storage exact = g_endpoint.mem;
    exact.profile = &manifest->config;
    exact.profile_authority = &manifest->config;
    check(exact.peer_state_capacity == 1U && exact.identity_capacity == 2U &&
          exact.sender_capacity == 4U && exact.sender_payload_capacity == 4096U &&
          exact.result_capacity == 4U && exact.result_payload_capacity == 4096U &&
          exact.assembly_capacity == 1U && exact.assembly_payload_capacity == 1024U &&
          exact.tombstone_capacity == 16U &&
          exact.assembly_metadata_capacity == DMP_REASSEMBLY_METADATA_BYTES &&
          exact.history_capacity == 8U && exact.correlation_capacity == 4U &&
          exact.adapter_capacity == 3U && exact.frame_capacity == 3U * 263U &&
          exact.stream_tx_capacity == 263U && exact.stream_rx_capacity == 263U &&
          exact.fragment_message_capacity == 16U && exact.fragment_frame_capacity == 256U,
          "exact generated retry-2 capacities");
    check(exact.freshness_slots == NULL && exact.freshness_capacity == 0U &&
          exact.data_completions == NULL && exact.data_completion_capacity == 0U,
          "optional backing omitted");
    const dmp_endpoint_grant expected_grants[] = {
        {10U, 1U, DMP_ENDPOINT_PERMIT_DATA | DMP_ENDPOINT_PERMIT_RESULT},
        {20U, 1U, DMP_ENDPOINT_PERMIT_REQ},
        {10U, 2U, DMP_ENDPOINT_PERMIT_REQ | DMP_ENDPOINT_PERMIT_DATA | DMP_ENDPOINT_PERMIT_RESULT},
        {20U, 2U, DMP_ENDPOINT_PERMIT_REQ | DMP_ENDPOINT_PERMIT_DATA | DMP_ENDPOINT_PERMIT_RESULT},
    };
    check(exact.maximum_grant_count == sizeof(expected_grants) / sizeof(expected_grants[0]),
          "fixed pair maximum grant count");
    for (size_t i = 0U; i < exact.maximum_grant_count; ++i) {
        const dmp_endpoint_grant *got = &exact.maximum_grants[i];
        check(got->principal == expected_grants[i].principal &&
              got->service_id == expected_grants[i].service_id &&
              got->permit == expected_grants[i].permit, "manifest grant unchanged");
    }

    /* There is no live I/O before PEER. Exercise the same backing in place. */
    memset(&g_endpoint, 0, sizeof(g_endpoint));
    dmp_config reversed = manifest->config;
    reversed.node_id[0] = manifest->consumers[0];
    reversed.node_id[1] = manifest->producer;
    dmp_endpoint_storage wrong_authority = exact;
    wrong_authority.profile = &reversed;
    check(dmp_endpoint_init(&g_endpoint, &wrong_authority, 0U) == DMP_AUTHENTICATION_FAILURE,
          "the manifest's producer-consumer order is authoritative for either context");
    check(dmp_endpoint_init(&g_endpoint, &exact, 0U) == DMP_OK, "exact backing is admitted");
#define CHECK_SHORT(member) do {                                              \
        dmp_endpoint_storage short_storage = exact;                          \
        --short_storage.member;                                              \
        memset(&g_endpoint, 0, sizeof(g_endpoint));                           \
        check(dmp_endpoint_init(&g_endpoint, &short_storage, 0U) != DMP_OK,    \
              #member " one short");                                         \
    } while (0)
    CHECK_SHORT(peer_state_capacity);
    CHECK_SHORT(identity_capacity);
    CHECK_SHORT(sender_capacity);
    CHECK_SHORT(sender_payload_capacity);
    CHECK_SHORT(result_capacity);
    CHECK_SHORT(result_payload_capacity);
    CHECK_SHORT(history_capacity);
    CHECK_SHORT(history_metadata_capacity);
    CHECK_SHORT(correlation_capacity);
    CHECK_SHORT(correlation_metadata_capacity);
    CHECK_SHORT(adapter_capacity);
    CHECK_SHORT(frame_capacity);
    CHECK_SHORT(stream_tx_capacity);
    CHECK_SHORT(stream_rx_capacity);
    CHECK_SHORT(assembly_capacity);
    CHECK_SHORT(tombstone_capacity);
    CHECK_SHORT(assembly_payload_capacity);
    CHECK_SHORT(assembly_metadata_capacity);
    CHECK_SHORT(fragment_message_capacity);
    CHECK_SHORT(fragment_frame_capacity);
    CHECK_SHORT(handshake_admission_capacity);
#undef CHECK_SHORT

    static dmp_reliability_sender_slot spare_senders[5];
    static dmp_reliability_result_slot spare_results[5];
    static dmp_reassembly_slot spare_assemblies[2];
    static uint8_t spare_sender_payload[sizeof(g_fixed_buffers.sender_payload) + 1U];
    static uint8_t spare_result_payload[sizeof(g_fixed_buffers.result_payload) + 1U];
    static uint8_t spare_assembly_payload[sizeof(g_fixed_buffers.assembly_payload) + 1U];
    dmp_endpoint_storage surplus = exact;
    surplus.senders = spare_senders;
    surplus.sender_capacity = 5U;
    surplus.sender_payload = spare_sender_payload;
    surplus.sender_payload_capacity = sizeof(spare_sender_payload);
    surplus.results = spare_results;
    surplus.result_capacity = 5U;
    surplus.result_payload = spare_result_payload;
    surplus.result_payload_capacity = sizeof(spare_result_payload);
    surplus.assemblies = spare_assemblies;
    surplus.assembly_capacity = 2U;
    surplus.assembly_payload = spare_assembly_payload;
    surplus.assembly_payload_capacity = sizeof(spare_assembly_payload);
    spare_senders[4].live = 0xA5U;
    spare_results[4].live = 0xA5U;
    spare_assemblies[1].live = 0xA5U;
    spare_sender_payload[exact.sender_payload_capacity] = 0xA5U;
    spare_result_payload[exact.result_payload_capacity] = 0xA5U;
    spare_assembly_payload[exact.assembly_payload_capacity] = 0xA5U;
    memset(&g_endpoint, 0, sizeof(g_endpoint));
    check(dmp_endpoint_init(&g_endpoint, &surplus, 0U) == DMP_OK, "surplus backing is admitted");
    check(g_endpoint.reliability.storage.sender_capacity == exact.sender_capacity &&
          g_endpoint.reliability.storage.result_capacity == exact.result_capacity &&
          g_endpoint.reassembly.storage.assembly_capacity == exact.assembly_capacity &&
          spare_senders[4].live == 0xA5U && spare_results[4].live == 0xA5U &&
          spare_assemblies[1].live == 0xA5U &&
          spare_sender_payload[exact.sender_payload_capacity] == 0xA5U &&
          spare_result_payload[exact.result_payload_capacity] == 0xA5U &&
          spare_assembly_payload[exact.assembly_payload_capacity] == 0xA5U,
          "surplus backing leaves quotas, spare slots and trailing bytes alone");
    memset(&g_endpoint, 0, sizeof(g_endpoint));
    check(dmp_endpoint_init(&g_endpoint, &exact, 0U) == DMP_OK, "restore exact backing for enrollment");
}

static void check_fixed_enrollment(void)
{
    const dmp_peer_handle initial_handle = g_endpoint.peers[0].handle;
    const uint32_t remote = QUAL_FIXED_ROLE == ROLE_CONTROLLER ? 20U : 10U;
    char peer_command[48];
    (void)snprintf(peer_command, sizeof(peer_command), "PEER 02:00:00:00:00:01 %" PRIu32, remote);

    fail_driver_add = true;
    command(peer_command, "\"reason\":\"esp-now-add-peer-failed\"");
    fail_driver_add = false;
    check(!driver_peer_registered && g_state.peer_count == 0U && !g_state.peers[0].in_use,
          "failed driver registration leaves the qualifier peer unused");

    fail_handshake_tx = true;
    command(peer_command, "\"reason\":\"handshake-setup-failed\"");
    fail_handshake_tx = false;
    check(!driver_peer_registered && g_state.peer_count == 0U && !g_state.peers[0].in_use &&
          g_state.peers[0].hs == NULL && g_state.peers[0].hs_tx == NULL &&
          g_endpoint.peer_count == 1U && g_endpoint.peers[0].live != 0U &&
          g_endpoint.peers[0].handle.generation == initial_handle.generation,
          "failed handshake setup frees registration and storage, preserving slot zero");

    command(peer_command, "\"event\":\"peer_added\"");
    check(driver_peer_registered && g_state.peer_count == 1U && g_state.peers[0].in_use &&
          g_state.peers[0].node_id == remote && g_state.peers[0].hs != NULL &&
          g_state.peers[0].hs_tx != NULL && g_state.peers[0].hs_rx_ready &&
          g_state.peers[0].handle.slot == initial_handle.slot &&
          g_state.peers[0].handle.generation == initial_handle.generation,
          "the same peer enrolls after both failures using the original slot");
    command(peer_command, "\"reason\":\"duplicate-peer\"");
    command("PEER 02:00:00:00:00:02", "\"reason\":\"peer-capacity-exceeded\"");
}

static void check_startup(void)
{
#ifdef DMP_QUAL_FIXED_RETRY2_CONTROLLER
    static const char fixed_role[] = "ROLE controller retry-2 10 1";
    static const char wrong_role[] = "ROLE peer retry-2 20 1";
    static const char wrong_node[] = "ROLE controller retry-2 20 1";
    static const char wrong_scratch[] = "ROLE controller retry-2 10 2";
#else
    static const char fixed_role[] = "ROLE peer retry-2 20 1";
    static const char wrong_role[] = "ROLE controller retry-2 10 1";
    static const char wrong_node[] = "ROLE peer retry-2 10 1";
    static const char wrong_scratch[] = "ROLE peer retry-2 20 2";
#endif
    command("INFO", "\"peer_capacity\":1,\"fixed_role\":\"" QUAL_FIXED_ROLE_NAME "\"");
    command("SESSION 0102030405060708", "\"event\":\"session_set\"");
    command("PROFILE multi-peer", "\"reason\":\"unknown-profile\"");
    command("ROLE " QUAL_FIXED_ROLE_NAME " multi-peer 20 2", "\"reason\":\"unknown-profile\"");
    command("PROFILE retry-2", "\"event\":\"profile_set\"");
    command(wrong_role, "\"reason\":\"unsupported-fixed-configuration\"");
    command(wrong_node, "\"reason\":\"unsupported-fixed-configuration\"");
    command(wrong_scratch, "\"reason\":\"unsupported-fixed-configuration\"");
    command("PEER 02:00:00:00:00:01", "\"reason\":\"role-or-session-not-set\"");
    check(role_unset() && g_provider == NULL && g_state.peer_count == 0U,
          "incompatible fixed roles cannot start the endpoint");

    entropy_input = USE_BALANCED_SAMPLES;
    command("ENTROPY_DIAGNOSTIC", "\"status\":\"fail_closed\",\"entropy_ready\":false");
    check(sample_calls == 0U, "unready diagnostic consumed entropy");
    entropy_input = USE_SDK_ENTROPY;
    command(fixed_role, "\"event\":\"role_failed\"");
    check(role_unset() && g_provider == NULL, "provider failure retryable");

    g_entropy_ready = true;
    check(nvs_flash_init() == ESP_OK, "initialize emulated NVS");
#ifdef DMP_QUAL_FIXED_RETRY2_CONTROLLER
    fail_initial_publish = true;
    command(fixed_role, "\"event\":\"role_failed\"");
    fail_initial_publish = false;
    check(g_provider != NULL && saw_active_owner && role_unset(), "late controller failure");
    check(g_sample_endpoint.initialized == 0U && !g_sample_endpoint.owner.active &&
          !g_sample1_active && !g_state.sample_flush_pending, "discard unpublished SAMPLE-1 owner");
#else
    check(g_admission_storage == NULL && dmp_endpoint_handshake_admission_alignment() > 1U,
          "late peer failure requires a misaligned admission address");
    _Alignas(max_align_t) static uint8_t misaligned[2];
    g_admission_storage = misaligned + 1U;
    command(fixed_role, "\"event\":\"role_failed\"");
    g_admission_storage = NULL;
    check(g_provider != NULL && role_unset() && nvs_open_calls == 0U, "late peer failure");
#endif
    check(strcmp(g_state.profile_name, "retry-2") == 0, "keep the staged profile after failure");
    command("PEER 02:00:00:00:00:01", "\"reason\":\"role-or-session-not-set\"");
    command(wrong_role, "\"reason\":\"unsupported-fixed-configuration\"");
    dmp_provider *provider = g_provider;
    memset(&g_command_scratch, 0xA5, sizeof(g_command_scratch));
    command(fixed_role, "\"event\":\"role_set\"");
    check(g_state.stack_initialized && g_state.role == QUAL_FIXED_ROLE &&
          g_state.active_profile == lookup_profile("retry-2") && g_state.local_node_id == QUAL_FIXED_NODE &&
          g_state.handshake_scratch_slots == 1U && g_provider == provider, "publish fixed settings");
    check_profile("retry-2", 20U, 1U, QUAL_FIXED_ROLE);
#ifdef DMP_QUAL_FIXED_RETRY2_PEER
    command("NVS_CHECK", "\"status\":\"fail_not_producer\"");
    command("SAMPLE_ROTATE 123", "\"status\":\"not-ready\"");
    check(nvs_open_calls == 0U, "peer startup and diagnostics never open SAMPLE-1 NVS");
#endif
    command(fixed_role, "\"reason\":\"already-initialized\"");
}
#endif

static void check_entropy(test_entropy_input input, const char *metrics)
{
    entropy_input = input;
    sample_calls = 0U;
    memset(&g_command_scratch, 0xA5, sizeof(g_command_scratch));
    command("ENTROPY_DIAGNOSTIC", "\"sample_bytes\":4096");
    check(sample_calls == 2U && strstr(event, metrics) != NULL &&
          strstr(event, "\"quality_certified\":false") != NULL, "entropy metrics");
    for (size_t i = 0U; i < sizeof(g_command_scratch.bytes); ++i) {
        check(g_command_scratch.bytes[i] == 0U, "clear command workspace");
    }
}

void app_main(void)
{
    check_startup();
    check_entropy(USE_BALANCED_SAMPLES,
                  "\"unique_byte_values\":256,\"minimum_bucket_count\":16,"
                  "\"maximum_bucket_count\":16,\"chi_square_x1000\":0,");
    check_entropy(USE_CONSTANT_SAMPLES,
                  "\"unique_byte_values\":1,\"minimum_bucket_count\":0,"
                  "\"maximum_bucket_count\":4096,\"chi_square_x1000\":1044480000,");
    entropy_input = USE_SDK_ENTROPY;
#ifdef DMP_QUAL_FIXED_RETRY2
    check_profile("retry-2", 20U, 1U, QUAL_FIXED_ROLE);
    const uint32_t fragmented_count = 4U;
    const char *expected_remote = QUAL_FIXED_ROLE == ROLE_CONTROLLER ? "20" : "10";
#else
    check_profile("multi-peer", 35U, 1U, ROLE_PEER);
    const uint32_t fragmented_count = 2U;
    const char *expected_remote = "20";
#endif
    check(service2_frame_count(219U) == 1U && service2_frame_count(220U) == fragmented_count,
          "effective DATA geometry survives workspace clearing");
    char mismatch[64];
    (void)snprintf(mismatch, sizeof(mismatch),
                   "\"reason\":\"peer-node-mismatch\",\"expected_node_id\":%s", expected_remote);
    command("PEER 02:00:00:00:00:01 99", mismatch);
#ifdef DMP_QUAL_FIXED_RETRY2
    check_fixed_storage();
    check_fixed_enrollment();
#endif
    puts("DMP_QUAL_STARTUP_TEST PASS");
    (void)fflush(stdout);
}
