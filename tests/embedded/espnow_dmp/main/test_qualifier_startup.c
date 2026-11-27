/* Opt-in offline ESP-IDF/QEMU guest. Compile the real command handlers and
 * substitute only the startup failure, diagnostic input and console capture. */
#include "esp_random.h"
#include "sample1_endpoint.h"

#include <stdarg.h>
#include <stdio.h>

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

static int test_printf(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int written = capture_event ? vsnprintf(event, sizeof(event), format, args)
                                : vprintf(format, args);
    va_end(args);
    if (capture_event) {
        check(written >= 0 && (size_t)written < sizeof(event), "console capture overflow");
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
    capture_event = true;
    handle_command(line);
    capture_event = false;
    check(strstr(event, expected) != NULL, line);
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

static void check_startup(void)
{
    static const char peer[] = "PEER 02:00:00:00:00:01";
    static const char controller_role[] = "ROLE controller multi-peer 20 2";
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
    check_profile("multi-peer", 35U, 1U, ROLE_PEER);
    check(service2_frame_count(219U) == 1U && service2_frame_count(220U) == 2U,
          "effective DATA geometry survives workspace clearing");
    command("PEER 02:00:00:00:00:01 99",
            "\"reason\":\"peer-node-mismatch\",\"expected_node_id\":20");
    puts("DMP_QUAL_STARTUP_TEST PASS");
    (void)fflush(stdout);
}
