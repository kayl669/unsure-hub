#include "bridge.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mqtt_client.h"
#include "nvs.h"
#include "hub.h"
#include "hub_config.h"

#define STATE_NS        "sfflap"
#define STATE_KEY       "state"
#define REPUBLISH_US    (300 * 1000000LL)
#define TOPIC_LEN       160

// The steps of a republish, walked one at a time (push_step)
#define PUSH_PETS    4                              // 4 .. announce one pet each
#define PUSH_STATES  (PUSH_PETS + FLAP_MAX_PETS)    // the states of the flap, then one pet each
#define PUSH_DONE    (PUSH_STATES + 1 + FLAP_MAX_PETS)

static const char *TAG = "bridge";

typedef enum { MSG_FRAME, MSG_TX, MSG_TX_ACK, MSG_BACKGROUND_ACK, MSG_REPUBLISH, MSG_SET_LOCK, MSG_RENAME,
               MSG_PASSAGE_DIR, MSG_ADD_PET, MSG_SET_LOCATION,
               MSG_HUB_FRAME, MSG_SET_ACCESS, MSG_SET_CURFEW, MSG_CURFEW_TIMES, MSG_CONNECTED,
               MSG_READ_CHIPS, MSG_SET_TIME, MSG_REMOVE_CHIP, MSG_CURFEW_WINDOW, MSG_REQUEST_STATE,
               MSG_SOLVE_FURTHER, MSG_WRITE_CURFEW_MEMORY, MSG_NUMBER_USED,
               MSG_SESSION_OPEN, MSG_REPLAY_FRAME, MSG_NEW_SESSION,
               MSG_CURFEW_WRITE_SWEPT, MSG_ASSIGN_KEY } msg_type_t;

typedef struct {
    uint8_t type;
    uint8_t len;
    uint8_t data[127];
} msg_t;

static QueueHandle_t s_queue;
static SemaphoreHandle_t s_lock;            // guards s_flap
static flap_t s_flap;
static flap_state_t s_saved;                // copy of what is in NVS
static esp_mqtt_client_handle_t s_mqtt;
static volatile bool s_connected;
static uint32_t s_announced;                // bit slot-1: discovery published for this pet
static uint32_t s_access;                   // bit slot-1: with its access list
static bool s_key_ready;                    // as last published
static int s_push = PUSH_DONE;              // next step of the republish, PUSH_DONE when idle

static void announce_pet(int slot);

// ---- time ----

static bool local_now(struct tm *tm)
{
    time_t now = time(NULL);
    localtime_r(&now, tm);
    return tm->tm_year + 1900 >= 2024;      // false until SNTP has set the clock
}

static flap_time_t flap_now(void)
{
    struct tm tm;
    flap_time_t t = { 0 };
    if (local_now(&tm)) {
        t.valid = true;
        t.hour = (uint8_t)tm.tm_hour;
        t.min = (uint8_t)tm.tm_min;
        t.sec = (uint8_t)tm.tm_sec;
        t.dst = tm.tm_isdst > 0;
        t.utc = time(NULL);
    }
    return t;
}

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

// ---- MQTT publishing ----

// The messages waiting for their acknowledgement are held in the heap, which is small: in a
// burst, such as the discovery of every entity, each one waits for the previous ones to leave.
// A republish is paced by the cursor below; this is what is left for the bursts it does not
// cover, and the room it leaves has to hold one payload of every other publisher meanwhile.
#define OUTBOX_MAX 3072

static void publish_raw(const char *topic, const char *data, int qos, bool retain)
{
    if (!s_mqtt || !s_connected) return;
    // given up on rather than waited out if the link goes while waiting: the outbox of a dead
    // session never drains, and this runs under the lock of the task
    for (int i = 0; i < 40 && s_connected && esp_mqtt_client_get_outbox_size(s_mqtt) > OUTBOX_MAX; i++) {
        vTaskDelay(pdMS_TO_TICKS(25));
    }
    if (!s_connected) return;
    esp_mqtt_client_enqueue(s_mqtt, topic, data, 0, qos, retain, true);
}

static void publish_sub(const char *subtopic, const char *data, bool retain)
{
    char topic[TOPIC_LEN];
    snprintf(topic, sizeof topic, "%s/%s", g_cfg.mqtt_prefix, subtopic);
    publish_raw(topic, data, 1, retain);
}

// Publishes and frees a JSON object.
static void publish_json(const char *subtopic, cJSON *json, bool retain)
{
    char *text = cJSON_PrintUnformatted(json);
    if (text) publish_sub(subtopic, text, retain);
    cJSON_free(text);
    cJSON_Delete(json);
}

void bridge_add_opt_string(cJSON *o, const char *key, const char *value)
{
    if (value && value[0]) cJSON_AddStringToObject(o, key, value);
    else cJSON_AddNullToObject(o, key);
}

static cJSON *curfew_schedule_json(void)
{
    if (!s_flap.st.curfew.valid) return cJSON_CreateNull();
    uint8_t code = s_flap.st.curfew.state_code;
    char num[4], lo[6], hi[6];
    snprintf(num, sizeof num, "%u", code);
    flap_format_hhmm(s_flap.st.curfew.lock_min, lo);
    flap_format_hhmm(s_flap.st.curfew.unlock_min, hi);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "state_code", code);
    const char *state = flap_curfew_state_name(code);
    cJSON_AddStringToObject(o, "state", state ? state : num);
    cJSON_AddStringToObject(o, "lock_time", lo);
    cJSON_AddStringToObject(o, "unlock_time", hi);
    return o;
}

// Pet topics are numbered by pet slot, so that renaming a pet changes no identifier.
static void push_pet(int slot)
{
    if (!flap_pet_known(&s_flap, slot)) return;
    if (!(s_announced & (1u << (slot - 1)))) announce_pet(slot);    // first report of this pet
    char name[FLAP_NAME_LEN], topic[48];
    flap_pet_name(&s_flap, slot, name, sizeof name);
    snprintf(topic, sizeof topic, "pet/%d/name", slot);
    publish_sub(topic, name, true);
    if (s_flap.st.records.key.valid) {
        if (!(s_access & (1u << (slot - 1)))) announce_pet(slot);    // its list appears
        // greyed out until the flap has told where it keeps the chip, and without its key
        int access = flap_pet_access(&s_flap, slot);
        if (access >= 0) {
            snprintf(topic, sizeof topic, "pet/%d/access", slot);
            publish_sub(topic, flap_access_name(access), true);
        }
        snprintf(topic, sizeof topic, "pet/%d/access/available", slot);
        publish_sub(topic, access >= 0 && flap_command_key_ready(&s_flap) ? "online" : "offline", true);
    }
    if (s_flap.st.location[slot - 1] == FLAP_LOC_UNKNOWN) return;
    snprintf(topic, sizeof topic, "pet/%d/state", slot);
    publish_sub(topic, flap_location_name(s_flap.st.location[slot - 1]), true);

    const flap_event_t *ev = &s_flap.st.last_event;
    bool inferred = s_flap.st.has_event && ev->slot == slot && ev->inferred &&
                    !strcmp(ev->time, s_flap.st.since[slot - 1]);
    cJSON *a = cJSON_CreateObject();
    cJSON_AddNumberToObject(a, "slot", slot);
    bridge_add_opt_string(a, "since", s_flap.st.since[slot - 1]);
    cJSON_AddStringToObject(a, "friendly_name", name);
    cJSON_AddBoolToObject(a, "inferred", inferred);
    cJSON_AddStringToObject(a, "icon", s_flap.st.location[slot - 1] == FLAP_LOC_INSIDE ? "mdi:cat" : "mdi:tree");
    snprintf(topic, sizeof topic, "pet/%d/attrs", slot);
    publish_json(topic, a, true);
}

static cJSON *event_json(void)
{
    const flap_event_t *ev = &s_flap.st.last_event;
    char name[FLAP_NAME_LEN];
    flap_pet_name(&s_flap, ev->slot, name, sizeof name);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "pet", name);
    cJSON_AddNumberToObject(o, "slot", ev->slot);
    cJSON_AddStringToObject(o, "direction", flap_dir_name(ev->dir));
    cJSON_AddStringToObject(o, "flap_time", ev->flap_time);
    cJSON_AddBoolToObject(o, "inferred", ev->inferred);
    bridge_add_opt_string(o, "time", ev->time);
    return o;
}

static void push_last_event(void)
{
    if (!s_flap.st.has_event) return;
    char text[80];
    flap_format_event(&s_flap, &s_flap.st.last_event, text, sizeof text);
    publish_sub("last_event/state", text, true);
    cJSON *a = event_json();
    cJSON_AddStringToObject(a, "friendly_name", "Cat flap last event");
    cJSON_AddStringToObject(a, "icon", "mdi:door");
    publish_json("last_event/attrs", a, true);
}

cJSON *bridge_passage_json(const flap_t *f, const flap_passage_t *p)
{
    char chip[2 * FLAP_CHIP_LEN + 1], code[5];
    rec_to_hex(p->chip, FLAP_CHIP_LEN, chip);
    snprintf(code, sizeof code, "%02x%02x", p->code[0], p->code[1]);
    int slot = flap_passage_slot(f, p), dir = flap_passage_dir(f, p);
    char name[FLAP_NAME_LEN] = "";
    if (slot) flap_pet_name(f, slot, name, sizeof name);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "id", p->id);
    bridge_add_opt_string(o, "time", p->time);
    cJSON_AddNumberToObject(o, "record", p->pos + 1);
    cJSON_AddStringToObject(o, "chip", chip);
    cJSON_AddStringToObject(o, "code", code);
    cJSON_AddNumberToObject(o, "slot", slot);
    bridge_add_opt_string(o, "pet", name);
    bridge_add_opt_string(o, "direction", dir < 0 ? NULL : flap_dir_name(dir));
    uint8_t number[FLAP_CHIP_LEN];
    char text[FLAP_CHIP_TEXT] = "";
    if (flap_passage_number(f, p, number)) flap_format_chip(number, text);
    bridge_add_opt_string(o, "chip_number", text);
    return o;
}

// Every record, of a pet or not; not retained, as it is an occurrence rather than a state.
static void push_passage(void)
{
    const flap_passage_t *p = &s_flap.passages[(s_flap.passage_id - 1) % FLAP_PASSAGES];
    publish_json("passage", bridge_passage_json(&s_flap, p), false);
}

static void push_lock(void)
{
    publish_sub("lock_mode/state", flap_lock_name(flap_reported_lock(&s_flap)), true);
    cJSON *a = cJSON_CreateObject();
    cJSON_AddStringToObject(a, "friendly_name", "Cat flap lock mode");
    cJSON_AddStringToObject(a, "icon", "mdi:door-closed-lock");
    cJSON_AddStringToObject(a, "command_status", s_flap.cmd_status);
    if (s_flap.st.records.key.valid) {
        cJSON_AddBoolToObject(a, "command_key_ready", flap_command_key_ready(&s_flap));
        // during the curfew of the hub, the mode the flap is in
        cJSON_AddStringToObject(a, "flap_mode", flap_lock_name(s_flap.st.lock_mode));
    }
    cJSON_AddItemToObject(a, "curfew_schedule", curfew_schedule_json());
    publish_json("lock_mode/attrs", a, true);
}

static void push_battery(void)
{
    if (!s_flap.st.battery.valid) return;
    int pct = flap_battery_pct(&s_flap);
    char volts[8];
    snprintf(volts, sizeof volts, "%.2f", flap_battery_volts(&s_flap));
    publish_sub("battery/state", volts, true);
    cJSON *a = cJSON_CreateObject();
    cJSON_AddStringToObject(a, "friendly_name", "Cat flap battery");
    cJSON_AddStringToObject(a, "unit_of_measurement", "V");
    cJSON_AddStringToObject(a, "device_class", "voltage");
    cJSON_AddStringToObject(a, "state_class", "measurement");
    cJSON_AddStringToObject(a, "icon", pct > 25 ? "mdi:battery" : "mdi:battery-alert");
    cJSON_AddNumberToObject(a, "battery_pct", pct);
    // the raw reading of a register-based flap
    if (!s_flap.st.battery_mv) cJSON_AddNumberToObject(a, "adc", s_flap.st.battery.adc);
    bridge_add_opt_string(a, "flap_clock", s_flap.st.battery.clock);
    bridge_add_opt_string(a, "updated", s_flap.st.battery.time);
    publish_json("battery/attrs", a, true);
}

static void push_curfew(void)
{
    flap_time_t now = flap_now();
    // without a clock nor flap telemetry the curfew state is unknown
    if (!now.valid && s_flap.st.flap_curfew == FLAP_CURFEW_UNKNOWN) return;
    uint16_t lo_min, hi_min;
    flap_curfew_window(&s_flap, &lo_min, &hi_min);
    char lo[6], hi[6];
    flap_format_hhmm(lo_min, lo);
    flap_format_hhmm(hi_min, hi);
    bool locked = flap_in_curfew(&s_flap, now);
    // a flap using records has no curfew unless the hub applies it
    bool none = s_flap.st.records.key.valid && !s_flap.st.hub_curfew;
    publish_sub("curfew/state", locked ? "locked" : "open", true);
    cJSON *a = cJSON_CreateObject();
    cJSON_AddStringToObject(a, "friendly_name", "Cat flap curfew");
    cJSON_AddStringToObject(a, "icon", locked ? "mdi:lock-clock" : "mdi:lock-open-variant");
    cJSON_AddStringToObject(a, "lock_time", lo);
    cJSON_AddStringToObject(a, "unlock_time", hi);
    if (locked) cJSON_AddStringToObject(a, "until", hi);
    else if (!none) cJSON_AddStringToObject(a, "locks_at", lo);
    cJSON *schedule = curfew_schedule_json();
    cJSON *state = cJSON_GetObjectItem(schedule, "state");
    cJSON_AddStringToObject(a, "flap_curfew_state", state ? state->valuestring : "unknown");
    cJSON_Delete(schedule);
    cJSON_AddStringToObject(a, "detail", locked ? "Keep in: pets can re-enter but not exit"
                                         : none ? "No curfew" : "Pets can come and go");
    publish_json("curfew/attrs", a, true);
    for (int n = 0; n <= FLAP_CURFEW_EXTRA; n++) {
        char window[16], subtopic[24];
        flap_format_curfew_window(&s_flap.cfg, n, window, sizeof window);
        snprintf(subtopic, sizeof subtopic, "curfew/window/%d", n + 1);
        publish_sub(subtopic, window, true);
    }
}

// Asks for every state to go out again, a step per tick of the task (push_step). A discovery
// already under way is left to run: it ends on the states anyway.
static void push_all(void)
{
    if (s_push > PUSH_STATES) s_push = PUSH_STATES;
}

// ---- Home Assistant MQTT discovery ----

#define HUB_DEVICE    "sureflap_esp32_hub"
#define MANUFACTURER  "SureFlap (ESP32-C5 Local Hub)"

// One entity, named within its device; without a name, it is the device itself. Topics are
// given relative to the prefix.
static cJSON *entity(const char *name, const char *unique_id, const char *entity_id, const char *icon)
{
    cJSON *o = cJSON_CreateObject();
    if (name) cJSON_AddStringToObject(o, "name", name);
    else cJSON_AddNullToObject(o, "name");
    cJSON_AddStringToObject(o, "unique_id", unique_id);
    cJSON_AddStringToObject(o, "default_entity_id", entity_id);
    cJSON_AddStringToObject(o, "icon", icon);
    return o;
}

static void add_topic(cJSON *o, const char *key, const char *subtopic)
{
    char topic[TOPIC_LEN];
    snprintf(topic, sizeof topic, "%s/%s", g_cfg.mqtt_prefix, subtopic);
    cJSON_AddStringToObject(o, key, topic);
}

// Adds the device of an entity, which Home Assistant groups its entities under.
static cJSON *add_device(cJSON *o, const char *id, const char *name, const char *model)
{
    cJSON *dev = cJSON_AddObjectToObject(o, "device");
    cJSON *ids = cJSON_AddArrayToObject(dev, "identifiers");
    cJSON_AddItemToArray(ids, cJSON_CreateString(id));
    cJSON_AddStringToObject(dev, "name", name);
    cJSON_AddStringToObject(dev, "manufacturer", MANUFACTURER);
    cJSON_AddStringToObject(dev, "model", model);
    return dev;
}

// The device of a pet, of which the entity is one. Identified by the slot, so that renaming
// the pet keeps it.
static void add_pet_device(cJSON *o, int slot, const char *name)
{
    char id[32];
    snprintf(id, sizeof id, HUB_DEVICE "_pet_%d", slot);
    cJSON_AddStringToObject(add_device(o, id, name, "Pet"), "via_device", HUB_DEVICE);
}

// The device of the flap, for the entities which have none yet.
static void add_flap_device(cJSON *o)
{
    cJSON *dev = add_device(o, HUB_DEVICE, "SureFlap Cat Flap", "Cat Flap Connect");
    cJSON_AddStringToObject(dev, "sw_version", esp_app_get_description()->version);
    esp_netif_ip_info_t ip;
    esp_netif_t *netif = esp_netif_get_default_netif();
    if (netif && esp_netif_get_ip_info(netif, &ip) == ESP_OK && ip.ip.addr) {
        char url[32];
        snprintf(url, sizeof url, "http://" IPSTR "/", IP2STR(&ip.ip));
        cJSON_AddStringToObject(dev, "configuration_url", url);
    }
}

static void publish_entity(const char *component, const char *object_id, cJSON *o)
{
    if (!cJSON_GetObjectItem(o, "device")) add_flap_device(o);
    if (!cJSON_GetObjectItem(o, "availability")) {    // else the entity lists its own topics
        add_topic(o, "availability_topic", "status");
        cJSON_AddStringToObject(o, "payload_available", "online");
        cJSON_AddStringToObject(o, "payload_not_available", "offline");
    }

    char topic[TOPIC_LEN];
    snprintf(topic, sizeof topic, "%s/%s/%s/config", g_cfg.disc_prefix, component, object_id);
    char *text = cJSON_PrintUnformatted(o);
    if (text) publish_raw(topic, text, 1, true);
    cJSON_free(text);
    cJSON_Delete(o);
}

static void publish_sensor(const char *object_id, const char *base, cJSON *o)
{
    char sub[64];
    snprintf(sub, sizeof sub, "%s/state", base);
    add_topic(o, "state_topic", sub);
    snprintf(sub, sizeof sub, "%s/attrs", base);
    add_topic(o, "json_attributes_topic", sub);
    publish_entity("sensor", object_id, o);
}

// The entities of a pet: location sensor, name and location setting, and the access list
// for a flap using records.
static const struct { const char *component, *suffix; } PET_ENTITIES[] = {
    { "sensor", "" }, { "text", "_name" }, { "select", "_location" }, { "select", "_access" },
};
#define PET_ENTITY_COUNT (sizeof PET_ENTITIES / sizeof PET_ENTITIES[0])

static void announce_pet(int slot)
{
    char name[FLAP_NAME_LEN], object_id[40], uid[48], eid[48], text[64];
    flap_pet_name(&s_flap, slot, name, sizeof name);
    s_announced |= 1u << (slot - 1);
    for (size_t i = 0; i < PET_ENTITY_COUNT; i++) {
        const char *component = PET_ENTITIES[i].component, *suffix = PET_ENTITIES[i].suffix;
        snprintf(object_id, sizeof object_id, "sureflap_pet_%d%s", slot, suffix);
        snprintf(uid, sizeof uid, "sureflap_catflap_pet_%d%s", slot, suffix);
        snprintf(eid, sizeof eid, "%s.catflap_pet_%d%s", component, slot, suffix);
        if (i == 0) {
            cJSON *where = entity(NULL, uid, eid, "mdi:cat");
            add_pet_device(where, slot, name);
            snprintf(text, sizeof text, "pet/%d", slot);
            publish_sensor(object_id, text, where);
        } else if (i == 1) {
            cJSON *field = entity("Name", uid, eid, "mdi:rename");
            add_pet_device(field, slot, name);
            cJSON_AddStringToObject(field, "entity_category", "config");
            cJSON_AddNumberToObject(field, "max", FLAP_NAME_LEN - 1);
            snprintf(text, sizeof text, "pet/%d/name", slot);
            add_topic(field, "state_topic", text);
            snprintf(text, sizeof text, "pet/%d/name/set", slot);
            add_topic(field, "command_topic", text);
            publish_entity(component, object_id, field);
        } else if (i == 2) {
            cJSON *choice = entity("Location", uid, eid, "mdi:home-map-marker");
            add_pet_device(choice, slot, name);
            cJSON *options = cJSON_AddArrayToObject(choice, "options");
            cJSON_AddItemToArray(options, cJSON_CreateString(flap_location_name(FLAP_LOC_INSIDE)));
            cJSON_AddItemToArray(options, cJSON_CreateString(flap_location_name(FLAP_LOC_OUTSIDE)));
            snprintf(text, sizeof text, "pet/%d/state", slot);
            add_topic(choice, "state_topic", text);
            snprintf(text, sizeof text, "pet/%d/location/set", slot);
            add_topic(choice, "command_topic", text);
            publish_entity(component, object_id, choice);
        } else if (s_flap.st.records.key.valid) {
            s_access |= 1u << (slot - 1);
            cJSON *list = entity("Access", uid, eid, "mdi:home-lock");
            add_pet_device(list, slot, name);
            cJSON *options = cJSON_AddArrayToObject(list, "options");
            for (int access = 0; access < FLAP_ACCESS_COUNT; access++) {
                cJSON_AddItemToArray(options, cJSON_CreateString(flap_access_name(access)));
            }
            // available while the hub is online and can set the access of this pet
            cJSON *availability = cJSON_AddArrayToObject(list, "availability");
            cJSON *hub = cJSON_CreateObject(), *pet = cJSON_CreateObject();
            add_topic(hub, "topic", "status");
            snprintf(text, sizeof text, "pet/%d/access/available", slot);
            add_topic(pet, "topic", text);
            cJSON_AddItemToArray(availability, hub);
            cJSON_AddItemToArray(availability, pet);
            cJSON_AddStringToObject(list, "availability_mode", "all");
            snprintf(text, sizeof text, "pet/%d/access", slot);
            add_topic(list, "state_topic", text);
            snprintf(text, sizeof text, "pet/%d/access/set", slot);
            add_topic(list, "command_topic", text);
            publish_entity(component, object_id, list);
        }
    }
}

// An empty retained configuration removes the entity from Home Assistant.
static void forget_pet(int slot)
{
    // no retained state either: a new pet of the slot would show it
    static const char *STATES[] = { "state", "attrs", "name", "access", "access/available" };
    for (size_t i = 0; i < sizeof STATES / sizeof STATES[0]; i++) {
        char subtopic[32];
        snprintf(subtopic, sizeof subtopic, "pet/%d/%s", slot, STATES[i]);
        publish_sub(subtopic, "", true);
    }
    s_announced &= ~(1u << (slot - 1));
    s_access &= ~(1u << (slot - 1));
    for (size_t i = 0; i < PET_ENTITY_COUNT; i++) {
        char topic[TOPIC_LEN];
        snprintf(topic, sizeof topic, "%s/%s/sureflap_pet_%d%s/config", g_cfg.disc_prefix,
                 PET_ENTITIES[i].component, slot, PET_ENTITIES[i].suffix);
        publish_raw(topic, "", 1, true);
    }
}

static void announce_fixed(void)
{
    publish_sensor("sureflap_curfew", "curfew",
        entity("Curfew", "sureflap_catflap_curfew", "sensor.catflap_curfew", "mdi:lock-clock"));
    publish_sensor("sureflap_last_event", "last_event",
        entity("Last event", "sureflap_catflap_last_event", "sensor.catflap_last_event", "mdi:door"));
    publish_sensor("sureflap_lock_mode", "lock_mode",
        entity("Lock state", "sureflap_catflap_lock_mode", "sensor.catflap_lock_mode", "mdi:lock-check"));

    cJSON *batt = entity("Battery", "sureflap_catflap_battery", "sensor.catflap_battery", "mdi:battery");
    cJSON_AddStringToObject(batt, "device_class", "voltage");
    cJSON_AddStringToObject(batt, "state_class", "measurement");
    cJSON_AddStringToObject(batt, "unit_of_measurement", "V");
    publish_sensor("sureflap_battery", "battery", batt);
}

static void announce_windows(void)
{
    // the four windows of the curfew of the hub, "HH:MM-HH:MM" or nothing for those but the first
    for (int n = 1; n <= FLAP_CURFEW_EXTRA + 1; n++) {
        char name[24], uid[40], eid[40], object_id[32], subtopic[32];
        snprintf(name, sizeof name, "Curfew window %d", n);
        snprintf(uid, sizeof uid, "sureflap_catflap_curfew_window_%d", n);
        snprintf(eid, sizeof eid, "text.catflap_curfew_window_%d", n);
        snprintf(object_id, sizeof object_id, "sureflap_curfew_window_%d", n);
        cJSON *window = entity(name, uid, eid, "mdi:clock-edit");
        cJSON_AddStringToObject(window, "entity_category", "config");
        cJSON_AddNumberToObject(window, "min", n == 1 ? 11 : 0);
        cJSON_AddNumberToObject(window, "max", 11);
        cJSON_AddStringToObject(window, "pattern", "^(\\d\\d:\\d\\d-\\d\\d:\\d\\d)?$");
        snprintf(subtopic, sizeof subtopic, "curfew/window/%d", n);
        add_topic(window, "state_topic", subtopic);
        snprintf(subtopic, sizeof subtopic, "curfew/window/%d/set", n);
        add_topic(window, "command_topic", subtopic);
        publish_entity("text", object_id, window);
    }
    // the single entity of an earlier version
    char old[TOPIC_LEN];
    snprintf(old, sizeof old, "%s/text/sureflap_curfew_windows/config", g_cfg.disc_prefix);
    publish_raw(old, "", 1, true);
    publish_sub("curfew/windows", "", true);
}

static void announce_buttons(void)
{
    // buttons: the payload of a press is "PRESS"
    static const struct { const char *name, *id, *topic, *icon; } BUTTONS[] = {
        { "Set the time", "set_time", "time/set", "mdi:clock-check" },
        { "Read the chips", "read_chips", "chips/read", "mdi:chip" },
    };
    for (size_t i = 0; i < sizeof BUTTONS / sizeof BUTTONS[0]; i++) {
        char uid[40], eid[40], object_id[32];
        snprintf(uid, sizeof uid, "sureflap_catflap_%s", BUTTONS[i].id);
        snprintf(eid, sizeof eid, "button.catflap_%s", BUTTONS[i].id);
        snprintf(object_id, sizeof object_id, "sureflap_%s", BUTTONS[i].id);
        cJSON *button = entity(BUTTONS[i].name, uid, eid, BUTTONS[i].icon);
        cJSON_AddStringToObject(button, "entity_category", "config");
        cJSON_AddStringToObject(button, "payload_press", "PRESS");
        add_topic(button, "command_topic", BUTTONS[i].topic);
        publish_entity("button", object_id, button);
    }
}

static void announce_select(void)
{
    cJSON *sel = entity("Lock mode", "sureflap_catflap_lock_select", "select.catflap_lock_mode", "mdi:door-closed-lock");
    add_topic(sel, "state_topic", "lock_mode/state");
    add_topic(sel, "command_topic", "lock_mode/set");
    cJSON *opts = cJSON_AddArrayToObject(sel, "options");
    for (int i = 0; i < FLAP_LOCK_COUNT; i++) cJSON_AddItemToArray(opts, cJSON_CreateString(flap_lock_name(i)));
    publish_entity("select", "sureflap_lock_mode", sel);
}

// One step of the republish under way; returns the step that follows it. All of it at once --
// every entity announced, then every state -- is the burst that used to leave the heap with a
// few KB: each message waits in the outbox until the broker acknowledges it. The task walks the
// steps a few per tick and only while the outbox has room, releasing its lock between ticks, so
// a republish no longer holds up the pages or a command either.
static int push_step(int step)
{
    switch (step) {
    case 0: announce_fixed(); break;
    case 1: announce_windows(); break;
    case 2: announce_buttons(); break;
    case 3: announce_select(); break;
    case PUSH_STATES:
        push_curfew();
        push_lock();
        push_battery();
        push_last_event();
        break;
    default:
        if (step < PUSH_STATES) {
            int slot = step - PUSH_PETS + 1;
            if (flap_pet_known(&s_flap, slot)) announce_pet(slot);
            else forget_pet(slot);
        } else {
            push_pet(step - PUSH_STATES);
        }
        break;
    }
    return step + 1;
}

// ---- protocol module callbacks (called with s_lock held) ----

static void op_publish(void *ctx, flap_pub_t what, int slot)
{
    switch (what) {
    case FLAP_PUB_EVENT:
        publish_json("event", event_json(), false);
        push_last_event();
        break;
    case FLAP_PUB_PET:     push_pet(slot); break;
    case FLAP_PUB_LOCK:    push_lock(); break;
    case FLAP_PUB_BATTERY: push_battery(); break;
    case FLAP_PUB_ALL:     push_all(); break;
    case FLAP_PUB_PASSAGE: push_passage(); break;
    }
}

static bool op_send_lock(void *ctx, int mode)
{
    return hub_queue_lock((uint8_t)mode);
}

static void op_set_key(void *ctx, const uint8_t hdr[2], const uint8_t k4_11[8], uint8_t chk12)
{
    hub_set_key(hdr, k4_11, chk12);
}

static void op_command_failed(void *ctx, const char *target, const char *reason)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "target", target);
    cJSON_AddStringToObject(o, "reason", reason);
    cJSON_AddStringToObject(o, "actual_lock_mode", flap_lock_name(s_flap.st.lock_mode));
    struct tm tm;
    char t[9] = "";
    if (local_now(&tm)) strftime(t, sizeof t, "%H:%M:%S", &tm);
    bridge_add_opt_string(o, "time", t);
    publish_json("command_failed", o, false);
}

static bool op_write_register(void *ctx, uint16_t reg, uint8_t value)
{
    return hub_queue_write(reg, value);
}

static void op_revoke_key(void *ctx)
{
    hub_clear_key();
}

static bool op_send_record(void *ctx, const uint8_t *frame, size_t n, bool background, bool readonly)
{
    return hub_queue_record(frame, n, background, readonly);
}

static void op_sync_key(void *ctx, const uint8_t k[REC_KEY_BYTES], uint16_t number, bool valid)
{
    hub_sync_key(k, number, valid);
}

static void op_log(void *ctx, const char *msg)
{
    hub_log_str("bridge ", msg);
    char topic[TOPIC_LEN];
    snprintf(topic, sizeof topic, "%s/debug", g_cfg.mqtt_prefix);
    publish_raw(topic, msg, 0, false);
}

// ---- pet names ----

static void rename_pet(int slot, const char *name)
{
    if (!flap_rename_pet(&s_flap, slot, name)) {
        ESP_LOGW(TAG, "invalid name for pet %d", slot);
        push_pet(slot);             // show the current name again
        return;
    }
    if (flap_pet_known(&s_flap, slot)) {
        announce_pet(slot);         // the entity names follow the pet name
        push_pet(slot);
    } else {
        forget_pet(slot);
    }
    push_last_event();
}

// Keeps the pet names, chip numbers and curfew times changed while running.
static void save_settings(void)
{
    if (!s_flap.cfg_dirty) return;
    s_flap.cfg_dirty = false;
    flap_format_pets(&s_flap.cfg, g_cfg.pets, sizeof g_cfg.pets);
    flap_format_chips(&s_flap.cfg, g_cfg.chips, sizeof g_cfg.chips);
    flap_format_hhmm(s_flap.cfg.fallback_lock_min, g_cfg.cf_lock);
    flap_format_hhmm(s_flap.cfg.fallback_unlock_min, g_cfg.cf_unlock);
    flap_format_curfew_extra(&s_flap.cfg, g_cfg.cf_more, sizeof g_cfg.cf_more);
    cfg_save();
}

// ---- persistence ----

static void save_state(void)
{
    if (!s_flap.dirty) return;
    s_flap.dirty = false;
    if (!memcmp(&s_saved, &s_flap.st, sizeof s_saved)) return;
    nvs_handle_t h;
    if (nvs_open(STATE_NS, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_blob(h, STATE_KEY, &s_flap.st, sizeof s_flap.st) == ESP_OK && nvs_commit(h) == ESP_OK) {
        s_saved = s_flap.st;
    } else {
        ESP_LOGW(TAG, "could not save the flap state");
        s_flap.dirty = true;
    }
    nvs_close(h);
}

static bool load_state(flap_state_t *st)
{
    nvs_handle_t h;
    if (nvs_open(STATE_NS, NVS_READONLY, &h) != ESP_OK) return false;
    memset(st, 0, sizeof *st);
    size_t len = sizeof *st;
    bool ok = nvs_get_blob(h, STATE_KEY, st, &len) == ESP_OK && flap_state_size_ok(len);
    nvs_close(h);
    return ok;
}

// ---- inbound events ----

static void post(msg_type_t type, const void *data, size_t len)
{
    if (!s_queue) return;
    msg_t m = { .type = (uint8_t)type };
    if (len > sizeof m.data) len = sizeof m.data;
    m.len = (uint8_t)len;
    if (len) memcpy(m.data, data, len);
    if (xQueueSend(s_queue, &m, 0) != pdTRUE) ESP_LOGW(TAG, "queue full, event %d dropped", type);
}

void bridge_on_frame(const uint8_t *p, int n)
{
    if (n > 0 && n <= 127) post(MSG_FRAME, p, (size_t)n);
}

void bridge_on_hub_frame(const uint8_t *p, int n)
{
    if (n > 0 && n <= 127) post(MSG_HUB_FRAME, p, (size_t)n);
}

void bridge_on_session_open(const uint8_t *p, int n)
{
    if (n > 0 && n <= 127) post(MSG_SESSION_OPEN, p, (size_t)n);
}

void bridge_replay_frame(const uint8_t *frame, size_t n)
{
    if (n > 0 && n <= 127) post(MSG_REPLAY_FRAME, frame, n);
}

void bridge_on_number_used(uint16_t number)
{
    post(MSG_NUMBER_USED, &number, sizeof number);
}

void bridge_on_tx(bool acked)
{
    post(acked ? MSG_TX_ACK : MSG_TX, NULL, 0);
}

void bridge_on_background_ack(void)
{
    post(MSG_BACKGROUND_ACK, NULL, 0);
}

// MSG_PASSAGE_DIR: the passage id followed by the direction.
void bridge_label_passage(uint32_t passage, flap_dir_t dir)
{
    uint8_t data[sizeof passage + 1];
    memcpy(data, &passage, sizeof passage);
    data[sizeof passage] = (uint8_t)dir;
    post(MSG_PASSAGE_DIR, data, sizeof data);
}

// MSG_ADD_PET: the chip number followed by the name.
void bridge_add_pet(const uint8_t number[FLAP_CHIP_LEN], const char *name)
{
    uint8_t data[FLAP_CHIP_LEN + FLAP_NAME_LEN] = { 0 };
    memcpy(data, number, FLAP_CHIP_LEN);
    strlcpy((char *)data + FLAP_CHIP_LEN, name, FLAP_NAME_LEN);
    post(MSG_ADD_PET, data, sizeof data);
}

// MSG_SET_LOCATION: the slot followed by the location.
void bridge_set_pet_location(int slot, int location)
{
    const uint8_t data[2] = { (uint8_t)slot, (uint8_t)location };
    post(MSG_SET_LOCATION, data, sizeof data);
}

// MSG_RENAME: the slot followed by the name.
void bridge_rename_pet(int slot, const char *name)
{
    uint8_t data[1 + FLAP_NAME_LEN * 2] = { (uint8_t)slot };
    size_t n = strnlen(name, sizeof data - 1);    // a longer name is refused anyway
    memcpy(data + 1, name, n);
    post(MSG_RENAME, data, 1 + n);
}

void bridge_set_curfew_times(uint16_t lock_min, uint16_t unlock_min, bool write)
{
    const uint16_t times[3] = { lock_min, unlock_min, write };
    post(MSG_CURFEW_TIMES, times, sizeof times);
}

void bridge_set_curfew_window(int n, const char *text)
{
    uint8_t data[sizeof(((msg_t *)0)->data)];
    data[0] = (uint8_t)n;
    size_t len = strnlen(text, sizeof data - 2);
    memcpy(data + 1, text, len);
    post(MSG_CURFEW_WINDOW, data, 1 + len);
}

void bridge_set_lock(int mode)
{
    const uint8_t m = (uint8_t)mode;
    post(MSG_SET_LOCK, &m, 1);
}

void bridge_set_curfew(bool on)
{
    const uint8_t value = on;
    post(MSG_SET_CURFEW, &value, 1);
}

void bridge_on_connect(void)
{
    post(MSG_CONNECTED, NULL, 0);
}

void bridge_read_chips(void)
{
    post(MSG_READ_CHIPS, NULL, 0);
}

void bridge_assign_key(void)
{
    uint8_t key[16];
    esp_fill_random(key, sizeof key);
    post(MSG_ASSIGN_KEY, key, sizeof key);
}

void bridge_solve_further(void)
{
    post(MSG_SOLVE_FURTHER, NULL, 0);
}

void bridge_remove_chip(int slot)
{
    const uint8_t data = (uint8_t)slot;
    post(MSG_REMOVE_CHIP, &data, 1);
}

void bridge_set_time(int offset_min)
{
    const int16_t data = (int16_t)offset_min;
    post(MSG_SET_TIME, &data, sizeof data);
}

void bridge_request_state(int type)
{
    const uint8_t data = (uint8_t)type;
    post(MSG_REQUEST_STATE, &data, 1);
}

void bridge_request_new_session(void)
{
    post(MSG_NEW_SESSION, NULL, 0);
}

void bridge_note_curfew_write_swept(unsigned delta, const uint8_t *sent, size_t n)
{
    if (n > sizeof ((msg_t *)0)->data - 1) return;
    uint8_t buf[sizeof ((msg_t *)0)->data];
    buf[0] = (uint8_t)delta;
    memcpy(buf + 1, sent, n);
    post(MSG_CURFEW_WRITE_SWEPT, buf, n + 1);
}

int bridge_utc_offset_min(void)
{
    time_t now = time(NULL);
    struct tm g;
    gmtime_r(&now, &g);
    g.tm_isdst = -1;
    return (int)((now - mktime(&g)) / 60);
}

// The entries typed in local time, sent in UTC.
static void encode_curfew_entries(uint8_t data[20], const rec_curfew_entry_t entries[4])
{
    int offset = bridge_utc_offset_min();
    for (int i = 0; i < 4; i++) {
        rec_curfew_entry_t e = entries[i];
        rec_curfew_shift(&e, -offset);
        data[i * 5 + 0] = e.start_hour;
        data[i * 5 + 1] = e.start_min;
        data[i * 5 + 2] = e.end_hour;
        data[i * 5 + 3] = e.end_min;
        data[i * 5 + 4] = e.on;
    }
}

static void decode_curfew_entries(rec_curfew_entry_t entries[4], const uint8_t data[20])
{
    for (int i = 0; i < 4; i++) {
        entries[i].start_hour = data[i * 5 + 0];
        entries[i].start_min = data[i * 5 + 1];
        entries[i].end_hour = data[i * 5 + 2];
        entries[i].end_min = data[i * 5 + 3];
        entries[i].on = data[i * 5 + 4] != 0;
    }
}

static void post_curfew_entries(msg_type_t type, const rec_curfew_entry_t entries[4])
{
    uint8_t data[20];
    encode_curfew_entries(data, entries);
    post(type, data, sizeof data);
}

void bridge_write_curfew_memory(const rec_curfew_entry_t entries[4])
{
    post_curfew_entries(MSG_WRITE_CURFEW_MEMORY, entries);
}

void bridge_set_pet_access(int slot, int access)
{
    const uint8_t data[2] = { (uint8_t)slot, (uint8_t)access };
    post(MSG_SET_ACCESS, data, sizeof data);
}

static bool topic_is(const char *topic, int len, const char *prefix, const char *suffix)
{
    char want[TOPIC_LEN];
    int n = snprintf(want, sizeof want, "%s/%s", prefix, suffix);
    return n == len && !memcmp(topic, want, len);
}

static void on_mqtt_data(const esp_mqtt_event_handle_t e)
{
    if (e->current_data_offset != 0 || e->data_len != e->total_data_len || !e->topic_len) return;
    char payload[64];
    const char *d = e->data;
    int n = e->data_len;
    while (n && (*d == ' ' || *d == '\n' || *d == '\r')) { d++; n--; }
    while (n && (d[n - 1] == ' ' || d[n - 1] == '\n' || d[n - 1] == '\r')) n--;
    if (n >= (int)sizeof payload) return;
    memcpy(payload, d, n);
    payload[n] = '\0';

    if (topic_is(e->topic, e->topic_len, g_cfg.disc_prefix, "status")) {
        if (!strcmp(payload, "online")) post(MSG_REPUBLISH, NULL, 0);
        return;
    }
    // never act on a retained command: it could change the lock long after it was sent
    if (e->retain) return;
    if (topic_is(e->topic, e->topic_len, g_cfg.mqtt_prefix, "lock_mode/set")) {
        ESP_LOGI(TAG, "MQTT lock_mode/set -> %s", payload);
        int mode = flap_lock_from_name(payload);
        if (mode >= 0) bridge_set_lock(mode);
        return;
    }
    if (topic_is(e->topic, e->topic_len, g_cfg.mqtt_prefix, "time/set")) {
        ESP_LOGI(TAG, "MQTT time/set -> %s", payload);
        if (!strcmp(payload, "PRESS")) bridge_set_time(0);
        return;
    }
    if (topic_is(e->topic, e->topic_len, g_cfg.mqtt_prefix, "chips/read")) {
        ESP_LOGI(TAG, "MQTT chips/read -> %s", payload);
        if (!strcmp(payload, "PRESS")) bridge_read_chips();
        return;
    }
    // <prefix>/curfew/window/<n>/set
    char window_head[TOPIC_LEN];
    int w = snprintf(window_head, sizeof window_head, "%s/curfew/window/", g_cfg.mqtt_prefix);
    if (e->topic_len == w + 5 && !memcmp(e->topic, window_head, w) && !memcmp(e->topic + w + 1, "/set", 4)) {
        int n = e->topic[w] - '1';
        ESP_LOGI(TAG, "MQTT curfew/window/%d/set -> %s", n + 1, payload);
        if (n >= 0 && n <= FLAP_CURFEW_EXTRA) bridge_set_curfew_window(n, payload);
        return;
    }
    // <prefix>/pet/<slot>/name/set, .../location/set and .../access/set
    char head[TOPIC_LEN];
    int h = snprintf(head, sizeof head, "%s/pet/", g_cfg.mqtt_prefix);
    if (e->topic_len <= h + 1 || memcmp(e->topic, head, h) != 0) return;
    int slot = e->topic[h] - '0';
    if (slot < 1 || slot > FLAP_MAX_PETS) return;
    const char *rest = e->topic + h + 1;
    int rest_len = e->topic_len - h - 1;
    if (rest_len == 9 && !memcmp(rest, "/name/set", 9)) {
        bridge_rename_pet(slot, payload);
    } else if (rest_len == 13 && !memcmp(rest, "/location/set", 13)) {
        ESP_LOGI(TAG, "MQTT pet/%d/location/set -> %s", slot, payload);
        int location = flap_location_from_name(payload);
        if (location >= 0) bridge_set_pet_location(slot, location);
    } else if (rest_len == 11 && !memcmp(rest, "/access/set", 11)) {
        ESP_LOGI(TAG, "MQTT pet/%d/access/set -> %s", slot, payload);
        int access = flap_access_from_name(payload);
        if (access >= 0) bridge_set_pet_access(slot, access);
    }
}

static void mqtt_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    esp_mqtt_event_handle_t e = data;
    char topic[TOPIC_LEN];
    switch ((esp_mqtt_event_id_t)id) {
    case MQTT_EVENT_CONNECTED:
        ESP_LOGI(TAG, "MQTT connected to %s:%u", g_cfg.mqtt_host, g_cfg.mqtt_port);
        s_connected = true;
        snprintf(topic, sizeof topic, "%s/status", g_cfg.mqtt_prefix);
        esp_mqtt_client_publish(e->client, topic, "online", 0, 1, true);
        snprintf(topic, sizeof topic, "%s/lock_mode/set", g_cfg.mqtt_prefix);
        esp_mqtt_client_subscribe(e->client, topic, 1);
        snprintf(topic, sizeof topic, "%s/time/set", g_cfg.mqtt_prefix);
        esp_mqtt_client_subscribe(e->client, topic, 1);
        snprintf(topic, sizeof topic, "%s/chips/read", g_cfg.mqtt_prefix);
        esp_mqtt_client_subscribe(e->client, topic, 1);
        snprintf(topic, sizeof topic, "%s/curfew/window/+/set", g_cfg.mqtt_prefix);
        esp_mqtt_client_subscribe(e->client, topic, 1);
        snprintf(topic, sizeof topic, "%s/pet/+/name/set", g_cfg.mqtt_prefix);
        esp_mqtt_client_subscribe(e->client, topic, 1);
        snprintf(topic, sizeof topic, "%s/pet/+/location/set", g_cfg.mqtt_prefix);
        esp_mqtt_client_subscribe(e->client, topic, 1);
        snprintf(topic, sizeof topic, "%s/pet/+/access/set", g_cfg.mqtt_prefix);
        esp_mqtt_client_subscribe(e->client, topic, 1);
        snprintf(topic, sizeof topic, "%s/status", g_cfg.disc_prefix);
        esp_mqtt_client_subscribe(e->client, topic, 1);
        post(MSG_REPUBLISH, NULL, 0);
        break;
    case MQTT_EVENT_DISCONNECTED:
        if (s_connected) ESP_LOGW(TAG, "MQTT disconnected");
        s_connected = false;
        break;
    case MQTT_EVENT_DATA:
        on_mqtt_data(e);
        break;
    default:
        break;
    }
}

static void mqtt_start(void)
{
    if (!g_cfg.mqtt_host[0]) {
        ESP_LOGW(TAG, "MQTT server not configured: set it on the /config web page");
        return;
    }
    static char client_id[32], will_topic[64];
    snprintf(client_id, sizeof client_id, "unsure-hub-%02x%02x%02x",
             g_cfg.hub_mac[5], g_cfg.hub_mac[6], g_cfg.hub_mac[7]);
    snprintf(will_topic, sizeof will_topic, "%s/status", g_cfg.mqtt_prefix);
    esp_mqtt_client_config_t cfg = {
        .broker.address = { .hostname = g_cfg.mqtt_host, .port = g_cfg.mqtt_port,
                            .transport = MQTT_TRANSPORT_OVER_TCP },
        .credentials = {
            .client_id = client_id,
            .username = g_cfg.mqtt_user[0] ? g_cfg.mqtt_user : NULL,
            .authentication.password = g_cfg.mqtt_user[0] ? g_cfg.mqtt_pass : NULL,
        },
        .session = {
            .keepalive = 60,
            .last_will = { .topic = will_topic, .msg = "offline", .qos = 1, .retain = true },
        },
        .network.reconnect_timeout_ms = 10000,
        .buffer.size = 2048,
        .task.stack_size = 6144,
    };
    s_mqtt = esp_mqtt_client_init(&cfg);
    if (!s_mqtt) {
        ESP_LOGE(TAG, "MQTT client init failed");
        return;
    }
    esp_mqtt_client_register_event(s_mqtt, MQTT_EVENT_ANY, mqtt_event, NULL);
    esp_mqtt_client_start(s_mqtt);
}

// ---- task ----

static void bridge_task(void *arg)
{
    int64_t last_push = 0;
    bool had_time = false;
    msg_t m;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    flap_sync_key(&s_flap);     // a verified key survives reboots
    xSemaphoreGive(s_lock);
    for (;;) {
        bool got = xQueueReceive(s_queue, &m, pdMS_TO_TICKS(500)) == pdTRUE;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        if (got) {
            switch ((msg_type_t)m.type) {
            case MSG_FRAME:
                flap_handle_frame(&s_flap, m.data, m.len, flap_now(), now_ms());
                break;
            case MSG_HUB_FRAME:
                flap_hear_command(&s_flap, m.data, m.len, flap_now());
                break;
            case MSG_SESSION_OPEN:
                flap_note_session_open(&s_flap, m.data, m.len);
                break;
            case MSG_REPLAY_FRAME:
                flap_replay_frame(&s_flap, m.data, m.len);
                break;
            case MSG_NUMBER_USED: {
                uint16_t number;
                memcpy(&number, m.data, sizeof number);
                flap_record_number_used(&s_flap, number);
                break;
            }
            case MSG_SET_ACCESS:
                if (hub_listening()) {
                    flap_refuse_access(&s_flap, m.data[0], m.data[1], "the hub is in listening mode");
                } else {
                    flap_request_access(&s_flap, m.data[0], m.data[1], now_ms());
                }
                break;
            case MSG_TX:
            case MSG_TX_ACK:
                flap_command_progress(&s_flap, m.type == MSG_TX_ACK);
                break;
            case MSG_BACKGROUND_ACK:
                flap_background_acked(&s_flap);
                break;
            case MSG_REPUBLISH:
                s_push = 0;    // the entities first, then the states
                break;
            case MSG_CONNECTED:
                flap_connected(&s_flap, now_ms());
                break;
            case MSG_READ_CHIPS:
                flap_read_chips(&s_flap, now_ms());
                break;
            case MSG_ASSIGN_KEY:
                if (m.len == 16) flap_assign_key(&s_flap, m.data, now_ms());
                break;
            case MSG_NEW_SESSION:
                hub_queue_new_session();
                break;
            case MSG_CURFEW_WRITE_SWEPT:
                if (m.len >= 1) flap_note_curfew_write_swept(&s_flap, m.data[0], m.data + 1, m.len - 1);
                break;
            case MSG_SOLVE_FURTHER: {
                capture_frame_t frames[CAPTURE_FRAMES];
                bool armed;
                int n = hub_capture(frames, CAPTURE_FRAMES, &armed);
                flap_solve_further(&s_flap, frames, n);
                push_all();
                break;
            }
            case MSG_REMOVE_CHIP:
                if (hub_listening()) {
                    flap_refuse_removal(&s_flap, m.data[0], "the hub is in listening mode");
                } else {
                    flap_request_removal(&s_flap, m.data[0], now_ms());
                }
                break;
            case MSG_SET_TIME:
                if (hub_listening()) flap_refuse_time(&s_flap, "the hub is in listening mode");
                else {
                    int16_t offset = 0;
                    if (m.len >= sizeof offset) memcpy(&offset, m.data, sizeof offset);
                    flap_set_time(&s_flap, now_ms(), offset);
                }
                break;
            case MSG_REQUEST_STATE:
                // REC_CURFEW is "Read the curfew from the flap": tracked (flap_read_curfew) for
                // its own status on the dashboard; any other type is the debug page's own probe
                if (m.data[0] == REC_CURFEW) flap_read_curfew(&s_flap, now_ms());
                else flap_request_state(&s_flap, m.data[0], now_ms());
                break;
            case MSG_WRITE_CURFEW_MEMORY: {
                rec_curfew_entry_t entries[4];
                decode_curfew_entries(entries, m.data);
                // the longest command of the hub, worth a fresh capture window of its own:
                // ordinary traffic (an online check-in's short txcmd/data pair) fills the
                // 16 slots fast otherwise, with little chance of still holding this one by
                // the time its own answering report and our ack of it come around
                hub_capture_arm();
                flap_write_curfew_memory(&s_flap, entries, now_ms());
                break;
            }
            case MSG_SET_CURFEW:
                if (hub_listening()) {
                    flap_refuse_lock(&s_flap, m.data[0] ? FLAP_LOCK_CURFEW : FLAP_LOCK_UNLOCKED,
                                     "the hub is in listening mode");
                } else {
                    flap_request_curfew(&s_flap, m.data[0], now_ms());
                }
                break;
            case MSG_CURFEW_TIMES: {
                uint16_t times[3];
                memcpy(times, m.data, sizeof times);
                flap_set_curfew_times(&s_flap, times[0], times[1]);
                if (times[2]) flap_write_curfew(&s_flap, now_ms());
                break;
            }
            case MSG_CURFEW_WINDOW: {
                char text[sizeof m.data + 1];
                memcpy(text, m.data + 1, m.len - 1);
                text[m.len - 1] = '\0';
                if (flap_set_curfew_window(&s_flap, m.data[0], text) && m.data[0] == 0 && !hub_listening())
                    flap_write_curfew(&s_flap, now_ms());
                break;
            }
            case MSG_SET_LOCK:
                if (hub_listening()) flap_refuse_lock(&s_flap, m.data[0], "the hub is in listening mode");
                else flap_request_lock(&s_flap, m.data[0], now_ms());
                break;
            case MSG_RENAME: {
                char name[sizeof m.data];
                memcpy(name, m.data + 1, m.len - 1);
                name[m.len - 1] = '\0';
                rename_pet(m.data[0], name);
                break;
            }
            case MSG_SET_LOCATION:
                if (!flap_set_pet_location(&s_flap, m.data[0], m.data[1], flap_now()))
                    ESP_LOGW(TAG, "location refused: unknown pet %d", m.data[0]);
                break;
            case MSG_ADD_PET: {
                int slot = flap_add_pet(&s_flap, m.data, (const char *)m.data + FLAP_CHIP_LEN);
                if (!slot) {
                    ESP_LOGW(TAG, "new pet refused: invalid name or no free slot");
                    break;
                }
                announce_pet(slot);
                push_pet(slot);
                push_last_event();
                break;
            }
            case MSG_PASSAGE_DIR: {
                uint32_t passage;
                memcpy(&passage, m.data, sizeof passage);
                flap_label_passage(&s_flap, passage, (flap_dir_t)m.data[sizeof passage]);
                break;
            }
            }
        }
        flap_time_t t = flap_now();
        flap_tick(&s_flap, t, now_ms());
        // the access lists of the pets follow the key of the session
        if (flap_command_key_ready(&s_flap) != s_key_ready) {
            s_key_ready = !s_key_ready;
            push_all();
        }
        // a coherent command key means a session worth capturing from: rearm on its own if the
        // capture stopped (full) meanwhile, so nothing manual is needed -- whether listening or
        // actively driving the flap ourselves, a command we send and the report that follows
        // teach rec_solve_further the same way a passively overheard one would (flap_solve_further)
        if (s_key_ready && !hub_capture_armed()) hub_capture_arm();
        int64_t us = esp_timer_get_time();
        bool time_ok = t.valid;
        if ((time_ok && !had_time) || us - last_push >= REPUBLISH_US) {
            last_push = us;
            had_time = time_ok;
            push_all();
        }
        // a few steps of the republish per tick, as the outbox empties
        for (int i = 0; i < 4 && s_push < PUSH_DONE; i++) {
            if (!s_connected) { s_push = PUSH_DONE; break; }    // the next connection starts it over
            if (esp_mqtt_client_get_outbox_size(s_mqtt) > OUTBOX_MAX) break;
            s_push = push_step(s_push);
        }
        save_settings();
        save_state();
        xSemaphoreGive(s_lock);
    }
}

void bridge_start(void)
{
    setenv("TZ", g_cfg.tz, 1);
    tzset();
    esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG(g_cfg.ntp);
    ESP_ERROR_CHECK(esp_netif_sntp_init(&sntp));

    static flap_cfg_t cfg;
    cfg.toggle_on_in = g_cfg.toggle_on_in;
    cfg.home_country = flap_country_number(g_cfg.country);
    if (!flap_parse_pets(g_cfg.pets, cfg.pets)) ESP_LOGW(TAG, "invalid pet list '%s'", g_cfg.pets);
    if (!flap_parse_chips(g_cfg.chips, &cfg)) ESP_LOGW(TAG, "invalid chip list '%s'", g_cfg.chips);
    uint16_t minutes;
    cfg.fallback_lock_min = flap_parse_hhmm(g_cfg.cf_lock, &minutes) ? minutes : 18 * 60 + 30;
    cfg.fallback_unlock_min = flap_parse_hhmm(g_cfg.cf_unlock, &minutes) ? minutes : 6 * 60;
    if (!flap_parse_curfew_extra(g_cfg.cf_more, &cfg)) ESP_LOGW(TAG, "invalid curfew windows '%s'", g_cfg.cf_more);

    static const flap_ops_t ops = {
        .publish = op_publish,
        .send_lock = op_send_lock,
        .set_key = op_set_key,
        .command_failed = op_command_failed,
        .write_register = op_write_register,
        .revoke_key = op_revoke_key,
        .send_record = op_send_record,
        .sync_key = op_sync_key,
        .log = op_log,
    };
    static flap_state_t saved;
    bool have = load_state(&saved);
    s_lock = xSemaphoreCreateMutex();
    flap_init(&s_flap, &cfg, &ops, have ? &saved : NULL);
    s_saved = s_flap.st;

    s_queue = xQueueCreate(24, sizeof(msg_t));
    ESP_ERROR_CHECK(s_lock && s_queue ? ESP_OK : ESP_ERR_NO_MEM);
    xTaskCreate(bridge_task, "bridge", 8192, NULL, 4, NULL);
    mqtt_start();
}

void bridge_get_status(bridge_status_t *out)
{
    memset(out, 0, sizeof *out);
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    out->flap = s_flap;
    xSemaphoreGive(s_lock);
    out->mqtt_connected = s_connected;
    struct tm tm;
    out->time_valid = local_now(&tm);
    if (out->time_valid) strftime(out->time, sizeof out->time, "%Y-%m-%d %H:%M:%S", &tm);
}
