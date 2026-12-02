#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/services.h>

static int grant(policydb_t *policy, const char *source, const char *target,
                 const char *class_name, const char *permissions)
{
    avtab_key_t key = { .specified = AVTAB_ALLOWED };
    avtab_datum_t datum = { 0 };
    const type_datum_t *src = hashtab_search(policy->p_types.table, source);
    const type_datum_t *dst = hashtab_search(policy->p_types.table, target);
    if (!src || !dst || sepol_string_to_security_class(class_name, &key.target_class) < 0)
        return -1;
    key.source_type = src->s.value;
    key.target_type = dst->s.value;

    char *buffer = strdup(permissions), *saved = NULL;
    if (!buffer)
        return -1;
    for (char *name = strtok_r(buffer, " ", &saved); name;
         name = strtok_r(NULL, " ", &saved)) {
        sepol_access_vector_t bit;
        if (sepol_string_to_av_perm(key.target_class, name, &bit) < 0) {
            free(buffer);
            return -1;
        }
        datum.data |= bit;
    }
    free(buffer);
    avtab_datum_t *existing = avtab_search(&policy->te_avtab, &key);
    if (!existing)
        return avtab_insert(&policy->te_avtab, &key, &datum);
    existing->data |= datum.data;
    return 0;
}

int main(int argc, char **argv)
{
    static const char *const permissive[] = {
        "adbd", "fastbootd", "recovery", "init", "logd", "ueventd", "postinstall", "su",
    };
    /* The recovery shell uses su. ADB sync may run in either adbd or su. */
    static const struct { const char *source, *target, *class_name, *permissions; } rules[] = {
        { "su", "pstorefs", "dir", "getattr search open read" },
        { "su", "pstorefs", "file", "getattr open read" },
        { "su", "pstorefs", "filesystem", "getattr" },
        { "adbd", "pstorefs", "dir", "getattr search" },
        { "adbd", "pstorefs", "file", "getattr open read" },
        { "su", "functionfs", "dir", "getattr search" },
        { "su", "functionfs", "file", "getattr open read write ioctl" },
        /* Init labels the inherited authentication socket adbd before the root transition. */
        { "su", "adbd", "unix_stream_socket", "listen accept getopt setopt" },
        { "su", "property_socket", "sock_file", "write" },
        { "su", "init", "unix_stream_socket", "connectto" },
        { "su", "ffs_control_prop", "property_service", "set" },
        { "su", "selinuxfs", "dir", "getattr search" },
        { "su", "selinuxfs", "file", "getattr open read" },
        { "su", "block_device", "dir", "getattr search" },
        { "su", "block_device", "lnk_file", "getattr read" },
        { "su", "block_device", "blk_file", "getattr open read" },
        { "init", "logd_exec", "file", "relabelto" },
        { "init", "watchdogd_exec", "file", "relabelto" },
        { "init", "adbd_exec", "file", "relabelto" },
        { "init", "servicemanager_exec", "file", "relabelto" },
        { "init", "hwservicemanager_exec", "file", "relabelto" },
        { "init", "vndservicemanager_exec", "file", "relabelto" },
        { "init", "system_linker_exec", "file", "relabelto" },
        { "init", "system_linker_config_file", "file", "relabelto" },
        { "init", "system_event_log_tags_file", "file", "relabelto" },
        { "init", "task_profiles_file", "file", "relabelto" },
        { "init", "vendor_task_profiles_file", "file", "relabelto" },
        { "init", "service_contexts_file", "file", "relabelto" },
        { "init", "hwservice_contexts_file", "file", "relabelto" },
        { "init", "vndservice_contexts_file", "file", "relabelto" },
        { "init", "system_lib_file", "file", "relabelto" },
        { "init", "system_lib_file", "dir", "relabelto" },
        { "recovery", "recovery_config_prop", "property_service", "set" },
    };
    if (argc != 2 && argc != 3)
        return EXIT_FAILURE;
    FILE *input = fopen(argv[1], "rb");
    if (!input)
        return EXIT_FAILURE;
    policydb_t policy;
    if (policydb_init(&policy) < 0) {
        fclose(input);
        return EXIT_FAILURE;
    }
    policy_file_t stream;
    policy_file_init(&stream);
    stream.type = PF_USE_STDIO;
    stream.fp = input;
    int loaded = policydb_read(&policy, &stream, 0);
    fclose(input);
    int status = EXIT_FAILURE;
    if (loaded < 0 || policy.policyvers != 30 || policy.policy_type != POLICY_KERN)
        goto done;

    unsigned int count = 0, bit;
    ebitmap_node_t *node;
    ebitmap_for_each_positive_bit(&policy.permissive_map, node, bit) {
        if (argc == 2)
            goto done;
        if (!bit || bit > policy.p_types.nprim)
            goto done;
        const char *name = policy.p_type_val_to_name[bit - 1];
        size_t index;
        for (index = 0; index < sizeof(permissive) / sizeof(*permissive); index++) {
            if (!strcmp(name, permissive[index]))
                break;
        }
        if (index == sizeof(permissive) / sizeof(*permissive))
            goto done;
        puts(name);
        count++;
    }
    if (argc == 2) {
        status = EXIT_SUCCESS;
        goto done;
    }
    if (count != sizeof(permissive) / sizeof(*permissive))
        goto done;
    ebitmap_destroy(&policy.permissive_map);
    ebitmap_init(&policy.permissive_map);
    sepol_set_policydb(&policy);
    for (size_t i = 0; i < sizeof(rules) / sizeof(*rules); i++) {
        if (grant(&policy, rules[i].source, rules[i].target, rules[i].class_name,
                  rules[i].permissions) < 0)
            goto done;
    }

    stream.fp = fopen(argv[2], "wb");
    if (!stream.fp)
        goto done;
    int written = policydb_write(&policy, &stream);
    int closed = fclose(stream.fp);
    if (written == 0 && closed == 0)
        status = EXIT_SUCCESS;
done:
    policydb_destroy(&policy);
    return status;
}
