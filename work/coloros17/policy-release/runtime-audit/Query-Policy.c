#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/services.h>
#include <sepol/policydb/sidtab.h>

static void query_types(const policydb_t *policy, const char *id,
                        const char *symbol, const char *concrete)
{
    const type_datum_t *left = hashtab_search(policy->p_types.table, symbol);
    const type_datum_t *right = hashtab_search(policy->p_types.table, concrete);
    if (!left || !right) {
        printf("%s\tunrepresented\n", id);
        return;
    }
    const ebitmap_t *attributes = &policy->type_attr_map[right->s.value - 1];
    printf("%s\t%s\n", id, ebitmap_get_bit(attributes, left->s.value - 1) ? "match" : "no-match");
}

static void query_contexts(const char *mode, const char *id, const char *source,
                           const char *target, const char *class_name, const char *permission)
{
    sepol_security_id_t source_sid, target_sid;
    sepol_security_class_t class_id;
    if (sepol_context_to_sid(source, strlen(source) + 1, &source_sid) < 0 ||
        sepol_context_to_sid(target, strlen(target) + 1, &target_sid) < 0) {
        printf("%s\tinvalid-context\n", id);
        return;
    }
    if (sepol_string_to_security_class(class_name, &class_id) < 0) {
        printf("%s\tinvalid-class\n", id);
        return;
    }
    if (strcmp(mode, "transition") == 0) {
        sepol_security_id_t transition_sid;
        sepol_security_context_t context = NULL;
        size_t length;
        if (sepol_transition_sid(source_sid, target_sid, class_id, &transition_sid) < 0 ||
            sepol_sid_to_context(transition_sid, &context, &length) < 0) {
            printf("%s\ttransition-error\n", id);
        } else {
            printf("%s\ttransition\t%s\n", id, context);
        }
        free(context);
        return;
    }
    sepol_access_vector_t request;
    if (sepol_string_to_av_perm(class_id, permission, &request) < 0) {
        printf("%s\tinvalid-permission\n", id);
        return;
    }
    struct sepol_av_decision result;
    unsigned int reason;
    if (sepol_compute_av_reason(source_sid, target_sid, class_id, request, &result, &reason) < 0) {
        printf("%s\tquery-error\n", id);
    } else {
        printf("%s\t%s\t%u\n", id, (result.allowed & request) == request ? "allowed" : "denied", reason);
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s VALID_BINARY_POLICY < QUERIES\n", argv[0]);
        return EXIT_FAILURE;
    }
    FILE *stream = fopen(argv[1], "rb");
    if (!stream) {
        perror(argv[1]);
        return EXIT_FAILURE;
    }
    policydb_t policy;
    if (policydb_init(&policy) < 0) {
        fclose(stream);
        return EXIT_FAILURE;
    }
    struct policy_file policy_file;
    policy_file_init(&policy_file);
    policy_file.type = PF_USE_STDIO;
    policy_file.fp = stream;
    int loaded = policydb_read(&policy, &policy_file, 0);
    fclose(stream);
    sidtab_t sidtab;
    if (loaded < 0 || policydb_load_isids(&policy, &sidtab) < 0) {
        policydb_destroy(&policy);
        return EXIT_FAILURE;
    }
    sepol_set_policydb(&policy);
    sepol_set_sidtab(&sidtab);

    int status = EXIT_SUCCESS;
    char *line = NULL;
    size_t capacity = 0;
    while (getline(&line, &capacity, stdin) >= 0) {
        char *save = NULL;
        char *mode = strtok_r(line, "\t\r\n", &save);
        char *id = strtok_r(NULL, "\t\r\n", &save);
        char *source = strtok_r(NULL, "\t\r\n", &save);
        char *target = strtok_r(NULL, "\t\r\n", &save);
        char *class_name = strtok_r(NULL, "\t\r\n", &save);
        char *permission = strtok_r(NULL, "\t\r\n", &save);
        if (mode && id && source && target && strcmp(mode, "match") == 0) {
            query_types(&policy, id, source, target);
        } else if (mode && id && source && target && class_name &&
                   (strcmp(mode, "transition") == 0 || (permission && strcmp(mode, "permit") == 0))) {
            query_contexts(mode, id, source, target, class_name, permission);
        } else {
            fputs("Malformed policy query\n", stderr);
            status = EXIT_FAILURE;
            break;
        }
    }
    free(line);
    sepol_sidtab_destroy(&sidtab);
    policydb_destroy(&policy);
    return ferror(stdin) || ferror(stdout) ? EXIT_FAILURE : status;
}
