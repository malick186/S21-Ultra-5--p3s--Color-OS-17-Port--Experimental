#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/context.h>
#include <sepol/debug.h>
#include <sepol/handle.h>
#include <sepol/policydb.h>

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s POLICY < CONTEXTS\n", argv[0]);
        return EXIT_FAILURE;
    }

    FILE *input = fopen(argv[1], "rb");
    if (!input) {
        perror(argv[1]);
        return EXIT_FAILURE;
    }

    int result = EXIT_FAILURE;
    sepol_handle_t *handle = sepol_handle_create();
    sepol_policy_file_t *file = NULL;
    sepol_policydb_t *policy = NULL;
    if (!handle || sepol_policy_file_create(&file) < 0 || sepol_policydb_create(&policy) < 0)
        goto cleanup;
    sepol_policy_file_set_handle(file, handle);
    sepol_policy_file_set_fp(file, input);
    if (sepol_policydb_read(policy, file) < 0)
        goto cleanup;

    sepol_msg_set_callback(handle, NULL, NULL);
    char *line = NULL;
    size_t capacity = 0;
    while (getline(&line, &capacity, stdin) >= 0) {
        line[strcspn(line, "\r\n")] = '\0';
        sepol_context_t *context = NULL;
        int valid = sepol_context_from_string(handle, line, &context) == 0
            && context && sepol_context_check(handle, policy, context) == 0;
        printf("%d\t%s\n", valid, line);
        sepol_context_free(context);
    }
    free(line);
    if (!ferror(stdin) && !ferror(stdout))
        result = EXIT_SUCCESS;

cleanup:
    sepol_policydb_free(policy);
    sepol_policy_file_free(file);
    if (handle)
        sepol_handle_destroy(handle);
    fclose(input);
    return result;
}
