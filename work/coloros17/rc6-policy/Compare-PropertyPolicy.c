#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb/avtab.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/util.h>

struct relation {
    uint64_t key;
    uint32_t before;
    uint32_t after;
};

struct relations {
    struct relation *rows;
    size_t capacity;
    size_t used;
};

struct totals {
    uint64_t baseline_bits;
    uint64_t candidate_bits;
    uint64_t removed_bits;
    uint64_t new_bits;
};

static void fail(const char *message)
{
    fprintf(stderr, "%s\n", message);
    exit(EXIT_FAILURE);
}

static struct relation *slot(struct relations *table, uint64_t key)
{
    uint64_t mixed = (key ^ (key >> 31)) * UINT64_C(0x9E3779B97F4A7C15);
    size_t index = (mixed ^ (mixed >> 32)) & (table->capacity - 1);
    while (table->rows[index].key && table->rows[index].key != key)
        index = (index + 1) & (table->capacity - 1);
    return &table->rows[index];
}

static void grow(struct relations *table)
{
    size_t old_size = table->capacity;
    struct relation *old_rows = table->rows;
    table->capacity = old_size ? 2 * old_size : 4096;
    if (table->capacity > (UINT64_C(1) << 25))
        fail("Expanded policy exceeds the comparison memory limit");
    table->rows = calloc(table->capacity, sizeof(*table->rows));
    if (!table->rows)
        fail("Cannot allocate expanded policy");
    for (size_t index = 0; index < old_size; ++index)
        if (old_rows[index].key)
            *slot(table, old_rows[index].key) = old_rows[index];
    free(old_rows);
}

static void insert(struct relations *table, uint64_t key, uint32_t bits, int candidate)
{
    if (!bits)
        return;
    if (table->used * 2 >= table->capacity)
        grow(table);
    struct relation *row = slot(table, key);
    if (!row->key) {
        row->key = key;
        ++table->used;
    }
    if (candidate)
        row->after |= bits;
    else
        row->before |= bits;
}

static void read_policy(const char *path, policydb_t *policy)
{
    FILE *input = fopen(path, "rb");
    if (!input)
        fail("Cannot open binary policy for reading");
    if (policydb_init(policy) != 0)
        fail("Cannot initialize binary policy database");
    struct policy_file file;
    policy_file_init(&file);
    file.type = PF_USE_STDIO;
    file.fp = input;
    if (policydb_read(policy, &file, 0) != 0)
        fail("Cannot deserialize input binary policy");
    fclose(input);
    if (policy->te_cond_avtab.nel)
        fail("Conditional AV rules require a separate comparison");
}

static uint16_t *map_concrete_types(const policydb_t *baseline, const policydb_t *query)
{
    uint16_t *mapping = calloc(query->p_types.nprim, sizeof(*mapping));
    if (!mapping)
        fail("Cannot allocate canonical type mapping");
    unsigned int concrete_types = 0;
    for (unsigned int index = 0; index < query->p_types.nprim; ++index) {
        if (query->type_val_to_struct[index]->flavor == TYPE_ATTRIB)
            continue;
        const char *name = query->p_type_val_to_name[index];
        const type_datum_t *datum = hashtab_search(baseline->p_types.table, name);
        if (!datum || datum->flavor == TYPE_ATTRIB || !datum->s.value || datum->s.value > UINT16_MAX)
            fail("Concrete types differ or exceed the comparison limits");
        if (ebitmap_get_bit(&query->permissive_map, index + 1)
             != ebitmap_get_bit(&baseline->permissive_map, datum->s.value))
            fail("Permissive domains differ");
        mapping[index] = (uint16_t)datum->s.value;
        ++concrete_types;
    }
    unsigned int baseline_types = 0;
    for (unsigned int index = 0; index < baseline->p_types.nprim; ++index)
        if (baseline->type_val_to_struct[index]->flavor != TYPE_ATTRIB)
            ++baseline_types;
    if (concrete_types != baseline_types)
        fail("Concrete types differ");
    return mapping;
}

static void verify_classes(policydb_t *baseline, policydb_t *candidate)
{
    if (baseline->p_classes.nprim != candidate->p_classes.nprim)
        fail("Policy object class counts differ");
    for (unsigned int index = 0; index < baseline->p_classes.nprim; ++index) {
        if (strcmp(baseline->p_class_val_to_name[index], candidate->p_class_val_to_name[index]))
            fail("Policy object class identifiers differ");
        for (unsigned int bit = 0; bit < 32; ++bit) {
            char *left = sepol_av_to_string(baseline, (uint16_t)(index + 1), UINT32_C(1) << bit);
            char *right = sepol_av_to_string(candidate, (uint16_t)(index + 1), UINT32_C(1) << bit);
            if (!left || !right || strcmp(left, right))
                fail("Policy object permission identifiers differ");
            free(left);
            free(right);
        }
    }
    if (!ebitmap_cmp(&baseline->policycaps, &candidate->policycaps)
        || baseline->handle_unknown != candidate->handle_unknown
        || baseline->policyvers != candidate->policyvers)
        fail("Policy capabilities or unknown-class behavior differ");
}

static void collect(const policydb_t *policy, const uint16_t *types, struct relations *table,
                    unsigned int first_source, unsigned int past_source, int candidate)
{
    const avtab_t *rules = &policy->te_avtab;
    for (uint32_t slot_index = 0; slot_index < rules->nslot; ++slot_index) {
        for (avtab_ptr_t node = rules->htable[slot_index]; node; node = node->next) {
            int ordinary = (node->key.specified & AVTAB_ALLOWED) != 0;
            int extended = (node->key.specified & AVTAB_XPERMS_ALLOWED) != 0;
            if (!ordinary && !extended)
                continue;
            const ebitmap_t *source = &policy->attr_type_map[node->key.source_type - 1];
            const ebitmap_t *target = &policy->attr_type_map[node->key.target_type - 1];
            ebitmap_node_t *source_node, *target_node;
            unsigned int source_index, target_index;
            ebitmap_for_each_positive_bit(source, source_node, source_index) {
                if (types[source_index] < first_source || types[source_index] >= past_source)
                    continue;
                ebitmap_for_each_positive_bit(target, target_node, target_index) {
                    if (!types[target_index])
                        continue;
                    uint64_t key = ((uint64_t)types[source_index] << 40)
                        | ((uint64_t)types[target_index] << 24)
                        | ((uint64_t)node->key.target_class << 8);
                    if (ordinary) {
                        insert(table, key, node->datum.data, candidate);
                    } else {
                        const avtab_extended_perms_t *perm = node->datum.xperms;
                        /* The eight words are distinguished separately. Reserve the top
                           byte for the extended permission's driver. */
                        key |= (uint64_t)perm->driver << 56;
                        for (unsigned int word = 0; word < 8; ++word)
                            insert(table, key | ((uint64_t)perm->specified << 3) | word,
                                   perm->perms[word], candidate);
                    }
                }
            }
        }
    }
}

static void report(policydb_t *policy, const struct relations *table, struct totals *totals)
{
    for (size_t index = 0; index < table->capacity; ++index) {
        const struct relation *row = &table->rows[index];
        if (!row->key)
            continue;
        uint32_t removed = row->before & ~row->after;
        uint32_t added = row->after & ~row->before;
        totals->baseline_bits += (unsigned int)__builtin_popcount(row->before);
        totals->candidate_bits += (unsigned int)__builtin_popcount(row->after);
        totals->removed_bits += (unsigned int)__builtin_popcount(removed);
        totals->new_bits += (unsigned int)__builtin_popcount(added);
        if (!removed && !added)
            continue;
        unsigned int src = (row->key >> 40) & UINT16_MAX;
        unsigned int tgt = (row->key >> 24) & UINT16_MAX;
        uint16_t cls = (row->key >> 8) & UINT16_MAX;
        unsigned int subtype = row->key & UINT8_MAX;
        unsigned int driver = row->key >> 56;
        const char *source = policy->p_type_val_to_name[src - 1];
        const char *target = policy->p_type_val_to_name[tgt - 1];
        const char *class = policy->p_class_val_to_name[cls - 1];
        if (!subtype) {
            char *removed_names = sepol_av_to_string(policy, cls, removed);
            char *added_names = sepol_av_to_string(policy, cls, added);
            if (!removed_names || !added_names)
                fail("Cannot identify a modified permission");
            printf("AV\t%s\t%s\t%s\t%08" PRIx32 "\t%08" PRIx32 "\t%s\t%s\n",
                   source, target, class, removed, added, removed_names, added_names);
            free(removed_names);
            free(added_names);
        } else {
            printf("XPERM\t%s\t%s\t%s\t%u\t%u\t%u\t%08" PRIx32 "\t%08" PRIx32 "\n",
                   source, target, class, subtype >> 3, driver, subtype & 7, removed, added);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc != 3)
        fail("usage: Compare-ConcretePolicy BEFORE AFTER");
    policydb_t before, after;
    read_policy(argv[1], &before);
    read_policy(argv[2], &after);
    if (!ebitmap_is_empty(&before.permissive_map) || !ebitmap_is_empty(&after.permissive_map))
        fail("Permissive SELinux types were present in the compared policies");
    verify_classes(&before, &after);
    struct totals totals = {0};
    uint16_t *before_types = map_concrete_types(&before, &before);
    uint16_t *after_types = map_concrete_types(&before, &after);
    const unsigned int source_batch = 128;
    for (unsigned int first = 1; first <= before.p_types.nprim; first += source_batch) {
        struct relations data = {0};
        unsigned int last = first + source_batch;
        collect(&before, before_types, &data, first, last, 0);
        collect(&after, after_types, &data, first, last, 1);
        report(&before, &data, &totals);
        free(data.rows);
    }
    printf("SUMMARY\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\n",
           totals.baseline_bits, totals.candidate_bits, totals.removed_bits, totals.new_bits);
    if (fflush(stdout) != 0)
        fail("Cannot publish the semantic changes");
    free(before_types);
    free(after_types);
    policydb_destroy(&before);
    policydb_destroy(&after);
    return totals.new_bits ? EXIT_FAILURE : EXIT_SUCCESS;
}
