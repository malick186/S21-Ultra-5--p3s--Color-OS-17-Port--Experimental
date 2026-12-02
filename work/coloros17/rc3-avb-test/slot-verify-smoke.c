#include "libavb/libavb.h"

#include <stdio.h>
#include <string.h>

enum { VBMETA_BYTES = 65536 };

struct MockDisk {
  uint8_t vbmeta[VBMETA_BYTES];
  bool unlocked;
  unsigned vbmeta_reads;
  unsigned other_reads;
  unsigned unlock_queries;
  unsigned key_queries;
  unsigned rollback_queries;
  unsigned guid_queries;
};

static AvbIOResult read_partition(AvbOps* ops, const char* name, int64_t offset,
                                 size_t count, void* out, size_t* read) {
  struct MockDisk* disk = ops->user_data;
  if (strcmp(name, "vbmeta") != 0) {
    ++disk->other_reads;
    return AVB_IO_RESULT_ERROR_NO_SUCH_PARTITION;
  }
  ++disk->vbmeta_reads;
  if (offset < 0) offset += VBMETA_BYTES;
  if (offset < 0 || offset > VBMETA_BYTES) {
    return AVB_IO_RESULT_ERROR_RANGE_OUTSIDE_PARTITION;
  }
  size_t remaining = VBMETA_BYTES - (size_t)offset;
  *read = count < remaining ? count : remaining;
  memcpy(out, disk->vbmeta + (size_t)offset, *read);
  return AVB_IO_RESULT_OK;
}

static AvbIOResult partition_size(AvbOps* ops, const char* name, uint64_t* size) {
  (void)ops;
  if (strcmp(name, "vbmeta") != 0) return AVB_IO_RESULT_ERROR_NO_SUCH_PARTITION;
  *size = VBMETA_BYTES;
  return AVB_IO_RESULT_OK;
}

static AvbIOResult unlocked_state(AvbOps* ops, bool* unlocked) {
  struct MockDisk* disk = ops->user_data;
  ++disk->unlock_queries;
  *unlocked = disk->unlocked;
  return AVB_IO_RESULT_OK;
}

static AvbIOResult key_trust(AvbOps* ops, const uint8_t* key, size_t key_size,
                             const uint8_t* metadata, size_t metadata_size,
                             bool* trusted) {
  (void)key;
  (void)key_size;
  (void)metadata;
  (void)metadata_size;
  struct MockDisk* disk = ops->user_data;
  ++disk->key_queries;
  *trusted = false;
  return AVB_IO_RESULT_OK;
}

static AvbIOResult rollback_index(AvbOps* ops, size_t location, uint64_t* index) {
  (void)location;
  struct MockDisk* disk = ops->user_data;
  ++disk->rollback_queries;
  *index = 0;
  return AVB_IO_RESULT_OK;
}

static AvbIOResult partition_guid(AvbOps* ops, const char* name, char* guid,
                                  size_t size) {
  (void)name;
  (void)guid;
  (void)size;
  struct MockDisk* disk = ops->user_data;
  ++disk->guid_queries;
  return AVB_IO_RESULT_ERROR_NO_SUCH_PARTITION;
}

static bool run_case(const struct MockDisk* image, bool allow_errors,
                     bool unlocked) {
  struct MockDisk disk = *image;
  disk.unlocked = unlocked;
  AvbOps ops = {
      .user_data = &disk,
      .read_from_partition = read_partition,
      .get_size_of_partition = partition_size,
      .read_is_device_unlocked = unlocked_state,
      .validate_vbmeta_public_key = key_trust,
      .read_rollback_index = rollback_index,
      .get_unique_guid_for_partition = partition_guid,
  };
  const char* loads[] = {NULL};
  AvbSlotVerifyData* data = NULL;
  AvbSlotVerifyResult result = avb_slot_verify(
      &ops, loads, "",
      allow_errors ? AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR
                   : AVB_SLOT_VERIFY_FLAGS_NONE,
      AVB_HASHTREE_ERROR_MODE_RESTART, &data);
  printf("allow_errors=%d mocked_unlocked=%d result=%d/%s data=%d "
         "vbmeta_images=%zu loaded_images=%zu cmdline=%s%s%s "
         "vbmeta_reads=%u other_reads=%u unlock_queries=%u key_queries=%u "
         "rollback_queries=%u guid_queries=%u\n",
         allow_errors, unlocked, result, avb_slot_verify_result_to_string(result),
         data != NULL, data ? data->num_vbmeta_images : 0,
         data ? data->num_loaded_partitions : 0, data ? "\"" : "",
         data ? data->cmdline : "<none>", data ? "\"" : "",
         disk.vbmeta_reads, disk.other_reads, disk.unlock_queries,
         disk.key_queries, disk.rollback_queries, disk.guid_queries);
  bool expected = result == AVB_SLOT_VERIFY_RESULT_ERROR_VERIFICATION &&
                  (allow_errors ? data && data->num_vbmeta_images == 1 &&
                                      data->num_loaded_partitions == 0 &&
                                      data->cmdline && data->cmdline[0] == '\0'
                                : data == NULL) &&
                  disk.unlock_queries == 0 && disk.key_queries == 0;
  if (data) avb_slot_verify_data_free(data);
  return expected;
}

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  FILE* source = fopen(argv[1], "rb");
  if (source == NULL) { perror(argv[1]); return 2; }
  struct MockDisk image = {0};
  size_t num_read = fread(image.vbmeta, 1, sizeof(image.vbmeta), source);
  bool exact = num_read == sizeof(image.vbmeta) && fgetc(source) == EOF &&
               !ferror(source);
  fclose(source);
  if (!exact) return 2;
  AvbVBMetaImageHeader header;
  avb_vbmeta_image_header_to_host_byte_order(
      (const AvbVBMetaImageHeader*)image.vbmeta, &header);
  printf("image_bytes=%zu algorithm=%u flags=%u descriptors=%llu\n",
         num_read, header.algorithm_type, header.flags,
         (unsigned long long)header.descriptors_size);
  if (header.algorithm_type != AVB_ALGORITHM_TYPE_NONE ||
      header.flags != AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED ||
      header.descriptors_size != 0) return 2;
  bool success = true;
  for (unsigned allow = 0; allow < 2; ++allow) {
    for (unsigned unlocked = 0; unlocked < 2; ++unlocked) {
      if (!run_case(&image, allow, unlocked)) success = false;
    }
  }
  return success ? 0 : 1;
}
