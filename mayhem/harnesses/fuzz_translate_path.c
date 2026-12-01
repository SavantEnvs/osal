/*
 * Virtual -> local path translation (src/os/shared/src/osapi-filesys.c):
 * OS_TranslatePath, OS_TranslatePathWithSize, OS_FS_GetPhysDriveName,
 * OS_FileSysStatVolume, OS_chkfs, OS_FileOpenCheck on a fuzzed virtual path.
 * Input: [u8 size][path string].
 * Setup (once, read-only afterwards): a private mkdtemp() dir mapped to "/vt".
 */
#include "osal_fuzz_common.h"

static char fixed_dir[256];

static void osal_fuzz_setup(void)
{
    osal_id_t   id;
    const char *tmp = getenv("TMPDIR");
    snprintf(fixed_dir, sizeof(fixed_dir), "%s/osalfz-XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
    if (mkdtemp(fixed_dir) == NULL || OS_FileSysAddFixedMap(&id, fixed_dir, "/vt") != OS_SUCCESS)
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_t         f   = {data, size};
    size_t       lsz = fz_u8(&f) % (OS_MAX_LOCAL_PATH_LEN + 8);
    char        *vp  = fz_str(&f);
    char         local[OS_MAX_LOCAL_PATH_LEN];
    char        *sized = malloc(lsz ? lsz : 1);
    char        *phys  = malloc(OS_MAX_LOCAL_PATH_LEN);
    OS_statvfs_t st;

    OS_TranslatePath(vp, local);
    OS_TranslatePathWithSize(vp, sized, lsz);
    OS_FS_GetPhysDriveName(phys, vp);
    OS_FileSysStatVolume(vp, &st);
    OS_FileOpenCheck(vp);

    free(phys);
    free(sized);
    free(vp);
    return 0;
}
