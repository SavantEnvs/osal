/*
 * File and directory API on virtual paths (src/os/shared/src/osapi-file.c, osapi-dir.c,
 * src/os/portable/os-impl-posix-{files,dirs,io}.c): OS_OpenCreate, OS_read/OS_write/
 * OS_lseek/OS_close, OS_FDGetInfo, OS_stat, OS_chmod, OS_rename, OS_cp, OS_mv, OS_remove,
 * OS_mkdir/OS_rmdir, OS_DirectoryOpen/Read/Rewind/Close, OS_FileOpenCheck,
 * OS_CloseFileByName. Input: repeated [op][args...]; a path arg is [flag][string], and
 * flag bit 0 prefixes the string with "/vt/" so most paths resolve.
 * Setup (once): a private mkdtemp() dir mapped to "/vt". OS_TranslatePath rejects "..",
 * so every access stays inside it. Per input: all files/dirs are closed and the private
 * dir is emptied.
 */
#define _XOPEN_SOURCE 700
#include <ftw.h>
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

static int rm_cb(const char *p, const struct stat *sb, int flag, struct FTW *ftw)
{
    (void)sb;
    (void)flag;
    if (ftw->level > 0)
        remove(p);
    return 0;
}

static char *fz_path(fz_t *f)
{
    uint8_t flag = fz_u8(f);
    char   *s    = fz_str(f);
    if (flag & 1)
    {
        size_t l = strlen(s);
        char  *t = malloc(l + 5);
        if (t == NULL)
            abort();
        memcpy(t, "/vt/", 4);
        memcpy(t + 4, s, l + 1);
        free(s);
        s = t;
    }
    return s;
}

#define NSLOT 4

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_t      f = {data, size};
    osal_id_t fds[NSLOT], dirs[NSLOT];
    int       i, ops = 0;

    for (i = 0; i < NSLOT; i++)
        fds[i] = dirs[i] = OS_OBJECT_ID_UNDEFINED;

    while (f.n && ops++ < 32)
    {
        uint8_t op = fz_u8(&f);
        switch (op % 16)
        {
            case 0:
            {
                char *p = fz_path(&f);
                int32 flags = fz_u8(&f) & (OS_FILE_FLAG_CREATE | OS_FILE_FLAG_TRUNCATE);
                int32 mode  = fz_u8(&f) % 3;
                OS_OpenCreate(&fds[(op >> 4) % NSLOT], p, flags, mode);
                free(p);
                break;
            }
            case 1:
            {
                size_t len = fz_u8(&f);
                if (len > f.n)
                    len = f.n;
                OS_write(fds[(op >> 4) % NSLOT], f.p, len);
                f.p += len;
                f.n -= len;
                break;
            }
            case 2:
            {
                size_t len = fz_u8(&f);
                char  *buf = malloc(len ? len : 1);
                OS_read(fds[(op >> 4) % NSLOT], buf, len);
                free(buf);
                break;
            }
            case 3:
            {
                int32 off = (int8_t)fz_u8(&f);
                OS_lseek(fds[(op >> 4) % NSLOT], off, fz_u8(&f) % 4);
                break;
            }
            case 4:
                OS_close(fds[(op >> 4) % NSLOT]);
                break;
            case 5:
            {
                OS_file_prop_t pr;
                OS_FDGetInfo(fds[(op >> 4) % NSLOT], &pr);
                break;
            }
            case 6:
            {
                char      *p = fz_path(&f);
                os_fstat_t st;
                OS_stat(p, &st);
                free(p);
                break;
            }
            case 7:
            {
                char *p = fz_path(&f);
                OS_chmod(p, fz_u8(&f) % 4);
                free(p);
                break;
            }
            case 8:
            case 9:
            case 10:
            {
                char *a = fz_path(&f), *b = fz_path(&f);
                if (op % 16 == 8)
                    OS_rename(a, b);
                else if (op % 16 == 9)
                    OS_cp(a, b);
                else
                    OS_mv(a, b);
                free(a);
                free(b);
                break;
            }
            case 11:
            {
                char *p = fz_path(&f);
                if (op & 0x10)
                    OS_remove(p);
                else
                    OS_rmdir(p);
                free(p);
                break;
            }
            case 12:
            {
                char *p = fz_path(&f);
                OS_mkdir(p, 0);
                free(p);
                break;
            }
            case 13:
            {
                char *p = fz_path(&f);
                OS_DirectoryOpen(&dirs[(op >> 4) % NSLOT], p);
                free(p);
                break;
            }
            case 14:
            {
                os_dirent_t de;
                osal_id_t   d = dirs[(op >> 4) % NSLOT];
                if (op & 0x40)
                    OS_DirectoryRewind(d);
                else if (op & 0x80)
                    OS_DirectoryClose(d);
                else
                    OS_DirectoryRead(d, &de);
                break;
            }
            default:
            {
                char *p = fz_path(&f);
                if (op & 0x10)
                    OS_FileOpenCheck(p);
                else
                    OS_CloseFileByName(p);
                free(p);
                break;
            }
        }
    }

    OS_CloseAllFiles();
    osal_fuzz_cleanup();
    nftw(fixed_dir, rm_cb, 16, FTW_DEPTH | FTW_PHYS);
    return 0;
}
