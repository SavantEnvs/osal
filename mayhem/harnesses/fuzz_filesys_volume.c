/*
 * Volume table (src/os/shared/src/osapi-filesys.c + posix os-impl-filesys.c):
 * OS_mkfs / OS_initfs / OS_mount / OS_unmount / OS_rmfs / OS_chkfs / OS_GetFsInfo /
 * OS_TranslatePath / OS_FS_GetPhysDriveName driven by an op script.
 * Input: repeated [op byte][args...]; strings are NUL-terminated.
 * Per input, every volume created is unmounted and removed, and every directory
 * the posix impl mkdir'd ("<shm|TMPDIR|/var/tmp|/tmp>/osal:<vol>", where <vol> may
 * hold '/' and "..") is rmdir'd, newest first; any osal:* tree left is removed too.
 */
#define _GNU_SOURCE /* nftw, FTW_DEPTH, FTW_PHYS */
#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <sys/stat.h>
#include "osal_fuzz_common.h"

#define MAXREC 16

static void osal_fuzz_setup(void) {}

/*
 * Exact record of the directories OSAL creates. build.sh links this target with
 * -Wl,--wrap=mkdir, so the posix OS_FileSysMountVolume_Impl's mkdir(system_mountpt)
 * lands here. The volume name is fuzzed and may contain '/' and "..", so the
 * directory can be nested under another osal:* dir or lie outside the temp dir;
 * cleanup rmdirs exactly these paths, newest first (children before parents).
 */
#define MAXDIRS 64
int         __real_mkdir(const char *path, mode_t mode);
static char *made_dirs[MAXDIRS];
static int   nmade;

int __wrap_mkdir(const char *path, mode_t mode)
{
    int rc = __real_mkdir(path, mode);
    if (rc == 0)
    {
        if (nmade < MAXDIRS)
        {
            made_dirs[nmade++] = strdup(path);
        }
        else
        {
            /* more than MAXDIRS creations can't happen (32 ops per input); refuse rather than leak */
            rmdir(path);
            errno = ENOSPC;
            rc    = -1;
        }
    }
    return rc;
}

static int rm_dir_cb(const char *p, const struct stat *sb, int flag, struct FTW *ftw)
{
    (void)sb;
    (void)ftw;
    if (flag == FTW_DP)
        rmdir(p);
    return 0;
}

/* Backstop: remove any osal:* tree left under a volatile-disk base, depth first. */
static void rm_osal_dirs(const char *base)
{
    DIR           *d;
    struct dirent *de;
    char           p[512];
    if (base == NULL || (d = opendir(base)) == NULL)
        return;
    while ((de = readdir(d)) != NULL)
    {
        if (strncmp(de->d_name, "osal:", 5) == 0)
        {
            snprintf(p, sizeof(p), "%s/%s", base, de->d_name);
            nftw(p, rm_dir_cb, 16, FTW_DEPTH | FTW_PHYS);
        }
    }
    closedir(d);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_t       f = {data, size};
    char      *devs[MAXREC], *mps[MAXREC];
    int        ndev = 0, nmp = 0, ops = 0, i;
    char       local[OS_MAX_LOCAL_PATH_LEN];
    os_fsinfo_t info;

    while (f.n && ops++ < 32)
    {
        uint8_t op = fz_u8(&f) % 9;
        switch (op)
        {
            case 0:
            case 1:
            {
                char  *dev = fz_str(&f), *vol = fz_str(&f);
                size_t bs  = fz_u16(&f);
                osal_blockcount_t nb = fz_u16(&f);
                int32 rc = (op == 0) ? OS_mkfs(NULL, dev, vol, bs, nb) : OS_initfs(NULL, dev, vol, bs, nb);
                if (rc == OS_SUCCESS && ndev < MAXREC)
                    devs[ndev++] = dev;
                else
                    free(dev);
                free(vol);
                break;
            }
            case 2:
            {
                char *dev = fz_str(&f), *mp = fz_str(&f);
                if (OS_mount(dev, mp) == OS_SUCCESS && nmp < MAXREC)
                    mps[nmp++] = mp;
                else
                    free(mp);
                free(dev);
                break;
            }
            case 3:
            {
                char *mp = fz_str(&f);
                OS_unmount(mp);
                free(mp);
                break;
            }
            case 4:
            {
                char *dev = fz_str(&f);
                OS_rmfs(dev);
                free(dev);
                break;
            }
            case 5:
            {
                char *n = fz_str(&f);
                OS_chkfs(n, fz_u8(&f) & 1);
                free(n);
                break;
            }
            case 6:
                OS_GetFsInfo(&info);
                break;
            case 7:
            {
                char *vp = fz_str(&f);
                OS_TranslatePath(vp, local);
                free(vp);
                break;
            }
            default:
            {
                char *mp   = fz_str(&f);
                char *phys = malloc(OS_MAX_LOCAL_PATH_LEN);
                OS_FS_GetPhysDriveName(phys, mp);
                free(phys);
                free(mp);
                break;
            }
        }
    }

    for (i = 0; i < nmp; i++)
    {
        OS_unmount(mps[i]);
        free(mps[i]);
    }
    for (i = 0; i < ndev; i++)
    {
        OS_rmfs(devs[i]);
        free(devs[i]);
    }
    while (nmade > 0)
    {
        --nmade;
        rmdir(made_dirs[nmade]);
        free(made_dirs[nmade]);
    }
    rm_osal_dirs("/dev/shm");
    rm_osal_dirs(getenv("TMPDIR"));
    rm_osal_dirs("/var/tmp");
    rm_osal_dirs("/tmp");
    return 0;
}
