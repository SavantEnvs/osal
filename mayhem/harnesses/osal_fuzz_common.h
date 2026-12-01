/*
 * Shared setup for the OSAL libFuzzer harnesses.
 *
 * OSAL's generic-linux BSP owns main(): it initialises the BSP globals and locks
 * (OS_BSP_Initialize), then calls OS_Application_Startup() and OS_Application_Run().
 * build.sh links a copy of libosal_bsp.a whose `main` is renamed to `osal_bsp_main`
 * (llvm-objcopy --redefine-sym), so libFuzzer keeps main() and LLVMFuzzerInitialize
 * runs the real BSP entry point once. OS_Application_Startup() calls OS_API_Init()
 * (once per process: it starts the console task and timebase signal handling), and
 * OS_Application_Run() returns so control comes back to libFuzzer.
 *
 * Per-input state: every harness deletes the objects it created (osal_fuzz_cleanup,
 * plus explicit unmount/rmfs/file cleanup) before returning, so each input's result
 * depends only on that input. OS_DeleteAllObjects() is not used: it also deletes the
 * console task (and the fixed-map/console objects it cannot delete make it retry with
 * 5 ms sleeps on every call).
 */
#ifndef OSAL_FUZZ_COMMON_H
#define OSAL_FUZZ_COMMON_H

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

#include "osapi.h"

int osal_bsp_main(int argc, char *argv[]);

/* Harness-specific one-time setup, called after OS_API_Init() succeeded. */
static void osal_fuzz_setup(void);

static int32 osal_fuzz_init_status = -1;

void OS_Application_Startup(void)
{
    osal_fuzz_init_status = OS_API_Init();
    if (osal_fuzz_init_status == OS_SUCCESS)
    {
        osal_fuzz_setup();
    }
}

void OS_Application_Run(void)
{
    /* return to LLVMFuzzerInitialize instead of idling forever */
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    osal_bsp_main(*argc, *argv);
    if (osal_fuzz_init_status != OS_SUCCESS)
    {
        fprintf(stderr, "OS_API_Init failed: %d\n", (int)osal_fuzz_init_status);
        abort();
    }
    return 0;
}

/* Byte reader over the fuzz input. */
typedef struct
{
    const uint8_t *p;
    size_t         n;
} fz_t;

static uint8_t fz_u8(fz_t *f)
{
    uint8_t v = 0;
    if (f->n)
    {
        v = *f->p++;
        f->n--;
    }
    return v;
}

static uint16_t fz_u16(fz_t *f)
{
    uint16_t v = fz_u8(f);
    return (uint16_t)(v | ((uint16_t)fz_u8(f) << 8));
}

static uint32_t fz_u32(fz_t *f)
{
    uint32_t v = fz_u16(f);
    return v | ((uint32_t)fz_u16(f) << 16);
}

/*
 * Next NUL-terminated string from the input: bytes up to the next 0x00 (or the end).
 * The OSAL API contract takes C strings, so the copy is always terminated.
 * Returns a malloc'd string (caller frees) so ASan sees its exact extent.
 */
static char *fz_str(fz_t *f)
{
    const uint8_t *e   = memchr(f->p, 0, f->n);
    size_t         len = e ? (size_t)(e - f->p) : f->n;
    char          *s   = malloc(len + 1);
    if (s == NULL)
        abort();
    memcpy(s, f->p, len);
    s[len] = 0;
    f->p += len;
    f->n -= len;
    if (f->n)
    {
        f->p++;
        f->n--;
    }
    return s;
}

static void osal_fuzz_delete_cb(osal_id_t id, void *arg)
{
    switch (*(osal_objtype_t *)arg)
    {
        case OS_OBJECT_TYPE_OS_QUEUE: OS_QueueDelete(id); break;
        case OS_OBJECT_TYPE_OS_COUNTSEM: OS_CountSemDelete(id); break;
        case OS_OBJECT_TYPE_OS_BINSEM: OS_BinSemDelete(id); break;
        case OS_OBJECT_TYPE_OS_MUTEX: OS_MutSemDelete(id); break;
        case OS_OBJECT_TYPE_OS_STREAM: OS_close(id); break;
        case OS_OBJECT_TYPE_OS_DIR: OS_DirectoryClose(id); break;
        case OS_OBJECT_TYPE_OS_CONDVAR: OS_CondVarDelete(id); break;
        case OS_OBJECT_TYPE_OS_RWLOCK: OS_RwLockDelete(id); break;
        default: break;
    }
}

/* Delete every queue, semaphore, mutex, stream, dir, condvar and rwlock. */
static void osal_fuzz_cleanup(void)
{
    static const osal_objtype_t types[] = {OS_OBJECT_TYPE_OS_QUEUE,  OS_OBJECT_TYPE_OS_COUNTSEM,
                                           OS_OBJECT_TYPE_OS_BINSEM, OS_OBJECT_TYPE_OS_MUTEX,
                                           OS_OBJECT_TYPE_OS_STREAM, OS_OBJECT_TYPE_OS_DIR,
                                           OS_OBJECT_TYPE_OS_CONDVAR, OS_OBJECT_TYPE_OS_RWLOCK};
    size_t i;
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++)
    {
        osal_objtype_t t = types[i];
        OS_ForEachObjectOfType(t, OS_OBJECT_CREATOR_ANY, osal_fuzz_delete_cb, &t);
    }
}

#endif
