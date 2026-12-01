/*
 * Message queues (src/os/shared/src/osapi-queue.c, src/os/posix/src/os-impl-queues.c):
 * OS_QueueCreate with fuzzed depth/data size, OS_QueuePut of fuzzed-size messages,
 * OS_QueueGet into heap buffers of fuzzed size with OS_CHECK (no blocking).
 * Input: [depth][datasize u16][ops: [op][len][bytes...]].
 * Per input: the queue is deleted.
 */
#include "osal_fuzz_common.h"

static void osal_fuzz_setup(void) {}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_t      f     = {data, size};
    uint32    depth = fz_u8(&f) % 16;
    size_t    dsz   = fz_u16(&f) % 1024;
    osal_id_t q;
    int       ops = 0;

    if (OS_QueueCreate(&q, "fzq", depth, dsz, 0) == OS_SUCCESS)
    {
        while (f.n && ops++ < 32)
        {
            uint8_t op  = fz_u8(&f);
            size_t  len = fz_u16(&f) % 1100;
            if (op & 1)
            {
                uint8_t *msg = malloc(len ? len : 1);
                size_t   n   = len < f.n ? len : f.n;
                memset(msg, 0, len ? len : 1);
                memcpy(msg, f.p, n);
                f.p += n;
                f.n -= n;
                OS_QueuePut(q, msg, len, 0);
                free(msg);
            }
            else
            {
                size_t   copied = 0;
                uint8_t *buf    = malloc(len ? len : 1);
                OS_QueueGet(q, buf, len, &copied, OS_CHECK);
                free(buf);
            }
        }
        OS_QueueDelete(q);
    }
    osal_fuzz_cleanup();
    return 0;
}
