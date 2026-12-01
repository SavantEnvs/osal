/*
 * Named objects and the ID map (src/os/shared/src/osapi-idmap.c and the shared
 * create/lookup/delete paths of every non-blocking object type): create with fuzzed
 * names (incl. longer than OS_MAX_API_NAME), *GetIdByName, OS_GetResourceName into a
 * heap buffer of fuzzed size, *GetInfo / *Delete / OS_IdentifyObject /
 * OS_ConvertToArrayIndex on created or fuzzed IDs, OS_GetErrorName, OS_StatusToString.
 * Nothing blocks: no takes/waits. Input: repeated [op][args...].
 * Per input: osal_fuzz_cleanup() deletes every object created.
 */
#include "osal_fuzz_common.h"

static void osal_fuzz_setup(void) {}

#define NSLOT 8

static osal_id_t pick_id(fz_t *f, osal_id_t *slots)
{
    uint8_t s = fz_u8(f);
    if (s & 0x80)
        return OS_ObjectIdFromInteger(fz_u32(f));
    return slots[s % NSLOT];
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_t      f = {data, size};
    osal_id_t slots[NSLOT];
    int       i, ops = 0;

    for (i = 0; i < NSLOT; i++)
        slots[i] = OS_OBJECT_ID_UNDEFINED;

    while (f.n && ops++ < 48)
    {
        uint8_t   op   = fz_u8(&f);
        uint8_t   type = (op >> 4) % 6;
        osal_id_t id   = OS_OBJECT_ID_UNDEFINED;
        switch (op % 8)
        {
            case 0: /* create */
            {
                char  *name = fz_str(&f);
                uint32 v    = fz_u8(&f);
                switch (type)
                {
                    case 0: OS_QueueCreate(&id, name, 1 + (v % 8), 1 + fz_u8(&f), 0); break;
                    case 1: OS_BinSemCreate(&id, name, v & 1, 0); break;
                    case 2: OS_CountSemCreate(&id, name, v, 0); break;
                    case 3: OS_MutSemCreate(&id, name, 0); break;
                    case 4: OS_CondVarCreate(&id, name, 0); break;
                    default: OS_RwLockCreate(&id, name, 0); break;
                }
                slots[v % NSLOT] = id;
                free(name);
                break;
            }
            case 1: /* lookup by name */
            {
                char *name = fz_str(&f);
                switch (type)
                {
                    case 0: OS_QueueGetIdByName(&id, name); break;
                    case 1: OS_BinSemGetIdByName(&id, name); break;
                    case 2: OS_CountSemGetIdByName(&id, name); break;
                    case 3: OS_MutSemGetIdByName(&id, name); break;
                    case 4: OS_CondVarGetIdByName(&id, name); break;
                    default: OS_RwLockGetIdByName(&id, name); break;
                }
                slots[fz_u8(&f) % NSLOT] = id;
                free(name);
                break;
            }
            case 2: /* resource name into a buffer of fuzzed size */
            {
                size_t bsz = fz_u8(&f) % (OS_MAX_API_NAME + 8);
                char  *buf = malloc(bsz ? bsz : 1);
                OS_GetResourceName(pick_id(&f, slots), buf, bsz);
                free(buf);
                break;
            }
            case 3: /* get info */
            {
                osal_id_t oid = pick_id(&f, slots);
                switch (type)
                {
                    case 0: { OS_queue_prop_t p; OS_QueueGetInfo(oid, &p); break; }
                    case 1: { OS_bin_sem_prop_t p; OS_BinSemGetInfo(oid, &p); break; }
                    case 2: { OS_count_sem_prop_t p; OS_CountSemGetInfo(oid, &p); break; }
                    case 3: { OS_mut_sem_prop_t p; OS_MutSemGetInfo(oid, &p); break; }
                    case 4: { OS_condvar_prop_t p; OS_CondVarGetInfo(oid, &p); break; }
                    default: { OS_rwlock_prop_t p; OS_RwLockGetInfo(oid, &p); break; }
                }
                break;
            }
            case 4: /* delete */
            {
                osal_id_t oid = pick_id(&f, slots);
                switch (type)
                {
                    case 0: OS_QueueDelete(oid); break;
                    case 1: OS_BinSemDelete(oid); break;
                    case 2: OS_CountSemDelete(oid); break;
                    case 3: OS_MutSemDelete(oid); break;
                    case 4: OS_CondVarDelete(oid); break;
                    default: OS_RwLockDelete(oid); break;
                }
                break;
            }
            case 5: /* non-blocking signalling */
            {
                osal_id_t oid = pick_id(&f, slots);
                switch (type)
                {
                    case 1: OS_BinSemGive(oid); break;
                    case 2: OS_CountSemGive(oid); break;
                    case 4: OS_CondVarSignal(oid); break;
                    default: OS_BinSemFlush(oid); break;
                }
                break;
            }
            case 6:
            {
                osal_index_t idx;
                osal_id_t    oid = pick_id(&f, slots);
                OS_IdentifyObject(oid);
                OS_ConvertToArrayIndex(oid, &idx);
                OS_ObjectIdToArrayIndex(fz_u8(&f), oid, &idx);
                break;
            }
            default:
            {
                os_err_name_t     en;
                int32             st = (int32)fz_u32(&f);
                OS_GetErrorName(st, &en);
                { os_status_string_t ss; OS_StatusToString(st, &ss); }
                break;
            }
        }
    }

    osal_fuzz_cleanup();
    return 0;
}
