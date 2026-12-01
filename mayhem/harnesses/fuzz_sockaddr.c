/*
 * Socket address handling (src/os/shared/src/osapi-sockets.c,
 * src/os/portable/os-impl-bsd-sockets.c): OS_SocketAddrInit, OS_SocketAddrFromString,
 * OS_SocketAddrToString into a heap buffer of fuzzed length, Set/GetPort; optionally
 * OS_SocketOpen + OS_SocketBind of a datagram socket on the parsed address (only
 * loopback addresses are bound) + OS_SocketGetInfo, which builds the stream name.
 * Input: [domain][buflen][port u16][flags][address string].
 * Per input: the socket (if any) is closed via osal_fuzz_cleanup().
 */
#include "osal_fuzz_common.h"

static void osal_fuzz_setup(void) {}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_t           f      = {data, size};
    uint8_t        dom    = fz_u8(&f) % 3;
    size_t         buflen = fz_u8(&f);
    uint16         port   = fz_u16(&f), gport;
    uint8_t        flags  = fz_u8(&f);
    char          *s      = fz_str(&f);
    char          *out    = malloc(buflen ? buflen : 1);
    OS_SockAddr_t  addr;
    OS_SocketDomain_t d = (dom == 0) ? OS_SocketDomain_INET : (dom == 1) ? OS_SocketDomain_INET6 : (OS_SocketDomain_t)flags;

    if (OS_SocketAddrInit(&addr, d) == OS_SUCCESS)
    {
        int32 rc = OS_SocketAddrFromString(&addr, s);
        OS_SocketAddrSetPort(&addr, port);
        OS_SocketAddrGetPort(&gport, &addr);
        OS_SocketAddrToString(out, buflen, &addr);

        /* bind only to loopback (never a routable address) on an ephemeral port */
        if (rc == OS_SUCCESS && (flags & 1) &&
            (strcmp(s, "127.0.0.1") == 0 || strcmp(s, "::1") == 0))
        {
            osal_id_t        sock;
            OS_socket_prop_t prop;
            OS_SocketAddrSetPort(&addr, 0);
            if (OS_SocketOpen(&sock, d, OS_SocketType_DATAGRAM) == OS_SUCCESS)
            {
                OS_SocketBind(sock, &addr);
                OS_SocketGetInfo(sock, &prop);
                OS_close(sock);
            }
        }
    }

    osal_fuzz_cleanup();
    free(out);
    free(s);
    return 0;
}
