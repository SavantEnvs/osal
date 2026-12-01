/*
 * Console output (src/os/shared/src/osapi-printf.c): OS_printf formats into an
 * OS_BUFFER_SIZE buffer and copies into the console ring buffer (wrap-around copy,
 * truncation), which the console task flushes. Fixed "%s" format; the fuzzed chunks
 * vary in length (incl. > OS_BUFFER_SIZE). Toggles OS_printf_disable/enable; always
 * re-enabled before returning. Input: repeated [op][string].
 */
#include "osal_fuzz_common.h"

static void osal_fuzz_setup(void) {}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_t f   = {data, size};
    int  ops = 0;
    while (f.n && ops++ < 16)
    {
        uint8_t op = fz_u8(&f);
        char   *s  = fz_str(&f);
        if ((op & 7) == 0)
            OS_printf_disable();
        else if ((op & 7) == 1)
            OS_printf_enable();
        if (op & 0x80)
            OS_printf("%s%s", s, s);
        else
            OS_printf("%s", s);
        free(s);
    }
    OS_printf_enable();
    return 0;
}
