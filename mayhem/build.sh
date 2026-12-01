#!/usr/bin/env bash
#
# mayhem/build.sh — build OSAL (posix / generic-linux BSP) with the fuzz flags, the seven
# libFuzzer harnesses in mayhem/harnesses/ (+ a -standalone reproducer each), and the
# upstream test suite (ENABLE_UNIT_TESTS, normal flags) that mayhem/test.sh runs.
# Re-runnable and offline: no network access, CMake build dirs under build/ (gitignored
# upstream) are reused.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export CC CXX
cd "$SRC"

TARGETS="fuzz_translate_path fuzz_filesys_volume fuzz_objects fuzz_file_api fuzz_sockaddr fuzz_queue fuzz_printf"
COMMON_CMAKE=(-DOSAL_SYSTEM_BSPTYPE=generic-linux -DOSAL_CONFIG_DEBUG_PERMISSIVE_MODE=ON)

# 1) OSAL itself, instrumented (sanitizers + SanCov edges + DWARF 3). Build type "None" so
#    CMake adds no -g/-O flags of its own after ours.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1"
cmake -S . -B build/fuzz "${COMMON_CMAKE[@]}" -DCMAKE_BUILD_TYPE=None \
      -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS"
cmake --build build/fuzz -j"$MAYHEM_JOBS" --target osal osal_bsp

LIBOSAL=$(find build/fuzz -maxdepth 1 -name libosal.a | head -1)
LIBBSP=$(find build/fuzz -maxdepth 1 -name libosal_bsp.a | head -1)
# The BSP's bsp_start.o defines main() next to OS_BSP_Initialize; rename it so libFuzzer
# (or the standalone driver) owns main() and the harness calls the BSP entry once.
llvm-objcopy --redefine-sym main=osal_bsp_main "$LIBBSP" build/fuzz/libosal_bsp_fuzz.a

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o build/fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/standalone_main.o

INC=(-Ibuild/fuzz/inc -Isrc/os/inc -Imayhem/harnesses)
LIBS=(-Wl,--start-group "$LIBOSAL" build/fuzz/libosal_bsp_fuzz.a -Wl,--end-group -lpthread -ldl -lrt -lm)
for t in $TARGETS; do
  # fuzz_filesys_volume records every directory OSAL mkdir()s (its __wrap_mkdir) so it
  # can remove exactly those after each input.
  EXTRA=()
  [ "$t" = fuzz_filesys_volume ] && EXTRA=(-Wl,--wrap=mkdir)
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $LIB_FUZZING_ENGINE "${INC[@]}" \
      "mayhem/harnesses/$t.c" build/fuzz/lsan_off.o "${LIBS[@]}" "${EXTRA[@]}" -o "/mayhem/$t"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 "${INC[@]}" \
      "mayhem/harnesses/$t.c" build/fuzz/standalone_main.o build/fuzz/lsan_off.o "${LIBS[@]}" "${EXTRA[@]}" \
      -o "/mayhem/$t-standalone"
done

# 2) Upstream's functional + unit tests (src/tests, src/unit-tests, src/unit-test-coverage)
#    with the project's normal flags, for mayhem/test.sh.
cmake -S . -B build/tests "${COMMON_CMAKE[@]}" -DENABLE_UNIT_TESTS=ON -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build build/tests -j"$MAYHEM_JOBS"
