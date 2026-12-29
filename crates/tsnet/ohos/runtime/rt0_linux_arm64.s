#include "textflag.h"

TEXT _rt0_arm64_linux(SB),NOSPLIT,$0
	JMP	_rt0_arm64(SB)

// musl calls a library's constructors without argc and argv.
TEXT _rt0_arm64_linux_lib(SB),NOSPLIT,$0
	MOVD	$1, R0
	MOVD	$concord_argv<>(SB), R1
	JMP	_rt0_arm64_lib(SB)

DATA concord_arg0<>+0(SB)/8, $"tsnet\x00\x00\x00"
GLOBL concord_arg0<>(SB), RODATA, $8

// argv[0], the NULLs that end argv and envp, and AT_NULL.
DATA concord_argv<>+0(SB)/8, $concord_arg0<>(SB)
GLOBL concord_argv<>(SB), NOPTR, $48
