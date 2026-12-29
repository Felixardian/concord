#include "textflag.h"

// Every library built with this links runtime/cgo, so neither asks runtime·iscgo.

TEXT runtime·load_g(SB),NOSPLIT|NOFRAME,$0
	JMP	concord_load_g(SB)

TEXT runtime·save_g(SB),NOSPLIT|NOFRAME,$0
	JMP	concord_save_g(SB)
