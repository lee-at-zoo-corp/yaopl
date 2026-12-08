IOP_BIN = unpack.irx
IOP_OBJS_DIR = obj/
IOP_OBJS = main.o puff.o imports.o
IOP_INCS += -I../puff

$(IOP_OBJS_DIR)puff.o: ../puff/puff.c
	$(DIR_GUARD)
	$(IOP_CC) $(IOP_CFLAGS) -c $< -o $@

include $(PS2SDK)/Defs.make
include ../../../Rules.bin.make
