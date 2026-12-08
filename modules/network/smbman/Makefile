# Keep the driver and its RPC interface from the pinned PS2SDK.
IOP_BIN = smbman.irx
IOP_OBJS = smbman.o smb_fio.o smb.o poll.o auth.o des.o md4.o imports.o
IOP_LIBS += -lgcc
IOP_OBJS_DIR = obj/

SMBMAN_SRC = ps2sdk/iop/network/smbman/src
SMBMAN_SOURCES = $(wildcard $(SMBMAN_SRC)/*)
IOP_SRC_DIR = $(IOP_OBJS_DIR)smbman-src/
IOP_INCS += -I$(IOP_SRC_DIR)

ifneq ($(SMBMAN_SOURCES),)
$(patsubst $(SMBMAN_SRC)/%,$(IOP_SRC_DIR)%,$(SMBMAN_SOURCES)) &: $(SMBMAN_SOURCES) smb-sockets.patch
	rm -rf $(IOP_OBJS_DIR)smbman-src.tmp
	mkdir -p $(IOP_OBJS_DIR)smbman-src.tmp $(IOP_SRC_DIR)
	cp $(SMBMAN_SOURCES) $(IOP_OBJS_DIR)smbman-src.tmp/
	patch -d $(IOP_OBJS_DIR)smbman-src.tmp -p1 < smb-sockets.patch
	mv $(IOP_OBJS_DIR)smbman-src.tmp/* $(IOP_SRC_DIR)
	rmdir $(IOP_OBJS_DIR)smbman-src.tmp
endif

include $(PS2SDK)/Defs.make
include ../../Rules.bin.make
