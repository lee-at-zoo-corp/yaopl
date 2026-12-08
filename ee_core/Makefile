# Copyright 2009-2010, Ifcaro, jimmikaelkael & Polo
# Copyright 2006-2008 Polo
# Licenced under Academic Free License version 3.0
# Review OPNPS2LD README & LICENSE files for further details.
#
# Copyright 2001-2004, ps2dev - http://www.ps2dev.org
# Licenced under Academic Free License version 2.0
# Review ps2sdk README & LICENSE files for further details.
#
# Standard Makefile

EE_BIN = ee_core.elf
EE_SRC_DIR = src/
EE_OBJS_DIR = obj/
.DEFAULT_GOAL := all

GSMCORE_EE_OBJS = gsm_engine.o gsm_api.o dve_reg.o
IGSCORE_EE_OBJS = igs_api.o
CHEATCORE_EE_OBJS = cheat_engine.o cheat_api.o

EE_OBJS = main.o syshook.o iopmgr.o modmgr.o util.o patches.o patches_asm.o \
	  padhook.o cd_igr_rpc.o tlb.o asm.o crt0.o $(GSMCORE_EE_OBJS) $(CHEATCORE_EE_OBJS)
MAPFILE = ee_core.map

EE_INCS := -I$(PS2SDK)/ee/include -I$(PS2SDK)/common/include -I$(PS2SDK)/ports/include -Iinclude -I.
EE_CFLAGS = -D_EE -Os -G0 -Wall $(EE_INCS) -MMD -MP

ifeq ($(TAILSCALE),1)
WG_DIR = ../modules/network/tailscale/microlink/components/microlink/components/wireguard_lwip/src
WG_REF = $(WG_DIR)/crypto/refc
EE_INCS += -I$(WG_DIR) -I$(WG_REF)
EE_CFLAGS += -DTAILSCALE
EE_OBJS += tailscale_crypto.o wg_crypto.o wg_chacha20.o wg_chacha20poly1305.o wg_poly1305-donna.o
$(EE_OBJS_DIR)wg_crypto.o: $(WG_DIR)/crypto.c
	@mkdir -p $(EE_OBJS_DIR)
	$(EE_CC) $(EE_CFLAGS) -c $< -o $@

$(addprefix $(EE_OBJS_DIR)wg_,chacha20.o chacha20poly1305.o poly1305-donna.o): $(EE_OBJS_DIR)wg_%.o: $(WG_REF)/%.c
	@mkdir -p $(EE_OBJS_DIR)
	$(EE_CC) $(EE_CFLAGS) -Wno-stringop-overread -c $< -o $@
endif

TAILSCALE_EE_SMB ?= 0
EE_SMB ?= $(TAILSCALE_EE_SMB)
EE_TCP ?= $(EE_SMB)

ifeq ($(EE_SMB),1)
ifneq ($(EE_TCP),1)
$(error EE_SMB requires EE_TCP=1)
endif
endif

ifeq ($(EE_TCP),1)
EE_CFLAGS += -DEE_TCP
EE_NETWORK_LDFLAGS = -Wl,--gc-sections
EE_TCP_DIR = ../modules/network/SMSTCPIP
EE_TCP_CFLAGS = -ffunction-sections -fdata-sections -Inet -I$(EE_TCP_DIR)/include $(EE_CFLAGS) -Wno-address-of-packed-member -Wno-attributes
EE_TCP_OBJS = ee_tcp.o inet.o icmp.o ip.o ip_addr.o mem.o memp.o netif.o pbuf.o tcp.o tcp_in.o tcp_out.o

ifeq ($(EE_SMB),1)
EE_CFLAGS += -DEE_SMB
EE_NETWORK_LDFLAGS += -Wl,--defsym,__ee_smb_boot=1
EE_TCP_OBJS += ee_smb.o smb_protocol.o smbauth.o des.o md4.o

$(EE_OBJS_DIR)smb/smb_protocol.o: ../modules/iopcore/cdvdman/smb_protocol.c
	@mkdir -p $(@D)
	$(EE_CC) $(EE_TCP_CFLAGS) -c $< -o $@

$(addprefix $(EE_OBJS_DIR)smb/,smbauth.o des.o md4.o): $(EE_OBJS_DIR)smb/%.o: ../modules/network/smbinit/%.c
	@mkdir -p $(@D)
	$(EE_CC) $(EE_TCP_CFLAGS) -I../modules/iopcore/common -c $< -o $@
else
# Keep the public TCP API when the EE core has no SMB client calling it.
EE_NETWORK_LDFLAGS += -Wl,-u,EeTcpStart,-u,EeTcpPause,-u,EeTcpReceiveRing \
                     -Wl,-u,EeTcpConnect,-u,EeTcpClose,-u,EeTcpSend,-u,EeTcpReceive
endif

EE_OBJS += $(addprefix smb/,$(EE_TCP_OBJS))

$(EE_OBJS_DIR)smb/%.o: $(EE_SRC_DIR)%.c
	@mkdir -p $(@D)
	$(EE_CC) $(EE_TCP_CFLAGS) -c $< -o $@

$(EE_OBJS_DIR)smb/inet.o: net/inet.c
	@mkdir -p $(@D)
	$(EE_CC) $(EE_TCP_CFLAGS) -c $< -o $@

$(EE_OBJS_DIR)smb/%.o: $(EE_TCP_DIR)/%.c
	@mkdir -p $(@D)
	$(EE_CC) $(EE_TCP_CFLAGS) -c $< -o $@
endif

ifeq ($(EESIO_DEBUG),1)
    EE_CFLAGS += -D__EESIO_DEBUG
endif

ifeq ($(DTL_T10000),1)
    EE_CFLAGS += -D_DTL_T10000
endif

ifeq ($(LOAD_DEBUG_MODULES),1)
EE_CFLAGS += -D__LOAD_DEBUG_MODULES
    ifeq ($(DECI2_DEBUG),1)
    EE_CFLAGS += -D__DECI2_DEBUG
    endif
    ifeq ($(TTY_APPROACH),UDP)
    EE_CFLAGS += -DTTY_UDP
    else ifeq ($(TTY_APPROACH),PPC_UART)
    EE_CFLAGS += -DTTY_PPC
    endif
endif

ifeq ($(IGS),1)
EE_OBJS += $(IGSCORE_EE_OBJS)
EE_CFLAGS += -DIGS
endif

EE_OBJS := $(EE_OBJS:%=$(EE_OBJS_DIR)%)

EE_LDFLAGS = $(EE_NETWORK_LDFLAGS) -nostartfiles -nostdlib -Tlinkfile -L$(PS2SDK)/ee/lib -s -Wl,-Map,$(MAPFILE)
EE_LIBS += -lpatches

ifeq ($(PADEMU),1)
EE_CFLAGS += -DPADEMU
endif

EE_LIBS += -lkernel -lgcc

$(EE_OBJS_DIR)%.o : $(EE_SRC_DIR)%.c
	@mkdir -p $(EE_OBJS_DIR)
	$(EE_CC) $(EE_CFLAGS) $(EE_INCS) -c $< -o $@

$(EE_OBJS_DIR)%.o : $(EE_SRC_DIR)%.S
	@mkdir -p $(EE_OBJS_DIR)
	$(EE_CC) $(EE_CFLAGS) $(EE_INCS) -c $< -o $@

$(EE_OBJS_DIR)%.o : $(EE_SRC_DIR)%.s
	@mkdir -p $(EE_OBJS_DIR)
	$(EE_AS) $(EE_ASFLAGS) $< -o $@

$(EE_BIN) : $(EE_OBJS) linkfile
	$(EE_CC) $(EE_CFLAGS) $(EE_LDFLAGS) -o $(EE_BIN) $(EE_OBJS) $(EE_LIBS)

all: $(EE_BIN)

$(EE_OBJS_DIR)iopmgr.o $(EE_OBJS_DIR)modmgr.o: ../include/sif_dma.h
$(EE_OBJS_DIR)modmgr.o: ../modules/network/tailscale/unpack/unpack.h

clean:
	rm -f -r $(EE_OBJS_DIR) $(EE_BIN) $(MAPFILE)

clean_all:
	rm -f -r $(EE_OBJS_DIR) $(EE_BIN) $(MAPFILE)

include $(PS2SDK)/samples/Makefile.pref
include ../build-config.mk

EE_BUILD_CONFIG = $(EE_OBJS_DIR).build-config
$(EE_BUILD_CONFIG): FORCE_BUILD_CHECK
	$(call write-build-config,$(EE_CC) $(EE_CFLAGS) $(EE_ASFLAGS) $(EE_LDFLAGS) $(EE_LIBS) $(EE_OBJS))

$(EE_OBJS) $(EE_BIN): $(EE_BUILD_CONFIG)

-include $(EE_OBJS:.o=.d)
