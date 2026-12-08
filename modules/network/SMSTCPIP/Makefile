#Enable to reduce memory usage (in-game use).
INGAME_DRIVER ?= 0

#Enable to enable support for packet input from the interrupt context.
INTERRUPT_CTX_INPKT ?= 1

#Enable to build with the functions that were removed since OPL does not use them.
FULL_LWIP ?= 0

ifeq ($(TAILSCALE_LEGACY_IP),1)
IOP_BIN = tailscale-smstcpip.irx
IOP_OBJS_DIR = obj.tailscale/
IOP_CFLAGS += -DTAILSCALE_LEGACY_IP
else
IOP_BIN = SMSTCPIP.irx
IOP_OBJS_DIR = obj/
endif
IOP_OBJS = ps2ip.o inet.o ip.o ip_addr.o ip_frag.o etharp.o tcp_in.o tcp_out.o \
	tcp.o tcpip.o mem.o api_lib.o api_msg.o sockets.o netif.o udp.o memp.o \
	icmp.o pbuf.o timers.o exports.o imports.o
IOP_LIBS =

ifeq ($(EE_TCP_LAN),1)
IOP_OBJS += ee_tcp_bridge.o
IOP_CFLAGS += -DEE_TCP_LAN
$(IOP_OBJS_DIR)ee_tcp_bridge.o: ../common/ee_tcp_bridge.c
	$(DIR_GUARD)
	$(IOP_C_COMPILE) -c $< -o $@
endif

IOP_INCS += -Iinclude -I../../iopcore/common
IOP_CFLAGS += -DLWIP_NOASSERT

ifeq ($(INGAME_DRIVER),1)
IOP_CFLAGS += -DINGAME_DRIVER
endif

ifeq ($(INTERRUPT_CTX_INPKT),1)
IOP_CFLAGS += -DINTERRUPT_CTX_INPKT
endif

ifeq ($(FULL_LWIP),1)
IOP_CFLAGS += -DFULL_LWIP
endif

include $(PS2SDK)/Defs.make
include ../../Rules.bin.make

ifneq ($(IOP_CC_VERSION),3.2.2)
ifneq ($(IOP_CC_VERSION),3.2.3)
IOP_CFLAGS += -mno-memcpy
# Ignore warnings due to the old version of lwIP being used.
IOP_CFLAGS += -Wno-attributes -Wno-array-bounds -Wno-unused-but-set-variable
endif
endif
