WIREGUARD = ../microlink/components/microlink/components/wireguard_lwip/src
BEARSSL = ../bearssl
TLS_LIB = $(BEARSSL)/build-iop/libbearssl.a
NACL = ../microlink/components/microlink/src
REF = $(WIREGUARD)/crypto/refc
CRYPTO = crypto.o blake2s.o chacha20.o chacha20poly1305.o poly1305-donna.o x25519.o
PACKET_CRYPTO = chacha20.o chacha20poly1305.o poly1305-donna.o

ifeq ($(TAILSCALE_LEGACY_IP),1)
IOP_BIN = tailscale-ingame.irx
IOP_OBJS_DIR = obj.legacy/
IOP_CFLAGS += -DTAILSCALE_LEGACY_IP -Wno-attributes
IOP_INCS += -I../../common
else
IOP_BIN = tailscale-menu.irx
IOP_OBJS_DIR = obj.menu/
endif

IOP_OBJS = main.o tunnel.o disco.o derp.o derp_tcp.o nacl_box.o wireguard.o wireguard-filter.o $(CRYPTO) imports.o
ifeq ($(TAILSCALE_LEGACY_IP),1)
IOP_OBJS += ee_crypto_client.o ee_tcp_bridge.o
endif
IOP_LIBS += $(TLS_LIB) -lgcc
WG_INCS = -Iwg_compat -I$(WIREGUARD) -I$(REF)

$(IOP_OBJS_DIR)tunnel.o: tunnel.c tunnel.h disco.h derp.h ../peer.h
	$(DIR_GUARD)
	$(IOP_CC) $(WG_INCS) $(IOP_CFLAGS) -c $< -o $@

$(IOP_OBJS_DIR)ee_tcp_bridge.o: ../../common/ee_tcp_bridge.c
	$(DIR_GUARD)
	$(IOP_C_COMPILE) -c $< -o $@

$(IOP_OBJS_DIR)ee_crypto_client.o: ee_crypto_client.c
	$(DIR_GUARD)
	$(IOP_CC) $(WG_INCS) $(IOP_CFLAGS) -c $< -o $@

$(IOP_OBJS_DIR)wireguard.o: $(WIREGUARD)/wireguard.c
	$(DIR_GUARD)
	$(IOP_CC) $(WG_INCS) $(IOP_CFLAGS) -c $< -o $@

$(IOP_OBJS_DIR)crypto.o: $(WIREGUARD)/crypto.c
	$(DIR_GUARD)
	$(IOP_CC) $(WG_INCS) $(IOP_CFLAGS) -c $< -o $@

ifeq ($(TAILSCALE_LEGACY_IP),1)
# Packet encryption runs alongside disc emulation on the IOP.
$(addprefix $(IOP_OBJS_DIR),$(PACKET_CRYPTO)): packet_crypto_flags = -O3
endif

$(addprefix $(IOP_OBJS_DIR),$(filter-out crypto.o,$(CRYPTO))): $(IOP_OBJS_DIR)%.o: $(REF)/%.c Makefile
	$(DIR_GUARD)
	$(IOP_CC) $(WG_INCS) $(IOP_CFLAGS) $(packet_crypto_flags) -Wno-stringop-overread -c $< -o $@

$(IOP_OBJS_DIR)main.o: ../../../../include/sif_dma.h
$(IOP_OBJS_DIR)main.o $(IOP_OBJS_DIR)derp_tcp.o: derp.h network.h tunnel.h ../peer.h

$(IOP_OBJS_DIR)wireguard-filter.o: $(WIREGUARD)/wireguard-filter.c
	$(DIR_GUARD)
	$(IOP_CC) $(WG_INCS) $(IOP_CFLAGS) -c $< -o $@


$(TLS_LIB): Makefile $(wildcard wg_compat/*.h)
	# BearSSL does not order object compilation after creating this directory.
	mkdir -p $(BEARSSL)/build-iop/obj
	$(MAKE) -C $(BEARSSL) lib BUILD=build-iop CC=$(IOP_CC) AR=$(IOP_AR) \
		CFLAGS="-Os -G0 -fno-builtin -msoft-float -mno-explicit-relocs -ffreestanding \
		-I$(abspath wg_compat) -DBR_USE_URANDOM=0 -DBR_USE_UNIX_TIME=0 -DBR_USE_GETENTROPY=0"

$(IOP_OBJS_DIR)disco.o: disco.c disco.h tunnel.h ../peer.h
	$(DIR_GUARD)
	$(IOP_CC) $(WG_INCS) -I$(NACL) $(IOP_CFLAGS) -c $< -o $@

$(IOP_OBJS_DIR)derp.o: derp.c derp.h derp_roots.h tunnel.h ../peer.h
	$(DIR_GUARD)
	$(IOP_CC) $(WG_INCS) -I$(BEARSSL)/inc -I$(NACL) $(IOP_CFLAGS) -c $< -o $@

$(IOP_OBJS_DIR)nacl_box.c: $(NACL)/nacl_box.c
	$(DIR_GUARD)
	# Remove MicroLink's unused FreeRTOS-only DISCO shared-key cache.
	sed '/^#include "freertos\//d; /^#define NACL_SHARED_CACHE_SLOTS/,/^int nacl_box_afternm/{ /^int nacl_box_afternm/!d; }' $< > $@

$(IOP_OBJS_DIR)nacl_box.o: $(IOP_OBJS_DIR)nacl_box.c
	$(IOP_CC) $(WG_INCS) -I$(NACL) $(IOP_CFLAGS) -c $< -o $@

include $(PS2SDK)/Defs.make
include ../../../Rules.bin.make

$(IOP_BIN_ELF): $(TLS_LIB)
