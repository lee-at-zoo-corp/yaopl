BIN2C = $(PS2SDK)/bin/bin2c
IOP_SRC_DIR ?= ./
IOP_CFLAGS += -MMD -MP
IOP_RULES_DIR := $(dir $(lastword $(MAKEFILE_LIST)))

.DEFAULT_GOAL := all
.PHONY: all clean rebuild run
all: $(IOP_BIN)

clean:
	rm -r -f $(IOP_BIN) $(IOP_OBJS) $(IOP_OBJS_DIR) $(IOP_BIN_DIR) $(IOP_LIB_DIR)

rebuild:
	$(MAKE) clean
	$(MAKE) all

run:
	ps2client -t 1 execiop host:$(IOP_BIN)

include $(PS2SDK)/samples/Makefile.iopglobal
include $(IOP_RULES_DIR)../build-config.mk

IOP_BUILD_CONFIG = $(IOP_OBJS_DIR).build-config
$(IOP_BUILD_CONFIG): FORCE_BUILD_CHECK
	$(call write-build-config,$(IOP_CC) $(IOP_CFLAGS) $(IOP_ASFLAGS) $(IOP_LINKFILE) $(IOP_LDFLAGS) $(IOP_LIBS) $(IOP_SRXFIXUP_FLAGS) $(IOP_OBJS))

$(IOP_OBJS): $(IOP_BUILD_CONFIG)
$(IOP_BIN_ELF): $(IOP_BUILD_CONFIG) $(IOP_LINKFILE)

-include $(IOP_OBJS:.o=.d)
