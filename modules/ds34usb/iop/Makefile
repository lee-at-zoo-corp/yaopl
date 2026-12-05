IOP_BIN = ds34usb.irx
IOP_OBJS = ds34usb.o xboxusb.o smsutils.o imports.o

IOP_INCS += -I../../../include/ -I../../usb/xboxusb

include $(PS2SDK)/Defs.make
include ../../Rules.bin.make
include $(PS2SDK)/samples/Makefile.iopglobal

$(IOP_OBJS_DIR)ds34usb.o: ds34usb.h ../../usb/xboxusb/xboxusb.h

$(IOP_OBJS_DIR)xboxusb.o: ../../usb/xboxusb/xboxusb.c ../../usb/xboxusb/xboxusb.h
	$(DIR_GUARD)
	$(IOP_C_COMPILE) -c $< -o $@
