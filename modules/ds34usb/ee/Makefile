EE_LIB  = libds34usb.a

EE_OBJS = libds34usb.o
EE_LIBS = -lc
EE_CFLAGS = -Wall -MMD -MP

all: $(EE_LIB)

clean:
	rm -f -r $(EE_OBJS) $(EE_OBJS:.o=.d) $(EE_LIB)

rebuild:
	$(MAKE) clean
	$(MAKE) all

include $(PS2SDK)/samples/Makefile.pref
include $(PS2SDK)/samples/Makefile.eeglobal

-include $(EE_OBJS:.o=.d)
