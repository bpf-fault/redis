# Build the livesnap module and snapcmp.
REDIS_ROOT := $(abspath ../../..)
CFLAGS := -O2 -g -Wall -fPIC -I$(REDIS_ROOT)/src -I.

all: livesnap.so snapcmp

livesnap.so: livesnap.c snap_rec.h
	$(CC) $(CFLAGS) -shared $< -o $@

snapcmp: snapcmp.c snap_rec.h
	$(CC) -O2 -g -Wall -I. $< -o $@

clean:
	rm -f livesnap.so snapcmp

.PHONY: all clean
