# Build the livesnap module and snapcmp.
REDIS_ROOT := $(abspath ../../..)
# hidden: the module's internal symbols must not bind to redis-server's
CFLAGS := -O2 -g -Wall -fPIC -fvisibility=hidden \
	  -I$(REDIS_ROOT)/src -I.
SRCS := livesnap.c

all: livesnap.so snapcmp

livesnap.so: $(SRCS) livesnap.h snap_rec.h
	$(CC) $(CFLAGS) -shared $(SRCS) -o $@

snapcmp: snapcmp.c snap_rec.h
	$(CC) -O2 -g -Wall -I. $< -o $@

clean:
	rm -f livesnap.so snapcmp

.PHONY: all clean
