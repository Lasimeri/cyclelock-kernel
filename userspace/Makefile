CC       ?= gcc
TCC      ?= tcc
CFLAGS   := -O2 -Wall -Wextra -Werror -I../include
TCCFLAGS := -Wall -Werror -I../include

.PHONY: all tcc clean

all: cyclelockctl cyclelock-exec cyclelock-verify standalone_worker cyclelock-vncview

cyclelock-vncview: cyclelock-vncview.c
	$(CC) $(CFLAGS) $< -o $@ -lSDL2

cyclelockctl: cyclelockctl.c ../include/uapi/linux/cyclelock.h
	$(CC) $(CFLAGS) $< -o $@

cyclelock-exec: cyclelock-exec.c ../include/uapi/linux/cyclelock.h
	$(CC) $(CFLAGS) $< -o $@

cyclelock-verify: cyclelock-verify.c ../include/uapi/linux/cyclelock.h
	$(CC) $(CFLAGS) $< -o $@ -pthread

standalone_worker: standalone_worker.c
	$(CC) $(CFLAGS) $< -o $@

tcc:
	$(TCC) $(TCCFLAGS) cyclelockctl.c -o cyclelockctl-tcc
	$(TCC) $(TCCFLAGS) cyclelock-exec.c -o cyclelock-exec-tcc
	$(TCC) $(TCCFLAGS) cyclelock-verify.c -o cyclelock-verify-tcc -lpthread
	$(TCC) $(TCCFLAGS) standalone_worker.c -o standalone_worker-tcc

clean:
	rm -f cyclelockctl cyclelock-exec cyclelock-verify standalone_worker \
	      cyclelockctl-tcc cyclelock-exec-tcc cyclelock-verify-tcc standalone_worker-tcc
