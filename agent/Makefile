# linuxguard agent build: BPF objects + libbpf loader.
# Run from the agent/ directory: make
# Prerequisite (once per VM): generate vmlinux.h —
#   sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf/vmlinux.h

CLANG ?= clang
CC ?= gcc

VMLINUX := ebpf/vmlinux.h
BPF_OBJS := ebpf/process_monitor.bpf.o ebpf/file_monitor.bpf.o ebpf/net_monitor.bpf.o
LOADER_SRC := loader/linuxguard_loader.c
LOADER := loader/linuxguard-loader

BPF_CFLAGS := -target bpf -O2 -g -Wall -Wextra -I ebpf
LOADER_CFLAGS := -Wall -Wextra -O2
LOADER_LIBS := -lbpf -lelf -lz

.PHONY: all bpf loader clean

all: bpf loader

bpf: $(BPF_OBJS)

ebpf/%.bpf.o: ebpf/%.bpf.c ebpf/common.h $(VMLINUX)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(VMLINUX):
	@echo "error: $(VMLINUX) missing."
	@echo "generate it in the VM with:"
	@echo "  sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX)"
	@exit 1

loader: $(LOADER)

$(LOADER): $(LOADER_SRC) ebpf/common.h
	$(CC) $(LOADER_CFLAGS) -o $@ $(LOADER_SRC) $(LOADER_LIBS)

clean:
	rm -f $(BPF_OBJS) $(LOADER)
