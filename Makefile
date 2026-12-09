CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -std=c99
TARGET := dns_relay
SRCS := dns_relay.c dns.c

ifeq ($(OS),Windows_NT)
TARGET := $(TARGET).exe
LDLIBS += -lws2_32
endif

all: $(TARGET)

$(TARGET): $(SRCS) dns.h
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

clean:
	rm -f dns_relay dns_relay.exe

.PHONY: all clean
