# Makefile for pam_shell
CC = gcc
CFLAGS = -fPIC -Wall -Wextra -O2 -g
LDFLAGS = -shared -lpam
DESTDIR ?= 
PAM_LIB_DIR = $(DESTDIR)/lib/security

# Source files
SOURCES = pam_shell.c
OBJECTS = $(SOURCES:.c=.o)
TARGET = pam_shell.so

.PHONY: all clean install uninstall

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

install: $(TARGET)
	mkdir -p $(PAM_LIB_DIR)
	install -m 755 $(TARGET) $(PAM_LIB_DIR)/

uninstall:
	rm -f $(PAM_LIB_DIR)/$(TARGET)

clean:
	rm -f $(OBJECTS) $(TARGET)

# For development/testing
test-build: CFLAGS += -DDEBUG
test-build: all
