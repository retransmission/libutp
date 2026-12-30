OBJS     = src/utp_incoming.o src/utp_utils.o src/utp_hash.o src/utp_callbacks.o src/utp_clock.o src/utp_api.o src/utp_packedsockaddr.o src/utp_icmp.o src/utp_mtu.o src/utp_timeout.o src/utp_send.o src/utp_write.o src/utp_ack.o src/utp_ccontrol.o src/utp_udp.o src/utp_socket.o src/utp_reorder.o
CFLAGS   = -Wall -g -fno-exceptions $(OPT)
OPT ?= -O3
CXXFLAGS = $(CFLAGS) -fPIC -fno-rtti
CC       = gcc
CXX      = g++

CXXFLAGS += -Wno-sign-compare
CXXFLAGS += -fpermissive
CXXFLAGS += -std=c++17
CFLAGS += -Iinclude -Iinclude/libutp

# Uncomment to enable a few extra sanity checks
#CFLAGS += -D_DEBUG

# Uncomment to enable debug logging
#CFLAGS += -DUTP_DEBUG_LOGGING

all: libutp.so libutp.a ucat ucat-static

libutp.so: $(OBJS)
	$(CXX) $(CXXFLAGS) -o libutp.so -shared $(OBJS)

libutp.a: $(OBJS)
	ar rvs libutp.a $(OBJS)

ucat: ucat.o libutp.so
	$(CC) $(CFLAGS) -o ucat ucat.o -L. -lutp $(LDFLAGS)

ucat-static: ucat.o libutp.a
	$(CXX) $(CXXFLAGS) -o ucat-static ucat.o libutp.a $(LDFLAGS)

clean:
	rm -f *.o src/*.o libutp.so libutp.a ucat ucat-static

tags: $(shell ls src/*.cpp src/*.h)
	rm -f tags
	ctags src/*.cpp src/*.h

anyway: clean all
.PHONY: clean all anyway
