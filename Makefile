CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=pcap-test
SRCS=pcap-test.c

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) -lpcap

clean:
	rm -f $(TARGET)
