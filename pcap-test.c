#include <pcap.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>

#define ETHERTYPE_IPV4        0x0800
#define IPV4_PROTOCOL_TCP     6
#define MAX_PAYLOAD_PRINT_LEN 20

#pragma pack(push, 1)

typedef struct {
    uint8_t  dmac[6];
    uint8_t  smac[6];
    uint16_t ether_type;
} eth_hdr;

typedef struct {
    uint8_t  vhl;
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint8_t  ip_src[4];
    uint8_t  ip_dst[4];
} ipv4_hdr;

typedef struct {
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;
    uint32_t ack;
    uint8_t  off_reserved;
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urg_ptr;
} tcp_hdr;

#pragma pack(pop)

void usage() {
	printf("syntax: pcap-test <interface>\n");
	printf("sample: pcap-test wlan0\n");
}

typedef struct {
	char* dev_;
} Param;

Param param = {
	.dev_ = NULL
};

bool parse(Param* param, int argc, char* argv[]) {
	if (argc != 2) {
		usage();
		return false;
	}
	param->dev_ = argv[1];
	return true;
}

void print_mac(const uint8_t* mac) {
	printf("%02x:%02x:%02x:%02x:%02x:%02x",
		   mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_ip(const uint8_t* ip) {
	printf("%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void print_payload_style(const uint8_t* payload, uint32_t len) {
	if (len > MAX_PAYLOAD_PRINT_LEN)
		len = MAX_PAYLOAD_PRINT_LEN;

	if (len == 0) {
		printf("-\n");
		return;
	}

	for (uint32_t i = 0; i < len; i++) {
		printf("%02x", payload[i]);
		if (i + 1 < len)
			printf("|");
	}
	printf("\n");
}

void handle_packet(const uint8_t* packet, uint32_t caplen) {
	const eth_hdr* eth;
	const ipv4_hdr* ip;
	const tcp_hdr* tcp;
	const uint8_t* payload;

	uint16_t ether_type;
	uint16_t ip_total_len;
	uint16_t sport;
	uint16_t dport;
	uint16_t frag_off;

	uint8_t ip_version;
	uint8_t ip_hl;
	uint8_t tcp_hl;

	uint32_t parsed_len;
	uint32_t payload_len;
	uint32_t captured_payload_len;
	uint32_t real_payload_len;

	if (caplen < sizeof(eth_hdr))
		return;

	eth = (const eth_hdr*)packet;
	ether_type = ntohs(eth->ether_type);
	if (ether_type != ETHERTYPE_IPV4)
		return;

	if (caplen < sizeof(eth_hdr) + sizeof(ipv4_hdr))
		return;

	ip = (const ipv4_hdr*)(packet + sizeof(eth_hdr));

	ip_version = ip->vhl >> 4;
	ip_hl = (ip->vhl & 0x0F) * 4;

	if (ip_version != 4)
		return;
	if (ip_hl < 20)
		return;
	if (caplen < sizeof(eth_hdr) + ip_hl)
		return;
	if (ip->protocol != IPV4_PROTOCOL_TCP)
		return;

	frag_off = ntohs(ip->frag_off);
	if ((frag_off & 0x1FFF) != 0)
		return;

	ip_total_len = ntohs(ip->total_len);
	if (ip_total_len < ip_hl + 20)
		return;

	if (caplen < sizeof(eth_hdr) + ip_hl + sizeof(tcp_hdr))
		return;

	tcp = (const tcp_hdr*)(packet + sizeof(eth_hdr) + ip_hl);

	tcp_hl = ((tcp->off_reserved >> 4) & 0x0F) * 4;
	if (tcp_hl < 20)
		return;
	if (ip_total_len < ip_hl + tcp_hl)
		return;
	if (caplen < sizeof(eth_hdr) + ip_hl + tcp_hl)
		return;

	payload = packet + sizeof(eth_hdr) + ip_hl + tcp_hl;
	payload_len = ip_total_len - ip_hl - tcp_hl;

	parsed_len = sizeof(eth_hdr) + ip_hl + tcp_hl;
	captured_payload_len = caplen - parsed_len;
	real_payload_len = (payload_len < captured_payload_len)
		? payload_len
		: captured_payload_len;

	sport = ntohs(tcp->sport);
	dport = ntohs(tcp->dport);

	print_mac(eth->smac);
	printf(" -> ");
	print_mac(eth->dmac);
	printf(", ");

	print_ip(ip->ip_src);
	printf(":%u -> ", sport);

	print_ip(ip->ip_dst);
	printf(":%u,\n", dport);

	print_payload_style(payload, real_payload_len);
	printf("\n");
}

int main(int argc, char* argv[]) {
	if (!parse(&param, argc, argv))
		return -1;

	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t* pcap = pcap_open_live(param.dev_, BUFSIZ, 1, 1000, errbuf);
	if (pcap == NULL) {
		fprintf(stderr, "pcap_open_live(%s) return null - %s\n", param.dev_, errbuf);
		return -1;
	}

	while (true) {
		struct pcap_pkthdr* header;
		const u_char* packet;
		int res = pcap_next_ex(pcap, &header, &packet);
		if (res == 0) continue;
		if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
			printf("pcap_next_ex return %d(%s)\n", res, pcap_geterr(pcap));
			break;
		}

		handle_packet(packet, header->caplen);
	}

	pcap_close(pcap);
	return 0;
}
