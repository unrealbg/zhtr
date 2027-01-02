#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <time.h>
#include <poll.h>
#define MAX_HOPS 30
#define TIMEOUT_MS 2000
#define BUFFER_SIZE 4096
#define PROTO_ICMP "--icmp"
#define PROTO_TCP "--tcp"
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_ACK 0x10
#define TCP_FLAG_RST 0x04
#define PROTO_UDP "--udp"
#define UDP_BASE_PORT 33434

struct IcmpEchoHeader
{
	uint8_t type;
	uint8_t code;
	uint16_t checksum;
	uint16_t identifier;
	uint16_t seq_number;
};

struct TcpHeader
{
	uint16_t source_port;
	uint16_t destination_port;
	uint32_t seq_number;
	uint32_t ack_number;
	uint8_t data_offset_reserved;
	uint8_t tcp_flags;
	uint16_t window;
	uint16_t checksum;
	uint16_t urgent_pointer;
};


struct TcpPseudoHeader
{
	uint32_t source_ip;
	uint32_t destination_ip;
	uint8_t zero;
	uint8_t protocol;
	uint16_t tcp_length;
};

/**
 * @brief Събира две 16-битови числа, като обработва преноса,
 * ако резултатът надвиши 16 бита.
 *
 * @param a Първото число.
 * @param b Второто число.
 * @return Полученият 16-битов резултат.
 */
uint16_t Combine16bit(uint16_t a, uint16_t b)
{
	uint32_t sum = (uint32_t)a + (uint32_t)b;

	while (sum >> 16)
	{
		uint32_t carry = sum >> 16;
		uint32_t remainder = sum & 0xFFFF;
		sum = remainder + carry;
	}

	return (uint16_t)sum;
}

/**
 * @brief Изчислява контролната сума на TCP заявката,
 * като използва TCP заглавието и псевдозаглавието.
 *
 * @param pseudo Указтел към псевдозаглавието.
 * @param tcp Указател към TCP заглавието.
 * @return Контролна сума в локален байтов ред.
 */
uint16_t CalculateTcpChecksum(const struct TcpPseudoHeader* pseudo, const struct TcpHeader* tcp)
{
	unsigned char buffer[sizeof(struct TcpPseudoHeader) + sizeof(struct TcpHeader)];

	memcpy(buffer, pseudo, sizeof(*pseudo));

	memcpy(buffer + sizeof(*pseudo), tcp, sizeof(*tcp));

	uint16_t sum = 0;

	for (size_t i = 0; i < sizeof(buffer); i += 2)
	{
		uint16_t word = (uint16_t)buffer[i] << 8;

		if (i + 1 < sizeof(buffer))
		{
			word |= buffer[i + 1];
		}

		sum = Combine16bit(sum, word);
	}

	return (uint16_t)~sum;


}

/**
 * @brief Изчислява контролната сума на ICMP съобщението.
 *
 * Събира байтовете по двойки като 16-битови числа
 * и накрая инвертира получената сума.
 *
 * @param strc Указател към ICMP заглавието.
 * @param count Брой байтове за обработване.
 * @return Контролна сума в локален байтов ред.
 */
uint16_t CalculateIcmpChecksum(const struct IcmpEchoHeader* strc, size_t count)
{
	const unsigned char* bytes = (const unsigned char*)strc;

	uint16_t sum = 0;

	for (size_t i = 0; i < count; i += 2)
	{
		uint16_t num = (uint16_t)bytes[i] << 8;

		if (i + 1 < count)
		{
			num |= bytes[i + 1];
		}

		sum = Combine16bit(sum, num);
	}

	uint16_t checksum = ~sum;

	return checksum;
}

/**
 * @brief Проверява формата на подадения IPv4 адрес.
 *
 * @param args Текстов низ с IP адреса.
 * @return 1 при правилен формат и 0 при невалиден адрес.
 */
int CheckIp(const char* args)
{
	int dots = 0;
	int digits = 0;
	int number = 0;
	int digit = 0;

	for (int i = 0; args[i] != '\0'; i++)
	{
		if (args[i] >= '0' && args[i] <= '9')
		{
			digits++;

			digit = args[i] - '0';
			number = number * 10 + digit;

			if (digits > 3)
			{
				return 0;
			}

			continue;
		}
		else if (args[i] == '.')
		{
			if (digits == 0)
			{
				return 0;
			}

			if (number > 255)
			{
				return 0;
			}

			number = 0;

			dots = dots + 1;
			digits = 0;
		}
		else
		{
			return 0;
		}
	}

	if (dots != 3 || digits == 0)
	{
		return 0;
	}

	if (number > 255)
	{
		return 0;
	}

	return 1;
}

/**
 * @brief Изчислява разликата между два момента от време.
 *
 * @param start Начален момент.
 * @param end Краен момент.
 * @return Изминалото време в милисекунди.
 */
double CalculateElapsedMs(struct timespec start, struct timespec end)
{
	double seconds = end.tv_sec - start.tv_sec;
	double nanoseconds = end.tv_nsec - start.tv_nsec;

	double seconds_ms = seconds * 1000;
	double nanoseconds_ms = nanoseconds / 1000000;

	double elapsed_ms = seconds_ms + nanoseconds_ms;

	return elapsed_ms;
}

/**
 * @brief Подготвя ICMP заявката за изпращане,
 * като сменя поредния номер и преизчислява контролната сума.
 *
 * @param header Указател към ICMP заглавието.
 * @param seq_number Новият пореден номер на заявката.
 */
void PrepareIcmpProbe(struct IcmpEchoHeader* header, uint16_t seq_number)
{
	header->seq_number = htons(seq_number);
	header->checksum = 0;

	uint16_t checksum = CalculateIcmpChecksum(header, sizeof(*header));

	header->checksum = htons(checksum);
}

/**
 * @brief Обединява два последователни байта в едно 16-битово число.
 *
 * Преди извикването трябва да е проверена дължината на масива.
 *
 * @param buffer Масив с байтовете.
 * @param offset Позиция на първия байт.
 * @return Полученото число в локален байтов ред.
 */
uint16_t ReadUint16(const unsigned char* buffer, int offset)
{
	uint8_t first_byte = buffer[offset];
	uint8_t second_byte = buffer[offset + 1];

	uint16_t result = (first_byte << 8) | second_byte;

	return result;
}

/**
 * @brief Обединява четири последователни байта в едно 32-битово число.
 *
 * Преди извикването трябва да е проверена дължината на масива.
 *
 * @param buffer Масив с байтовете.
 * @param offset Позиция на първия байт.
 * @return Полученото число в локален байтов ред.
 */
uint32_t ReadUint32(const unsigned char* buffer, int offset)
{
	uint32_t first_byte = buffer[offset];
	uint32_t second_byte = buffer[offset + 1];
	uint32_t third_byte = buffer[offset + 2];
	uint32_t fourth_byte = buffer[offset + 3];

	uint32_t result = (first_byte << 24) | (second_byte << 16) | (third_byte << 8) | fourth_byte;

	return result;
}

/**
 * @brief Проверява дали полученият TCP отговор е за нашата SYN заявка.
 *
 * Проверява IP адресите, портовете, ACK номера и TCP флаговете.
 *
 * @param buffer Полученият IPv4 пакет.
 * @param received_bytes Брой получени байтове.
 * @param tcp Указател към изпратеното TCP заглавие.
 * @param source_ip Локален IP адрес в мрежов байтов ред.
 * @param destination_ip IP адрес на дестинацията в мрежов байтов ред.
 * @return 1 ако отговорът е за нашата заявка, в противен случай 0.
 */
int MatchTcpReply(
	const unsigned char* buffer,
	ssize_t received_bytes,
	const struct TcpHeader* tcp,
	uint32_t source_ip,
	uint32_t destination_ip)
{
	if (received_bytes < 20 || (buffer[0] >> 4) != 4)
	{
		return 0;
	}

	int ip_header_length = (buffer[0] & 0x0F) * 4;

	if (ip_header_length < 20 ||
		received_bytes < ip_header_length + 20 ||
		buffer[9] != IPPROTO_TCP)
	{
		return 0;
	}

	if ((ReadUint16(buffer, 6) & 0x1FFF) != 0)
	{
		return 0;
	}

	int tcp_header_length =
		(buffer[ip_header_length + 12] >> 4) * 4;

	if (tcp_header_length < 20 ||
		received_bytes < ip_header_length + tcp_header_length)
	{
		return 0;
	}

	uint32_t received_source_ip;
	uint32_t received_destination_ip;

	memcpy(&received_source_ip, &buffer[12], 4);
	memcpy(&received_destination_ip, &buffer[16], 4);

	uint16_t received_source_port = ReadUint16(buffer, ip_header_length);
	uint16_t received_destination_port = ReadUint16(buffer, ip_header_length + 2);
	uint32_t received_ack_number = ReadUint32(buffer, ip_header_length + 8);
	uint8_t received_flags = buffer[ip_header_length + 13];

	if (received_source_ip != destination_ip || received_destination_ip != source_ip || received_source_port != ntohs(tcp->destination_port) || received_destination_port != ntohs(tcp->source_port) || received_ack_number != ntohl(tcp->seq_number) + 1u)
	{
		return 0;
	}

	uint8_t flags = received_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_RST);

	if (flags == (TCP_FLAG_SYN | TCP_FLAG_ACK) || flags == (TCP_FLAG_RST | TCP_FLAG_ACK))
	{
		return 1;
	}

	return 0;
}

/**
 * @brief Проверява дали полученият ICMP Echo Reply
 * е отговор на нашата заявка.
 *
 * Дължината на IP и ICMP заглавията трябва да е проверена предварително.
 *
 * @param buffer Полученият пакет.
 * @param ip_header_length Размер на IP заглавието в байтове.
 * @param identifier Идентификатор на заявката.
 * @param seq_number Пореден номер на заявката.
 * @param sender_address IP адрес на подателя.
 * @param destination_address IP адрес на дестинацията.
 * @return 1 при съвпадение и 0 при несъвпадение.
 */
int MatchEchoReply(const unsigned char* buffer, int ip_header_length, uint16_t identifier, uint16_t seq_number, struct in_addr sender_address, struct in_addr destination_address)
{
	uint16_t received_identifier = ReadUint16(buffer, ip_header_length + 4);

	uint16_t received_seq_number = ReadUint16(buffer, ip_header_length + 6);

	if (identifier == received_identifier && seq_number == received_seq_number && sender_address.s_addr == destination_address.s_addr)
	{
		return 1;
	}

	return 0;
}

/**
 * @brief Проверява дали ICMP Time Exceeded е получен
 * в резултат на изпратената от нас ICMP заявка.
 *
 * Проверката се прави чрез оригиналния пакет,
 * който се съдържа в ICMP отговора.
 *
 * @param buffer Полученият пакет.
 * @param received_bytes Брой получени байтове.
 * @param ip_header_length Размер на външното IP заглавие.
 * @param identifier Идентификатор на нашата заявка.
 * @param seq_number Пореден номер на заявката.
 * @param destination_address IP адрес на дестинацията.
 * @return 1 при съвпадение, 0 при несъвпадение или невалидни данни.
 */
int MatchTimeExceeded(const unsigned char* buffer, ssize_t received_bytes, int ip_header_length, uint16_t identifier, uint16_t seq_number, struct in_addr destination_address)
{
	ssize_t remaining_bytes = received_bytes - ip_header_length;

	if (remaining_bytes < 28)
	{
		return 0;
	}

	int original_ip_offset = ip_header_length + 8;

	if ((buffer[original_ip_offset] >> 4) != 4)
	{
		return 0;
	}

	uint16_t original_fragment_offset = ReadUint16(buffer, original_ip_offset + 6) & 0x1FFF;

	if (original_fragment_offset != 0)
	{
		return 0;
	}

	int original_ip_header_length = buffer[original_ip_offset] & 15;

	original_ip_header_length *= 4;

	if (original_ip_header_length < 20)
	{
		return 0;
	}

	int required_bytes = original_ip_offset + original_ip_header_length + 8;

	if (received_bytes < required_bytes)
	{
		return 0;
	}

	int original_icmp_offset = original_ip_offset + original_ip_header_length;

	uint8_t original_protocol = buffer[original_ip_offset + 9];

	uint8_t original_icmp_type = buffer[original_icmp_offset];
	uint8_t original_icmp_code = buffer[original_icmp_offset + 1];

	uint16_t original_identifier = ReadUint16(buffer, original_icmp_offset + 4);

	uint16_t original_received_seq_number = ReadUint16(buffer, original_icmp_offset + 6);

	struct in_addr original_destination;

	memcpy(&original_destination.s_addr, &buffer[original_ip_offset + 16], 4);

	if (identifier == original_identifier && seq_number == original_received_seq_number && original_protocol == 1 && original_icmp_type == 8 && original_icmp_code == 0
		&& original_destination.s_addr == destination_address.s_addr)
	{
		return 1;
	}

	return 0;
}

/**
 * @brief Проверява дали ICMP Time Exceeded се отнася
 * за изпратената от нас TCP заявка.
 *
 * Извлича данните от оригиналния пакет и ги сравнява
 * с тези на нашата заявка.
 *
 * @param buffer Полученият пакет.
 * @param received_bytes Брой получени байтове.
 * @param ip_header_length Размер на външното IP заглавие.
 * @param tcp Указател към изпратеното TCP заглавие.
 * @param source_ip Локален IP адрес в мрежов байтов ред.
 * @param destination_ip IP адрес на дестинацията в мрежов байтов ред.
 * @return 1 при съвпадение, в противен случай 0.
 */
int MatchTcpTimeExceeded(
	const unsigned char* buffer,
	ssize_t received_bytes,
	int ip_header_length,
	const struct TcpHeader* tcp,
	uint32_t source_ip,
	uint32_t destination_ip)
{
	if (ip_header_length < 20 ||
		received_bytes - ip_header_length < 28)
	{
		return 0;
	}

	int original_ip_offset = ip_header_length + 8;

	if ((buffer[original_ip_offset] >> 4) != 4)
	{
		return 0;
	}

	int original_ip_header_length =
		(buffer[original_ip_offset] & 0x0F) * 4;

	if (original_ip_header_length < 20)
	{
		return 0;
	}

	int original_tcp_offset =
		original_ip_offset + original_ip_header_length;

	if (received_bytes < original_tcp_offset + 8)
	{
		return 0;
	}

	if (buffer[original_ip_offset + 9] != IPPROTO_TCP)
	{
		return 0;
	}

	if ((ReadUint16(buffer, original_ip_offset + 6) & 0x1FFF) != 0)
	{
		return 0;
	}

	uint32_t original_source_ip;
	uint32_t original_destination_ip;

	memcpy(&original_source_ip, &buffer[original_ip_offset + 12], 4);
	memcpy(&original_destination_ip, &buffer[original_ip_offset + 16], 4);

	uint16_t original_source_port = ReadUint16(buffer, original_tcp_offset);
	uint16_t original_destination_port = ReadUint16(buffer, original_tcp_offset + 2);
	uint32_t original_seq_number = ReadUint32(buffer, original_tcp_offset + 4);

	if (original_source_ip == source_ip && original_destination_ip == destination_ip && original_source_port == ntohs(tcp->source_port) && original_destination_port == ntohs(tcp->destination_port) && original_seq_number == ntohl(tcp->seq_number))
	{
		return 1;
	}

	return 0;
}

/**
 * @brief Намира локалния IP адрес, който ще се използва
 * при изпращане на пакет към дадената дестинация.
 *
 * За целта използва UDP сокет.
 *
 * @param destination Адрес на дестинацията.
 * @param source_ip Указател, в който се записва намереният IP адрес
 * в мрежов байтов ред.
 * @return 0 при успех и -1 при грешка.
 */
int GetSourceIp(const struct sockaddr_in* destination, uint32_t* source_ip)
{
	int udp_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

	if (udp_socket == -1)
	{
		return -1;
	}

	struct sockaddr_in remote = *destination;
	remote.sin_port = htons(443);

	if (connect(udp_socket, (struct sockaddr*)&remote,
		sizeof(remote)) == -1)
	{
		close(udp_socket);
		return -1;
	}

	struct sockaddr_in local = { 0 };
	socklen_t local_length = sizeof(local);

	if (getsockname(udp_socket, (struct sockaddr*)&local,
		&local_length) == -1)
	{
		close(udp_socket);
		return -1;
	}

	*source_ip = local.sin_addr.s_addr;

	close(udp_socket);
	return 0;
}

/**
 * @brief Изчаква отговор на изпратената TCP заявка.
 *
 * Чрез poll() следи едновременно TCP и ICMP сокетите.
 * Пропуска пакетите, които не са за нашата заявка.
 *
 * @param tcp_socket TCP сокет.
 * @param icmp_socket ICMP сокет.
 * @param tcp Указател към изпратеното TCP заглавие.
 * @param source_ip Локален IP адрес в мрежов байтов ред.
 * @param destination_ip IP адрес на дестинацията в мрежов байтов ред.
 * @param start_time Момент на изпращане на заявката.
 * @param reply_address Тук се записва IP адресът на подателя на отговора.
 * @param rtt Тук се записва времето за отговор в милисекунди.
 * @return 0 при timeout, 1 при Time Exceeded,
 * 2 при достигната дестинация и -1 при грешка.
 */
int WaitForTcpProbe(int tcp_socket, int icmp_socket, const struct TcpHeader* tcp, uint32_t source_ip, uint32_t destination_ip, struct timespec start_time, struct in_addr* reply_address, double* rtt)
{
	struct pollfd sockets[2] =
	{
		{ .fd = tcp_socket, .events = POLLIN },
		{ .fd = icmp_socket, .events = POLLIN }
	};

	while (1)
	{
		struct timespec current_time;

		if (clock_gettime(CLOCK_MONOTONIC, &current_time) == -1)
		{
			return -1;
		}

		double remaining_ms = TIMEOUT_MS - CalculateElapsedMs(start_time, current_time);

		if (remaining_ms <= 0)
		{
			return 0;
		}

		int ready = poll(sockets, 2, (int)remaining_ms + 1);

		if (ready == -1)
		{
			if (errno == EINTR)
			{
				continue;
			}

			return -1;
		}

		if (ready == 0)
		{
			return 0;
		}

		for (int i = 0; i < 2; i++)
		{
			if (sockets[i].revents & (POLLERR | POLLHUP | POLLNVAL))
			{
				if (!(sockets[i].revents & POLLIN))
				{
					errno = EIO;
					return -1;
				}
			}

			if (!(sockets[i].revents & POLLIN))
			{
				continue;
			}

			unsigned char buffer[BUFFER_SIZE];

			struct sockaddr_in sender = { 0 };
			socklen_t sender_length = sizeof(sender);

			ssize_t received_bytes = recvfrom(sockets[i].fd, buffer, sizeof(buffer), MSG_DONTWAIT, (struct sockaddr*)&sender, &sender_length);

			if (received_bytes == -1)
			{
				if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
				{
					continue;
				}

				return -1;
			}

			struct timespec end_time;

			if (clock_gettime(CLOCK_MONOTONIC, &end_time) == -1)
			{
				return -1;
			}

			double elapsed = CalculateElapsedMs(start_time, end_time);

			if (elapsed >= TIMEOUT_MS)
			{
				return 0;
			}

			int result = 0;

			if (i == 0)
			{
				if (MatchTcpReply(buffer, received_bytes, tcp, source_ip, destination_ip))
				{
					result = 2;
				}
			}
			else
			{
				if (received_bytes < 20 || (buffer[0] >> 4) != 4)
				{
					continue;
				}

				int ip_length = (buffer[0] & 0x0F) * 4;

				if (ip_length >= 20 && received_bytes >= ip_length + 8 && buffer[9] == IPPROTO_ICMP && buffer[ip_length] == 11 && buffer[ip_length + 1] == 0)
				{
					if (MatchTcpTimeExceeded(buffer, received_bytes, ip_length, tcp, source_ip, destination_ip))
					{
						result = 1;
					}
				}
			}

			if (result != 0)
			{
				*reply_address = sender.sin_addr;
				*rtt = elapsed;

				return result;
			}
		}
	}
}

/**
 * @brief Проследява маршрута до даден IP адрес чрез TCP.
 *
 * Изпраща TCP SYN пакети, като постепенно увеличава TTL.
 * Принтира IP адресите на маршрутизаторите и времето за отговор.
 * Спира при достигане на дестинацията или максималния брой преходи.
 *
 * @param destination Адрес на дестинацията.
 * @return 0 при нормално приключване, 1 при грешка.
 */
int TraceTcp(struct sockaddr_in destination)
{
	struct TcpHeader tcpHeader = {
				.source_port = htons(45000),
				.destination_port = htons(443),
				.seq_number = htonl(1),
				.ack_number = htonl(0),
				.data_offset_reserved = 0x50,
				.tcp_flags = TCP_FLAG_SYN,
				.window = htons(65535),
				.checksum = 0,
				.urgent_pointer = htons(0)
	};

	uint32_t source_ip = 0;

	if (GetSourceIp(&destination, &source_ip) == -1)
	{
		printf("Error: Failed to determine source IP.\n");
		return 1;
	}

	struct TcpPseudoHeader pseudoHeader = {
		.source_ip = source_ip,
		.destination_ip = destination.sin_addr.s_addr,
		.zero = 0,
		.protocol = IPPROTO_TCP,
		.tcp_length = htons(sizeof(struct TcpHeader))
	};

	int tcp_socket = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);

	if (tcp_socket == -1)
	{
		printf("Error: %s\n", strerror(errno));
		return 1;
	}

	int icmp_socket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

	if (icmp_socket == -1)
	{
		printf("Error: %s\n", strerror(errno));
		close(tcp_socket);
		return 1;
	}

	struct timeval timeout;

	timeout.tv_sec = 2;
	timeout.tv_usec = 0;

	if (setsockopt(tcp_socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1)
	{
		printf("Error: %s\n", strerror(errno));
		close(icmp_socket);
		close(tcp_socket);
		return 1;
	}

	if (setsockopt(icmp_socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1)
	{
		printf("Error: %s\n", strerror(errno));
		close(icmp_socket);
		close(tcp_socket);
		return 1;
	}

	int destination_reached = 0;

	for (int ttl = 1; ttl <= MAX_HOPS; ttl++)
	{
		tcpHeader.seq_number = htonl((uint32_t)ttl);
		tcpHeader.checksum = 0;
		tcpHeader.checksum = htons(CalculateTcpChecksum(&pseudoHeader, &tcpHeader));

		if (setsockopt(tcp_socket, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) == -1)
		{
			printf("Error: %s\n", strerror(errno));
			close(icmp_socket);
			close(tcp_socket);
			return 1;
		}



		struct timespec start_time;

		if (clock_gettime(CLOCK_MONOTONIC, &start_time) == -1)
		{
			close(icmp_socket);
			close(tcp_socket);
			return 1;
		}

		ssize_t sent_bytes = sendto(tcp_socket, &tcpHeader, sizeof(tcpHeader), 0, (struct sockaddr*)&destination, sizeof(destination));

		if (sent_bytes == -1)
		{
			printf("Error: %s\n", strerror(errno));
			close(icmp_socket);
			close(tcp_socket);
			return 1;
		}

		struct in_addr reply_address = { 0 };
		double rtt = 0;

		int probe_result = WaitForTcpProbe(
			tcp_socket,
			icmp_socket,
			&tcpHeader,
			source_ip,
			destination.sin_addr.s_addr,
			start_time,
			&reply_address,
			&rtt
		);

		if (probe_result == -1)
		{
			printf("Error: %s\n", strerror(errno));
			close(icmp_socket);
			close(tcp_socket);
			return 1;
		}

		if (probe_result == 0)
		{
			printf("%2d   *\n", ttl);
		}
		else
		{
			char reply_ip[INET_ADDRSTRLEN];

			if (inet_ntop(AF_INET, &reply_address, reply_ip,
				sizeof(reply_ip)) == NULL)
			{
				close(icmp_socket);
				close(tcp_socket);
				return 1;
			}

			printf("%2d   %-15s   %.3f ms\n", ttl, reply_ip, rtt);

			if (probe_result == 2)
			{
				destination_reached = 1;
				break;
			}
		}
	}

	if (destination_reached == 1)
	{
		printf("Destination reached.\n");
	}
	else
	{
		printf("Maximum hop limit reached.\n");
	}
	close(icmp_socket);
	close(tcp_socket);

	return 0;
}

/**
 * @brief Проследява маршрута до даден IP адрес чрез ICMP.
 *
 * Изпраща ICMP Echo Request пакети с постепенно увеличаване на TTL.
 * При получен отговор принтира IP адреса и времето за отговор,
 * а при липса на отговор принтира звездичка.
 *
 * @param destination Адрес на дестинацията.
 * @return 0 при нормално приключване, 1 при грешка.
 */
int TraceIcmp(struct sockaddr_in destination)
{
	uint16_t identifier = (uint16_t)(getpid() & 0xFFFF);
	uint16_t seq_number = 0;

	struct IcmpEchoHeader icmoEchoHeader =
	{
		.type = 8,
		.code = 0,
		.checksum = 0,
		.identifier = htons(identifier),
		.seq_number = 0
	};

	int raw_socket;
	raw_socket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

	if (raw_socket < 0)
	{
		printf(" %s\n", strerror(errno));
		exit(EXIT_FAILURE);
	}
	else
	{
		int destination_reached = 0;

		for (int ttl = 1; ttl <= MAX_HOPS; ttl++)
		{
			int ttl_result = setsockopt(raw_socket, IPPROTO_IP,
				IP_TTL, &ttl, sizeof(ttl));

			if (ttl_result == -1)
			{
				printf(" %s\n", strerror(errno));
				close(raw_socket);
				return 1;
			}

			struct timespec start_time;
			struct timespec end_time;

			seq_number++;
			PrepareIcmpProbe(&icmoEchoHeader, seq_number);

			if (clock_gettime(CLOCK_MONOTONIC, &start_time) == -1)
			{
				printf("Error: %s\n", strerror(errno));
				close(raw_socket);
				return 1;
			}


			ssize_t sent_bytes = sendto(raw_socket, &icmoEchoHeader, sizeof(icmoEchoHeader), 0, (struct sockaddr*)&destination, sizeof(destination));

			if (sent_bytes == -1)
			{
				printf(" %s\n", strerror(errno));
				close(raw_socket);
				return 1;
			}
			else
			{
				while (1)
				{
					struct timespec current_time;

					if (clock_gettime(CLOCK_MONOTONIC, &current_time) == -1)
					{
						printf("Error: %s\n", strerror(errno));
						close(raw_socket);
						return 1;
					}

					double elapsed_ms = CalculateElapsedMs(start_time, current_time);

					double remaining_ms = TIMEOUT_MS - elapsed_ms;

					if (remaining_ms <= 0)
					{
						printf("%2d   *\n", ttl);
						break;
					}

					long remaining_us = (long)(remaining_ms * 1000);

					if (remaining_us <= 0)
					{
						printf("%2d   *\n", ttl);
						break;
					}

					struct timeval receive_timeout;

					receive_timeout.tv_sec = remaining_us / 1000000;
					receive_timeout.tv_usec = remaining_us % 1000000;

					int receive_timeout_result = setsockopt(
						raw_socket,
						SOL_SOCKET,
						SO_RCVTIMEO,
						&receive_timeout,
						sizeof(receive_timeout));

					if (receive_timeout_result == -1)
					{
						printf("Error: %s\n", strerror(errno));
						close(raw_socket);
						return 1;
					}

					unsigned char buffer[BUFFER_SIZE];
					struct sockaddr_in sender = { 0 };
					socklen_t sender_length = sizeof(sender);
					ssize_t received_bytes = recvfrom(raw_socket, buffer, sizeof(buffer), 0, (struct sockaddr*)&sender, &sender_length);

					if (received_bytes == -1)
					{
						if (errno == EAGAIN || errno == EWOULDBLOCK)
						{
							printf("%2d   *\n", ttl);
							break;
						}

						printf(" %s\n", strerror(errno));
						close(raw_socket);
						return 1;
					}

					if (clock_gettime(CLOCK_MONOTONIC, &end_time) == -1)
					{
						printf("Error: %s\n", strerror(errno));
						close(raw_socket);
						return 1;
					}

					double rtt = CalculateElapsedMs(start_time, end_time);

					if (rtt >= TIMEOUT_MS)
					{
						printf("%2d   *\n", ttl);
						break;
					}

					char sender_ip[INET_ADDRSTRLEN];
					if (inet_ntop(AF_INET, &sender.sin_addr, sender_ip, sizeof(sender_ip)) == NULL)
					{
						printf(" %s\n", strerror(errno));
						close(raw_socket);
						return 1;
					}

					if (received_bytes < 20)
					{
						printf("Error: IPv4 header is too short.\n");
						continue;
					}

					if ((buffer[0] >> 4) != 4)
					{
						continue;
					}

					uint16_t fragment_offset = ReadUint16(buffer, 6) & 0x1FFF;

					if (fragment_offset != 0)
					{
						continue;
					}

					int ip_header_length = 0;

					ip_header_length = buffer[0] & 15;

					ip_header_length *= 4;

					if (ip_header_length < 20)
					{
						printf("Error: Invalid IPv4 header length.\n");
						continue;
					}

					ssize_t remaining_bytes = received_bytes - ip_header_length;

					if (remaining_bytes < 8)
					{
						printf("Error: ICMP header is too short.\n");
						continue;
					}

					uint8_t icmp_type = buffer[ip_header_length];
					uint8_t icmp_code = buffer[ip_header_length + 1];

					if (icmp_type == 0 && icmp_code == 0)
					{
						if (MatchEchoReply(buffer, ip_header_length, identifier, seq_number, sender.sin_addr, destination.sin_addr))
						{
							printf("%2d   %-15s   %.3f ms\n", ttl, sender_ip, rtt);
							destination_reached = 1;
							break;
						}
					}
					else if (icmp_type == 11 && icmp_code == 0)
					{
						if (MatchTimeExceeded(buffer, received_bytes, ip_header_length, identifier, seq_number,
							destination.sin_addr))
						{
							printf("%2d   %-15s   %.3f ms\n", ttl, sender_ip, rtt);
							break;
						}
					}
				}
			}

			if (destination_reached == 1)
			{
				break;
			}
		}

		if (destination_reached == 1)
		{
			printf("Destination reached.\n");
		}
		else
		{
			printf("Maximum hop limit reached.\n");
		}

		int close_result = close(raw_socket);

		if (close_result < 0)
		{
			printf(" %s\n", strerror(errno));
			return 1;
		}
	}

	return 0;
}

/**
 * @brief Проверява дали ICMP съобщението се отнася
 *        за изпратената UDP заявка.
 * @return 0 при несъвпадение, 1 при Time Exceeded,
 *         2 при достигане на дестинацията.
 */
int MatchUdpIcmpReply(const unsigned char* buffer, ssize_t received_bytes,uint16_t source_port, uint16_t destination_port, struct in_addr destination_address, struct in_addr sender_address)
{
	if (received_bytes < 20 || (buffer[0] >> 4) != 4)
	{
		return 0;
	}

	int outer_ip_length = (buffer[0] & 15) * 4;

	if (outer_ip_length < 20 || received_bytes < outer_ip_length + 8 + 20 + 8 || buffer[9] != IPPROTO_ICMP || (ReadUint16(buffer, 6) & 0x1FFF) != 0)
	{
		return 0;
	}

	uint8_t type = buffer[outer_ip_length];
	uint8_t code = buffer[outer_ip_length + 1];

	if (!((type == 11 && code == 0) || (type == 3 && code == 3)))
	{
		return 0;
	}

	int inner_ip_offset = outer_ip_length + 8;

	if ((buffer[inner_ip_offset] >> 4) != 4)
	{
		return 0;
	}

	int inner_ip_length = (buffer[inner_ip_offset] & 15) * 4;

	if (inner_ip_length < 20 || received_bytes < inner_ip_offset + inner_ip_length + 8 || buffer[inner_ip_offset + 9] != IPPROTO_UDP || (ReadUint16(buffer, inner_ip_offset + 6) & 0x1FFF) != 0)
	{
		return 0;
	}

	if (memcmp(buffer + inner_ip_offset + 16, &destination_address.s_addr, 4) != 0)
	{
		return 0;
	}

	int udp_offset = inner_ip_offset + inner_ip_length;

	if (ReadUint16(buffer, udp_offset) != source_port || ReadUint16(buffer, udp_offset + 2) != destination_port)
	{
		return 0;
	}

	if (type == 11 && code == 0)
	{
		return 1;
	}

	if (type == 3 && code == 3 && sender_address.s_addr == destination_address.s_addr)
	{
		return 2;
	}

	return 0;
}

/**
 * @brief Изчаква ICMP отговор на UDP заявка.
 * @return 0 при изтекло време, 1 при междинен възел,
 *         2 при достигната дестинация, -1 при грешка.
 */
int WaitForUdpProbe(int icmp_socket,
	uint16_t source_port, uint16_t destination_port,
	struct in_addr destination_address,
	struct timespec start_time,
	struct in_addr* reply_address, double* rtt)
{
	struct pollfd socket_info = {
		.fd = icmp_socket,
		.events = POLLIN
	};

	while (1)
	{
		struct timespec current_time;
		if (clock_gettime(CLOCK_MONOTONIC, &current_time) == -1)
		{
			return -1;
		}

		double remaining_ms = TIMEOUT_MS - CalculateElapsedMs(start_time, current_time);

		if (remaining_ms <= 0)
		{
			 return 0;
		}

		int ready = poll(&socket_info, 1, (int)remaining_ms + 1);

		if (ready == -1)
		{
			if (errno == EINTR) 
			{
				continue;
			}

			return -1;
		}

		if (ready == 0)
		{
			return 0;
		}

		if (!(socket_info.revents & POLLIN))
		{
			if (socket_info.revents & (POLLERR | POLLHUP | POLLNVAL))
			{
				errno = EIO;
				return -1;
			}
			continue;
		}

		unsigned char buffer[BUFFER_SIZE];
		struct sockaddr_in sender = { 0 };
		socklen_t sender_length = sizeof(sender);

		ssize_t received_bytes = recvfrom(icmp_socket, buffer, sizeof(buffer), MSG_DONTWAIT, (struct sockaddr*)&sender, &sender_length);

		if (received_bytes == -1)
		{
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			{
				continue;
			}

			return -1;
		}

		struct timespec end_time;
		if (clock_gettime(CLOCK_MONOTONIC, &end_time) == -1)
		{
			return -1;
		}

		double elapsed = CalculateElapsedMs(start_time, end_time);
		if (elapsed >= TIMEOUT_MS)
		{
			return 0;
		}

		int result = MatchUdpIcmpReply(buffer, received_bytes, source_port, destination_port, destination_address, sender.sin_addr);

		if (result != 0)
		{
			*reply_address = sender.sin_addr;
			*rtt = elapsed;
			return result;
		}
	}
}

/**
 * @brief Проследява маршрут чрез UDP заявки и ICMP отговори.
 * @param destination IPv4 адрес на крайната дестинация.
 * @return 0 при успех, 1 при грешка.
 */
int TraceUdp(struct sockaddr_in destination)
{
	int udp_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (udp_socket < 0)
	{
		perror("UDP socket");
		return 1;
	}

	int icmp_socket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (icmp_socket < 0)
	{
		perror("ICMP socket");
		close(udp_socket);
		return 1;
	}

	struct sockaddr_in source = { 0 };
	source.sin_family = AF_INET;
	source.sin_addr.s_addr = htonl(INADDR_ANY);
	source.sin_port = htons(0);

	if (bind(udp_socket, (struct sockaddr*)&source, sizeof(source)) < 0)
	{
		perror("bind");
		close(icmp_socket);
		close(udp_socket);
		return 1;
	}

	socklen_t source_length = sizeof(source);
	if (getsockname(udp_socket, (struct sockaddr*)&source, &source_length) < 0)
	{
		perror("getsockname");
		close(icmp_socket);
		close(udp_socket);
		return 1;
	}

	uint16_t source_port = ntohs(source.sin_port);

	int reached = 0;

	for (int ttl = 1; ttl <= MAX_HOPS; ttl++)
	{
		if (setsockopt(udp_socket, IPPROTO_IP, IP_TTL,
			&ttl, sizeof(ttl)) < 0)
		{
			perror("setsockopt IP_TTL");
			close(icmp_socket);
			close(udp_socket);
			return 1;
		}

		uint16_t destination_port = UDP_BASE_PORT + ttl - 1;
		destination.sin_port = htons(destination_port);
		unsigned char payload = 0;

		struct timespec start_time;
		if (clock_gettime(CLOCK_MONOTONIC, &start_time) == -1)
		{
			perror("clock_gettime");
			close(icmp_socket);
			close(udp_socket);
			return 1;
		}

		if (sendto(udp_socket, &payload, sizeof(payload), 0,
			(struct sockaddr*)&destination, sizeof(destination)) < 0)
		{
			perror("sendto");
			close(icmp_socket);
			close(udp_socket);
			return 1;
		}

		struct in_addr reply_address;
		double rtt = 0;

		int result = WaitForUdpProbe(icmp_socket, source_port, destination_port, destination.sin_addr, start_time, &reply_address, &rtt);

		if (result < 0)
		{
			perror("WaitForUdpProbe");
			close(icmp_socket);
			close(udp_socket);
			return 1;
		}

		if (result == 0)
		{
			printf("%2d   *\n", ttl);
			continue;
		}

		char sender_ip[INET_ADDRSTRLEN];
		if (inet_ntop(AF_INET, &reply_address, sender_ip, sizeof(sender_ip)) == NULL)
		{
			perror("inet_ntop");
			close(icmp_socket);
			close(udp_socket);
			return 1;
		}

		printf("%2d   %-15s   %.3f ms\n", ttl, sender_ip, rtt);

		if (result == 2)
		{
			reached = 1;
			break;
		}
	}

	if (reached)
	{
		printf("Destination reached.\n");
	}
	else
	{
		printf("Maximum hop limit reached.\n");
	}

	close(icmp_socket);
	close(udp_socket);
	return 0;
}

/**
 * @brief Основна функция на програмата zhtr.
 *
 * Проверява подадените аргументи и IPv4 адреса.
 * В зависимост от избрания протокол извиква TraceIcmp(),
 * TraceTcp() или TraceUdp(). По подразбиране се използва ICMP.
 *
 * @param argc Брой аргументи от командния ред.
 * @param argv Масив с аргументите от командния ред.
 * @return 0 при нормално приключване, ненулева стойност при грешка.
 */
int main(int argc, char* argv[])
{
	if (argc < 2 || argc > 3)
	{
		printf("Usage: %s <IP address> [%s|%s|%s]\n", argv[0], PROTO_ICMP, PROTO_TCP, PROTO_UDP);
		return 1;
	}

	const char* protocol = PROTO_ICMP;

	if (argc == 3)
	{
		if (strcmp(argv[2], PROTO_ICMP) == 0)
		{
			protocol = PROTO_ICMP;
		}
		else if (strcmp(argv[2], PROTO_TCP) == 0)
		{
			protocol = PROTO_TCP;
		}
		else if (strcmp(argv[2], PROTO_UDP) == 0)
		{
			protocol = PROTO_UDP;
		}
		else
		{
			printf("Error: Unsupported protocol\n");
			return 1;
		}
	}

	printf("Used protocol: %s\n", protocol);

	int result = CheckIp(argv[1]);

	if (result)
	{
		printf("zhtr - Traceroute to %s\n", argv[1]);
		printf("Maximum hops: %d, timeout: %d ms\n\n", MAX_HOPS, TIMEOUT_MS);

		int conversionResult = 0;
		struct sockaddr_in destination = { 0 };
		destination.sin_family = AF_INET;
		destination.sin_port = 0;
		conversionResult = inet_pton(AF_INET, argv[1], &destination.sin_addr);

		if (conversionResult != 1)
		{
			printf("Error: Failed to convert destination address.\n");
			return 1;
		}

		if (strcmp(protocol, PROTO_TCP) == 0)
		{
			return TraceTcp(destination);
		}

		if (strcmp(protocol, PROTO_UDP) == 0)
		{
			return TraceUdp(destination);
		}

		return TraceIcmp(destination);
	}

	printf("Error: Invalid IPv4 address.\n");
	return 1;
}