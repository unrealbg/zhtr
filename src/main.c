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

struct IcmpEchoHeader
{
	uint8_t type;
	uint8_t code;
	uint16_t checksum;
	uint16_t identifier;
	uint16_t seq_number;
};

/**
 * @brief Събира две 16-битови числа с обработка на преноса.
 * @param a Първо 16-битово число.
 * @param b Второ 16-битово число.
 * @return 16-битов резултат след обработване на преноса.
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
 * @brief Изчислява контролната сума на ICMP съобщението.
 *
 * Обединява байтовете в 16-битови думи, събира ги
 * с обработка на преноса и инвертира получения резултат.
 *
 * @param strc Указател към ICMP заглавието.
 * @param count Брой байтове за обработване.
 * @return 16-битова контролна сума в локален байтов ред.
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
 * @brief Извежда байтовете на ICMP заглавието
 * в шестнадесетичен формат.
 * @param strc Указател към ICMP заглавието.
 * @param count Брой байтове за извеждане.
 */
void PrintIcmpHeaderHex(const struct IcmpEchoHeader* strc, size_t count)
{
	const unsigned char* bytes = (const unsigned char*)strc;
	for (size_t i = 0; i < count; ++i)
		printf("%02X ", bytes[i]);

	printf("\n");
}

/**
 * @brief Проверява дали IP адресът е валиден
 * @param args Указател към текстов низ с IP адреса
 * @return 1 при валиден IP адрес и 0 при невалиден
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
 * @brief Проверява подадения IPv4 адрес и създава ICMP raw сокет.
 *
 * При валиден IP адрес програмата създава raw сокет.
 * Ако сокетът е създаден успешно, програмата го затваря.
 * При възникване на грешка извежда съобщение.
 *
 * @param argc Брой аргументи от командния ред.
 * @param argv Масив от текстови низове с аргументите от командния ред.
 * @return 0 при успешно изпълнение, ненулева стойност при грешка.
 */
int main(int argc, char* argv[])
{
	/*printf("Test 1: %u\n", (unsigned int)Combine16bit(10, 20));
	printf("Test 2: %u\n", (unsigned int)Combine16bit(65535, 1));
	printf("Test 3: %u\n", (unsigned int)Combine16bit(65535, 65535));
	printf("Test 4: %u\n", (unsigned int)Combine16bit(65530, 10));*/

	printf("ICMP header size: %zu bytes\n", sizeof(struct IcmpEchoHeader));

	uint16_t identifier = htons((uint16_t)(getpid() & 0xFFFF));
	uint16_t seq_number = htons(1);

	struct IcmpEchoHeader icmoEchoHeader = { .type = 8, .code = 0, .checksum = 0, .identifier = identifier, .seq_number = seq_number };

	identifier = ntohs(icmoEchoHeader.identifier);
	seq_number = ntohs(icmoEchoHeader.seq_number);

	printf("Type: %d\n", icmoEchoHeader.type);
	printf("Code: %d\n", icmoEchoHeader.code);
	printf("Checksum: %d\n", icmoEchoHeader.checksum);
	printf("Identifier: %d\n", identifier);
	printf("Sequence number: %d\n", seq_number);

	uint16_t checksum = CalculateIcmpChecksum(&icmoEchoHeader, sizeof(icmoEchoHeader));

	printf("Calculated checksum: %04X\n", checksum);

	icmoEchoHeader.checksum = htons(checksum);

	PrintIcmpHeaderHex(&icmoEchoHeader, sizeof(icmoEchoHeader));

	uint16_t checksumVerification = CalculateIcmpChecksum(&icmoEchoHeader, sizeof(icmoEchoHeader));

	if (checksumVerification == 0)
	{
		printf("Checksum is valid.\n");
	}
	else
	{
		printf("Checksum is invalid.\n");
	}

	if (argc < 2)
	{
		printf("Error: No destination specified.\n");
		return 1;
	}

	int result = CheckIp(argv[1]);

	if (result)
	{
		printf("Destination: %s\n", argv[1]);

		int conversionResult = 0;
		struct sockaddr_in destination = { 0, 0, 0 };
		destination.sin_family = AF_INET;
		destination.sin_port = 0;
		conversionResult = inet_pton(AF_INET, argv[1], &destination.sin_addr);

		if (conversionResult == 1)
		{
			printf("Destination address prepared.\n");
		}
		else
		{
			printf("Error: Failed to convert destination address.\n");
			return 1;
		}

		int raw_socket;
		raw_socket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

		if (raw_socket < 0)
		{
			printf(" %s\n", strerror(errno));
			exit(EXIT_FAILURE);
		}
		else
		{
			for (int ttl = 1; ttl <= 30; ttl++)
			{
				int ttl_result = setsockopt(raw_socket, IPPROTO_IP,
					IP_TTL, &ttl, sizeof(ttl));

				if (ttl_result == -1)
				{
					printf(" %s\n", strerror(errno));
					close(raw_socket);
					return 1;
				}

				printf("TTL: %d\n", ttl);

				struct timespec start_time;
				struct timespec end_time;

				seq_number++;
				icmoEchoHeader.seq_number = htons(seq_number);
				icmoEchoHeader.checksum = 0;
				checksum = CalculateIcmpChecksum(&icmoEchoHeader, sizeof(icmoEchoHeader));
				icmoEchoHeader.checksum = htons(checksum);

				PrintIcmpHeaderHex(&icmoEchoHeader, sizeof(icmoEchoHeader));

				printf("Checksum verification: %u\n", (unsigned int)CalculateIcmpChecksum(&icmoEchoHeader, sizeof(icmoEchoHeader)));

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
					printf("Sent bytes: %zd\n", sent_bytes);

					unsigned char buffer[4096];
					struct sockaddr_in sender = { 0,0,0 };
					socklen_t sender_length = sizeof(sender);

					struct timeval timeout;
					timeout.tv_sec = 2;
					timeout.tv_usec = 0;

					int timeout_result = setsockopt(raw_socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

					if (timeout_result == -1)
					{
						printf(" %s\n", strerror(errno));
						close(raw_socket);
						return 1;
					}
					else
					{
						printf("Receive timeout configured.\n");

						ssize_t received_bytes = recvfrom(raw_socket, buffer, sizeof(buffer), 0, (struct sockaddr*)&sender, &sender_length);

						if (received_bytes == -1)
						{
							if (errno == EAGAIN || errno == EWOULDBLOCK)
							{
								printf("*\n");
								continue;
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

						printf("Start: %ld seconds, %ld nanoseconds\n", (long)start_time.tv_sec, start_time.tv_nsec);
						printf("End: %ld seconds, %ld nanoseconds\n", (long)end_time.tv_sec, end_time.tv_nsec);

						double seconds = end_time.tv_sec - start_time.tv_sec;
						double nanoseconds = end_time.tv_nsec - start_time.tv_nsec;

						double seconds_ms = seconds * 1000;
						double nanoseconds_ms = nanoseconds / 1000000;
						double rtt = seconds_ms + nanoseconds_ms;

						printf("RTT: %.3f ms\n", rtt);

						printf("Received bytes: %zd\n", received_bytes);

						char sender_ip[INET_ADDRSTRLEN];
						if (inet_ntop(AF_INET, &sender.sin_addr, sender_ip, sizeof(sender_ip)) == NULL)
						{
							printf(" %s\n", strerror(errno));
							close(raw_socket);
							return 1;
						}

						printf("Sender IP: %s\n", sender_ip);

						if (received_bytes < 20)
						{
							printf("Error: IPv4 header is too short.\n");
							close(raw_socket);
							return 1;
						}

						int ip_header_length = 0;

						ip_header_length = buffer[0] & 15;

						ip_header_length *= 4;

						printf("IP header length: %d\n", ip_header_length);

						if (ip_header_length < 20)
						{
							printf("Error: Invalid IPv4 header length.\n");
							close(raw_socket);
							return 1;
						}

						ssize_t remaining_bytes = received_bytes - ip_header_length;

						if (remaining_bytes < 8)
						{
							printf("Error: ICMP header is too short.\n");
							close(raw_socket);
							return 1;
						}

						printf("Remaining bytes: %zd\n", remaining_bytes);

						uint8_t icmp_type = buffer[ip_header_length];
						uint8_t icmp_code = buffer[ip_header_length + 1];

						printf("ICMP Type: %d\n", icmp_type);
						printf("ICMP Code: %d\n", icmp_code);

						if (icmp_type == 0 && icmp_code == 0)
						{
							printf("ICMP Echo Reply received.\n");

							uint8_t first_byte;
							uint8_t second_byte;

							first_byte = buffer[ip_header_length + 4];
							second_byte = buffer[ip_header_length + 5];

							uint16_t received_identifier = (first_byte << 8) | second_byte;

							printf("Received identifier: %d\n", received_identifier);

							first_byte = buffer[ip_header_length + 6];
							second_byte = buffer[ip_header_length + 7];

							uint16_t received_seq_number = (first_byte << 8) | second_byte;

							printf("Received sequence number: %d\n", received_seq_number);

							if (identifier == received_identifier && seq_number == received_seq_number && sender.sin_addr.s_addr == destination.sin_addr.s_addr)
							{
								printf("ICMP reply matches our request.\n");
								break;
							}
							else
							{
								printf("ICMP reply does not match our request.\n");
							}
						}
						else if (icmp_type == 11 && icmp_code == 0)
						{
							printf("ICMP Time Exceeded received.\n");
							printf("Router IP: %s\n", sender_ip);

							if (remaining_bytes >= 28)
							{
								int original_ip_offset = ip_header_length + 8;
								printf("Original IP offset: %d\n", original_ip_offset);

								int original_ip_header_length = 0;
								original_ip_header_length = buffer[original_ip_offset] & 15;
								original_ip_header_length *= 4;

								printf("Original IP header length: %d\n", original_ip_header_length);

								if (original_ip_header_length < 20)
								{
									printf("Error: Invalid Original IPv4 header length.\n");
									close(raw_socket);
									return 1;
								}

								int required_bytes;

								required_bytes = original_ip_offset + original_ip_header_length + 8;

								printf("Required bytes: %d\n", required_bytes);

								if (received_bytes < required_bytes)
								{
									printf("Error: Original packet is too short.\n");
									close(raw_socket);
									return 1;
								}

								printf("Original packet length is valid.\n");

								int original_icmp_offset;

								original_icmp_offset = original_ip_offset + original_ip_header_length;

								printf("Original ICMP offset: %d\n", original_icmp_offset);

								uint8_t original_protocol = buffer[original_ip_offset + 9];

								uint8_t original_icmp_type = buffer[original_icmp_offset];
								uint8_t original_icmp_code = buffer[original_icmp_offset + 1];

								printf("Original protocol: %d\n", original_protocol);
								printf("Original ICMP Type: %d\n", original_icmp_type);
								printf("Original ICMP Code: %d\n", original_icmp_code);

								uint8_t first_byte = buffer[original_icmp_offset + 4];
								uint8_t second_byte = buffer[original_icmp_offset + 5];

								uint16_t original_identifier = (first_byte << 8) | second_byte;

								printf("Original identifier: %d\n", original_identifier);

								first_byte = buffer[original_icmp_offset + 6];
								second_byte = buffer[original_icmp_offset + 7];

								uint16_t original_received_seq_number = (first_byte << 8) | second_byte;

								printf("Original sequence number: %d\n", original_received_seq_number);

								struct in_addr original_destination;

								memcpy(&original_destination.s_addr, &buffer[original_ip_offset + 16], 4);

								if (identifier == original_identifier && seq_number == original_received_seq_number
									&& original_protocol == 1 && original_icmp_type == 8 && original_icmp_code == 0 && original_destination.s_addr == destination.sin_addr.s_addr)
								{
									printf("ICMP Time Exceeded matches our request.\n");
								}
								else
								{
									printf("ICMP Time Exceeded does not match our request.\n");
								}

							}
							else
							{
								printf("Error: remaining_bytes are too short.\n");
								close(raw_socket);
								return 1;
							}
						}
						else
						{
							printf("Other ICMP message received.\n");
						}
					}
				}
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

	printf("Error: Invalid IPv4 address.\n");
	return 1;
}