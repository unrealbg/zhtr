#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <arpa/inet.h>

struct IcmpEchoHeader
{
	uint8_t type;
	uint8_t code;
	uint16_t checksum;
	uint16_t identifier;
	uint16_t seq_number;
};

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
	printf("ICMP header size: %zu bytes\n", sizeof(struct IcmpEchoHeader));

	uint16_t identifier = htons(1000);
	uint16_t seq_number = htons(1);

	struct IcmpEchoHeader icmoEchoHeader = { .type = 8, .code = 0, .checksum = 0, .identifier = identifier, .seq_number = seq_number };

	identifier = ntohs(icmoEchoHeader.identifier);
	seq_number = ntohs(icmoEchoHeader.seq_number);

	printf("Type: %d\n", icmoEchoHeader.type);
	printf("Code: %d\n", icmoEchoHeader.code);
	printf("Checksum: %d\n", icmoEchoHeader.checksum);
	printf("Identifier: %d\n", identifier);
	printf("Sequence number: %d\n", seq_number);

	if (argc < 2)
	{
		printf("Error: No destination specified.\n");
		return 1;
	}

	int result = CheckIp(argv[1]);

	if (result)
	{
		printf("Destination: %s\n", argv[1]);
		int raw_socket;
		raw_socket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

		if (raw_socket < 0)
		{
			printf(" %s\n", strerror(errno));
			exit(EXIT_FAILURE);
		}
		else
		{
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