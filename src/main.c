#include <stdio.h>

/**
 * @brief Проверява дали е подадена дестинация и я принтира.
 *
 * @param argc Брой аргументи от командния ред.
 * @param argv Масив с аргументите от командния ред.
 * @return 0 при успех, 1 при невалидни входни данни
 */
int main(int argc, char* argv[])
{
	if (argc < 2) 
	{
		printf("Error: No destination specified.\n");
		return 1;
	}

	int dots = 0;
	int digits = 0;
	int number = 0;
	int digit = 0;

	for (int i = 0; argv[1][i] != '\0'; i++)
	{
		if (argv[1][i] >= '0' && argv[1][i] <='9')
		{
			digits++;

			digit = argv[1][i] - '0';
			number = number * 10 + digit;

			if (digits > 3)
			{
				printf("Error: Invalid IPv4 address.\n");
				return 1;
			}

			continue;
		}
		else if (argv[1][i] == '.')
		{
			if (digits == 0)
			{
				printf("Error: Invalid IPv4 address.\n");
				return 1;
			}

			if (number > 255)
			{
				printf("Error: Invalid IPv4 address.\n");
				return 1;
			}

			number = 0;

			dots = dots + 1;
			digits = 0;
		}
		else
		{
			printf("Error: Invalid IPv4 address.\n");
			return 1;
		}
	}

	if (dots != 3 || digits == 0)
	{
		printf("Error: Invalid IPv4 address.\n");
		return 1;
	}

	if (number > 255)
	{
		printf("Error: Invalid IPv4 address.\n");
		return 1;
	}

	printf("Destination: %s\n", argv[1]);
	return 0;
}