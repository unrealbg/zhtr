#include <stdio.h>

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

	int result = CheckIp(argv[1]);

	if (result)
	{
		printf("Destination: %s\n", argv[1]);
		return 0;

	}

	printf("Error: Invalid IPv4 address.\n");
	return 1;
}