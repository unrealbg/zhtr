#include <stdio.h>

/**
 * @brief Проверява дали е подадена дестинация и я принтира.
 *
 * @param argc Брой аргументи от командния ред.
 * @param argv Масив с аргументите от командния ред.
 * @return 0 при успех, 1 ако липсва дестинация.
 */
int main(int argc, char* argv[])
{
	if (argc < 2) {
		printf("Error: No destination specified.\n");
		return 1;
	}
	else
	{
		printf("Destination: %s\n", argv[1]);
		return 0;
	}

}