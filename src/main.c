#include <stdio.h>

int main(int argc, char* argv[])
{
	if (argc < 2) {
		printf("Error: No destination specified.\n");
	}
	else
	{
		printf("Destination: %s\n", argv[1]);
	}

    return 0;
}