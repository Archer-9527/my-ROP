#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

char buf2[100];

int main(void)
{
    setvbuf(stdout, 0LL, 2, 0LL);
    setvbuf(stdin, 0LL, 1, 0LL);

    char buf[100];

    int pagesize = sysconf(_SC_PAGESIZE);
    if (mprotect((void *)((unsigned int)buf2 & ~(pagesize - 1)), pagesize,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect");
        return 1;
    }

    printf("No system for you this time !!!\n");
    printf("buf2 address: %p\n", buf2);
    gets(buf);
    strncpy(buf2, buf, 100);
    printf("bye bye ~");

    return 0;
}
