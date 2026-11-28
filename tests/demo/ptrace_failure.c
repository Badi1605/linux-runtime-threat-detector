#include <sys/ptrace.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <sys/types.h>

int main(void)
{
    errno = 0;

    long result = ptrace(
        PTRACE_ATTACH,
        (pid_t)2147483647,
        NULL,
        NULL
    );

    int saved_errno = errno;

    printf(
        "PTRACE_ATTACH result=%ld",
        result
    );

    if (result == -1) {
        printf(
            " errno=%d (%s)",
            saved_errno,
            strerror(saved_errno)
        );
    }

    printf("\n");

    return 0;
}
