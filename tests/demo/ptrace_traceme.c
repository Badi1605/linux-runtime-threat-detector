#include <sys/ptrace.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    errno = 0;

    long result = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    int saved_errno = errno;

    printf(
        "PID=%ld PTRACE_TRACEME result=%ld",
        (long)getpid(),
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

    return result == -1 ? 1 : 0;
}
