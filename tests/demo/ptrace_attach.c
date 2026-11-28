#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <unistd.h>
#include <signal.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>

int main(void)
{
    pid_t child = fork();

    if (child < 0) {
        perror("fork");
        return 1;
    }

    if (child == 0) {
        while (1) {
            pause();
        }
    }

    usleep(100000);

    errno = 0;

    if (ptrace(PTRACE_ATTACH, child, NULL, NULL) == -1) {
        int saved_errno = errno;

        fprintf(
            stderr,
            "PTRACE_ATTACH failed: %s\n",
            strerror(saved_errno)
        );

        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return 1;
    }

    printf(
        "PTRACE_ATTACH succeeded: parent=%d child=%d\n",
        getpid(),
        child
    );

    int status;

    if (waitpid(child, &status, 0) == -1) {
        perror("waitpid");
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return 1;
    }

    if (!WIFSTOPPED(status)) {
        fprintf(stderr, "Child did not stop as expected.\n");
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return 1;
    }

    printf("Child stopped. Detaching...\n");

    if (ptrace(PTRACE_DETACH, child, NULL, NULL) == -1) {
        perror("PTRACE_DETACH");
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return 1;
    }

    printf("PTRACE_DETACH succeeded.\n");

    kill(child, SIGTERM);
    waitpid(child, NULL, 0);

    return 0;
}
