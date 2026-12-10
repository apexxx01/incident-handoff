#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static FILE *emit_incident(const char *log_path, const char *anchor, const char *run_id,
                           const char *config_path)
{
    int config = open(config_path, O_RDONLY);
    if (config >= 0) {
        close(config);
        fprintf(stderr, "The controlled missing configuration file exists\n");
        return NULL;
    }
    if (errno != ENOENT) {
        perror("Unexpected configuration open error");
        return NULL;
    }

    FILE *log = fopen(log_path, "w");
    if (log == NULL) {
        perror("Open log");
        return NULL;
    }
    /* Flush each line separately so slogger2 records two distinct messages. */
    if (fprintf(log, "%s\n", anchor) < 0 || fflush(log) != 0 ||
        fprintf(log, "IH incident run=%s service configuration open failed: ENOENT\n", run_id) < 0 ||
        fflush(log) != 0) {
        fprintf(stderr, "Could not write the instance anchor and incident\n");
        fclose(log);
        return NULL;
    }
    return log;
}

int main(int argc, char **argv)
{
    int crash = argc == 6 && strcmp(argv[1], "crash") == 0;
    int replacement = argc == 7 && strcmp(argv[1], "replacement") == 0;
    if (!crash && !replacement) {
        fprintf(stderr, "Usage: %s crash LOG ANCHOR RUN_ID MISSING_CONFIG\n"
                        "       %s replacement LOG ANCHOR RUN_ID MISSING_CONFIG STOP_FILE\n", argv[0], argv[0]);
        return 2;
    }

    if (replacement) {
        FILE *log = emit_incident(argv[2], argv[3], argv[4], argv[5]);
        if (log == NULL)
            return 2;
        for (int i = 0; i < 12; i++) {
            if (access(argv[6], F_OK) == 0)
                return fclose(log) == 0 ? 0 : 2;
            sleep(1);
        }
        fprintf(stderr, "Replacement capture timed out\n");
        return 2;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 2;
    }
    if (child == 0) {
        struct rlimit core_limit = {0, 0};
        if (setrlimit(RLIMIT_CORE, &core_limit) != 0) {
            perror("Disable core dump for probe");
            _exit(2);
        }
        if (emit_incident(argv[2], argv[3], argv[4], argv[5]) == NULL)
            _exit(2);
        abort();
    }

    int status;
    pid_t result;
    do {
        result = waitpid(child, &status, 0);
    } while (result < 0 && errno == EINTR);
    if (result != child || !WIFSIGNALED(status) || WTERMSIG(status) != SIGABRT) {
        fprintf(stderr, "Child did not terminate with SIGABRT\n");
        return 2;
    }
    printf("waitpid pid=%ld kind=signal signal=SIGABRT\n", (long)child);
    return fflush(stdout) == 0 ? 0 : 2;
}
