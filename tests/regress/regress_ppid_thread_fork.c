// Regression: a child forked from a thread other than the group leader
// sees its parent process's pid from getppid(), as on Linux, not the tid
// of the thread that forked it.
//
// The failure this pins: getppid() answered the forking thread's tid. Dart
// starts processes from a short-lived launcher thread, so a program started
// from Dart (the Flutter tool's device helper) read a $PPID that was no
// process: `kill -0 $PPID` failed once the thread was gone, and Raccoon's
// runner, which watches the tool by that pid, stopped at once with
// "parent <tid> is gone".
//
// A second thread forks; the child compares getppid() with the pid the
// parent had before forking and exits 0 when they match.
//
// Usage: regress_ppid_thread_fork
// Prints "PASS" or "FAIL ...". Exit status 0 on pass.
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t parent_pid;
static int child_status = -1;

static void *fork_from_thread(void *unused) {
    (void)unused;
    pid_t child = fork();
    if (child == 0)
        _exit(getppid() == parent_pid ? 0 : 1);
    if (child < 0)
        return NULL;
    waitpid(child, &child_status, 0);
    return NULL;
}

int main(void) {
    parent_pid = getpid();
    pthread_t thread;
    if (pthread_create(&thread, NULL, fork_from_thread, NULL) != 0) {
        printf("FAIL pthread_create\n");
        return 1;
    }
    pthread_join(thread, NULL);
    if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) {
        printf("FAIL child saw another parent pid than %d (status %d)\n", parent_pid, child_status);
        return 1;
    }
    printf("PASS\n");
    return 0;
}
