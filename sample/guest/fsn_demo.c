/* Benign fsnotify population for the vol3-fsnotify memory sample.
 * Each role is one process (argv[0] is a symlink named after the role, so comm tells them apart). Every role
 * prints what it did as "TRUTH ..." lines on the console, then waits for the dump. Nothing here reads secrets,
 * talks to the network or blocks anything but the two openers the fanotify guard holds on purpose. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef FAN_MARK_FILESYSTEM
#define FAN_MARK_FILESYSTEM 0x00000100
#endif

static const char *role;

static void die(const char *what) {
    printf("GUEST_FAILED role=%s %s: %s\n", role, what, strerror(errno));
    fflush(stdout);
    exit(1);
}

static void touch(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) die(path);
    close(fd);
}

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (fd < 0) die(path);
    if (write(fd, text, strlen(text)) < 0) die("write");
    close(fd);
}

static void ino(const char *path, unsigned long *i, unsigned long *dev) {
    struct stat st;
    if (stat(path, &st)) die(path);
    *i = st.st_ino;
    *dev = st.st_dev;
}

static int watch(int fd, const char *path, unsigned mask) {
    unsigned long i = 0, dev = 0;
    int wd = inotify_add_watch(fd, path, mask);
    if (wd < 0) die(path);
    ino(path, &i, &dev);
    printf("TRUTH watch role=%s pid=%d fd=%d wd=%d mask=%x ino=%lx dev=%lx path=%s\n", role, getpid(), fd, wd,
           mask, i, dev, path);
    return wd;
}

static void idle(void) {
    fflush(stdout);
    for (;;) pause();
}

/* inotify on files and directories: plain, IN_ONESHOT, IN_MASK_ADD, IN_EXCL_UNLINK, a removed watch, a watch on a
 * file that is then deleted, a procfs file; then events left unread in the queue. */
static void files(void) {
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) die("inotify_init1");
    watch(fd, "/etc/passwd", IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE);
    watch(fd, "/srv/watched", IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_ONLYDIR | IN_EXCL_UNLINK);
    watch(fd, "/srv/watched/once", IN_OPEN | IN_ACCESS | IN_ONESHOT);
    watch(fd, "/srv/watched/notes", IN_MODIFY);
    watch(fd, "/srv/watched/notes", IN_ATTRIB | IN_MASK_ADD);
    int gone = watch(fd, "/srv/watched/removed", IN_MODIFY | IN_DELETE_SELF);
    if (inotify_rm_watch(fd, gone)) die("inotify_rm_watch");
    printf("TRUTH rmwatch role=%s fd=%d wd=%d\n", role, fd, gone);
    int doomed = watch(fd, "/srv/doomed", IN_DELETE_SELF | IN_ATTRIB);
    if (unlink("/srv/doomed")) die("unlink");
    printf("TRUTH unlinked role=%s fd=%d wd=%d path=/srv/doomed\n", role, fd, doomed);
    watch(fd, "/proc/sys/kernel/hostname", IN_MODIFY | IN_OPEN);
    /* Events this process never reads: they stay in the group's notification_list until the dump. */
    touch("/srv/watched/new-report.txt");
    rename("/srv/watched/new-report.txt", "/srv/watched/final-report.txt");
    unlink("/srv/watched/final-report.txt");
    write_file("/srv/watched/notes", "a line\n");
    printf("TRUTH queued role=%s fd=%d actions=create,rename,delete,modify\n", role, fd);
    idle();
}

/* A second inotify instance on the same directory (two marks on one connector). It starts after the events of
 * fsn-files, so its queue is empty at dump time (the TRUTH tag "drained" predates this comment). */
static void second(void) {
    int fd = inotify_init1(IN_CLOEXEC);
    if (fd < 0) die("inotify_init1");
    watch(fd, "/srv/watched", IN_ALL_EVENTS);
    watch(fd, "/etc", IN_CREATE | IN_DELETE);
    printf("TRUTH drained role=%s fd=%d\n", role, fd);
    idle();
}

/* An inotify fd whose only reference is in flight in a unix socket (SCM_RIGHTS): no task has it in its fd table,
 * but the group and its mark are alive. Only the reverse view (Marks) finds it. */
static void inflight(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)) die("socketpair");
    int fd = inotify_init1(IN_CLOEXEC);
    if (fd < 0) die("inotify_init1");
    watch(fd, "/srv/inflight", IN_CREATE | IN_DELETE | IN_CLOSE_WRITE);
    char data = 'x', ctl[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&data, 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof(ctl)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    if (sendmsg(sv[0], &msg, 0) != 1) die("sendmsg");
    close(fd);
    printf("TRUTH inflight role=%s pid=%d closed_fd=%d\n", role, getpid(), fd);
    idle();
}

static int fan_mark(int fd, unsigned flags, unsigned long long mask, const char *path) {
    unsigned long i = 0, dev = 0;
    if (fanotify_mark(fd, FAN_MARK_ADD | flags, mask, AT_FDCWD, path)) die(path);
    ino(path, &i, &dev);
    printf("TRUTH fanmark role=%s pid=%d fd=%d flags=%x mask=%llx ino=%lx dev=%lx path=%s\n", role, getpid(), fd,
           flags, mask, i, dev, path);
    return 0;
}

/* fanotify notification group: a mount mark, a filesystem mark and an inode ignore mark; events left unread. */
static void fanotify_notif(void) {
    int fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY | O_LARGEFILE);
    if (fd < 0) die("fanotify_init");
    printf("TRUTH fangroup role=%s pid=%d fd=%d class=notif\n", role, getpid(), fd);
    fan_mark(fd, FAN_MARK_MOUNT, FAN_OPEN | FAN_CLOSE_WRITE, "/mnt/data");
    fan_mark(fd, FAN_MARK_FILESYSTEM, FAN_MODIFY, "/mnt/data");
    fan_mark(fd, FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY, FAN_OPEN, "/mnt/data/quiet.log");
    write_file("/mnt/data/app.log", "started\n");
    write_file("/mnt/data/quiet.log", "not reported on open\n");
    printf("TRUTH queued role=%s fd=%d actions=write:/mnt/data/app.log,write:/mnt/data/quiet.log\n", role, fd);
    idle();
}

/* fanotify permission group (FAN_OPEN_PERM). Answers FAN_ALLOW to every open, except that it keeps the open of
 * /mnt/data/held waiting for an hour (it answers ALLOW after that), so the dump holds one permission event that was
 * read and not answered yet (access_list) and, behind it, one that was not read (notification_list). */
static void guard(void) {
    int fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, O_RDONLY | O_LARGEFILE);
    if (fd < 0) die("fanotify_init");
    printf("TRUTH fangroup role=%s pid=%d fd=%d class=content\n", role, getpid(), fd);
    fan_mark(fd, 0, FAN_OPEN_PERM, "/mnt/data/guarded");
    fan_mark(fd, 0, FAN_OPEN_PERM, "/mnt/data/held");
    fflush(stdout);
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) die("read");
        for (struct fanotify_event_metadata *m = (void *)buf; FAN_EVENT_OK(m, n); m = FAN_EVENT_NEXT(m, n)) {
            char link[64], path[PATH_MAX] = "";
            snprintf(link, sizeof(link), "/proc/self/fd/%d", m->fd);
            ssize_t k = readlink(link, path, sizeof(path) - 1);
            if (k > 0) path[k] = 0;
            int hold = !strcmp(path, "/mnt/data/held");
            printf("TRUTH permevent role=%s fd=%d event_fd=%d pid=%d mask=%llx path=%s answer=%s\n", role, fd, m->fd,
                   m->pid, (unsigned long long)m->mask, path, hold ? "held" : "allow");
            fflush(stdout);
            if (hold) sleep(3600);
            struct fanotify_response r = {.fd = m->fd, .response = FAN_ALLOW};
            if (write(fd, &r, sizeof(r)) != sizeof(r)) die("write response");
            close(m->fd);
        }
    }
}

static void opener(const char *path) {
    printf("TRUTH opening role=%s pid=%d path=%s\n", role, getpid(), path);
    fflush(stdout);
    int fd = open(path, O_RDONLY);
    printf("TRUTH opened role=%s pid=%d path=%s fd=%d\n", role, getpid(), path, fd);
    idle();
}

int main(int argc, char **argv) {
    role = strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0];
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(role, "fsn-files")) files();
    else if (!strcmp(role, "fsn-second")) second();
    else if (!strcmp(role, "fsn-inflight")) inflight();
    else if (!strcmp(role, "fsn-fanotify")) fanotify_notif();
    else if (!strcmp(role, "fsn-guard")) guard();
    else if (!strcmp(role, "fsn-opener") && argc > 1) opener(argv[1]);
    else {
        printf("GUEST_FAILED unknown role %s\n", role);
        return 1;
    }
    return 0;
}
