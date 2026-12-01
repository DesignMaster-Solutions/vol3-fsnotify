# Guest userland (x86_64), built with --platform linux/amd64 and exported as an initramfs.
FROM alpine:3.20 AS build
RUN apk add --no-cache build-base linux-headers
COPY fsn_demo.c /src/
RUN gcc -O1 -static -Wall -Wextra -o /src/fsn_demo /src/fsn_demo.c

FROM alpine:3.20
RUN apk add --no-cache inotify-tools
COPY --from=build /src/fsn_demo /usr/local/bin/fsn_demo
# One name per role, so each process has its own comm.
RUN cd /usr/local/bin && for n in files second inflight fanotify guard opener; do ln -s fsn_demo fsn-$n; done
COPY init /init
