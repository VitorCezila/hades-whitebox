# Local copy of the CI `attacks` job environment (.github/workflows/ci.yml, ubuntu-latest = 26.04).
# Development only: CI stays the authoritative run.
FROM ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -y -q --no-install-recommends \
      build-essential automake cmake ninja-build python3 git curl ca-certificates rsync bzip2 unzip \
      openjdk-21-jdk-headless libcapstone-dev libsqlite3-dev clang libomp-dev libc6-dbg gdb \
    && rm -rf /var/lib/apt/lists/*
# Gradle configures every project, and the Android ones need an SDK directory to exist. The tasks
# used here (:generator:*) never read it.
RUN mkdir -p /opt/android-sdk
ENV ANDROID_HOME=/opt/android-sdk GRADLE_USER_HOME=/work/.gradle-home
COPY entrypoint.sh /usr/local/bin/hades-attacks
RUN chmod +x /usr/local/bin/hades-attacks
WORKDIR /work
ENTRYPOINT ["hades-attacks"]
