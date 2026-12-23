FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:ed56c9585d45eaa8cd9bb3c42b0e4d622c2e56d7f87221a5efa238c93c5bf8b3

COPY . $SRC/recon
WORKDIR $SRC/recon
COPY .clusterfuzzlite/build.sh $SRC/
