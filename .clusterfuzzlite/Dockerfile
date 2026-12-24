FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:4eb7e47dca99e8881aeb3c35d54b50bdf8c44f38403ac21e4c11a3fa9b6201ef

COPY . $SRC/recon
WORKDIR $SRC/recon
COPY .clusterfuzzlite/build.sh $SRC/
