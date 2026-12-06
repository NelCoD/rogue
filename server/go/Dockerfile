ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG BINARY_SHA256
ARG SOURCE_SHA256
COPY --chmod=0555 rogue-go /usr/local/bin/rogue-go
LABEL org.rogue.engine="go" org.rogue.binary="${BINARY_SHA256}" org.rogue.source="${SOURCE_SHA256}"
ENTRYPOINT ["/usr/local/bin/rogue-go"]
