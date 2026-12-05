ARG BASE_IMAGE=rogue-win-pki:c64665a
FROM ${BASE_IMAGE}
RUN apk add --no-cache qemu-system-x86_64 qemu-img swtpm ovmf dnsmasq tcpdump xorriso wimlib ntfs-3g dosfstools mtools socat tshark
ENTRYPOINT []
CMD ["sleep", "infinity"]
