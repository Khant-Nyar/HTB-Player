# syntax=docker/dockerfile:1
FROM kalilinux/kali-rolling:latest

ARG KALI_USER=kali
ARG KALI_UID=1000
ARG KALI_GID=1000
ARG INSTALL_XRDP=0
ARG INSTALL_PENTEST=1
ARG INSTALL_DEV=0
ARG INSTALL_PROXY=1
ARG TZ=Etc/UTC

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TERM=xterm-256color \
    PATH=/opt/custom-tools/bin:/home/${KALI_USER}/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    ZDOTDIR=/home/${KALI_USER}/.config/zsh

