#!/bin/sh
# 构建星驰 TLS 指纹桥（需要 Xcode Command Line Tools 的 swiftc）。
set -e
cd "$(dirname "$0")"
swiftc -O -o xingchi-tlsbridge main.swift
echo "built: $(pwd)/xingchi-tlsbridge"
