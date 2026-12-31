#!/bin/sh
# 构建星驰 TLS 指纹桥通用二进制（x86_64 + arm64，需要 Xcode Command Line Tools 的 swiftc / lipo）。
set -e
cd "$(dirname "$0")"

BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT

# SecureTransport 在 macOS 10.2+ 可用，Apple Silicon 从 macOS 11 起步；统一取 12.0 作为最低部署版本。
for arch in x86_64 arm64; do
  swiftc -O -target "${arch}-apple-macos12.0" -o "$BUILD_DIR/xingchi-tlsbridge-${arch}" main.swift
done

lipo -create \
  "$BUILD_DIR/xingchi-tlsbridge-x86_64" \
  "$BUILD_DIR/xingchi-tlsbridge-arm64" \
  -output xingchi-tlsbridge

echo "built: $(pwd)/xingchi-tlsbridge ($(lipo -archs xingchi-tlsbridge))"
