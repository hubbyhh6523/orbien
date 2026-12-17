#!/usr/bin/env bash
# Full Java module by default; --standalone uses only the public codec test classpath.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -gt 1 || ( $# == 1 && $1 != --standalone ) ]]; then
  echo "Usage: $0 [--standalone]" >&2
  exit 2
fi

python3 scripts/check-protocol.py
cargo test --locked -p orbien-core --test control_frames
if [[ $# == 0 ]]; then
  exec mvn -B -ntp -f client-java/orbien-client/pom.xml -Dtest=ControlFramesTest test
fi

# Keep the isolated jars out of the Maven repository and production artifacts.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cache=${XDG_CACHE_HOME:-$HOME/.cache}/orbien/protocol
mkdir -p "$cache" "$work/jars"
while read -r digest path; do
  jar=$cache/${path##*/}
  if [[ ! -f $jar ]]; then
    curl -fsSL --retry 2 --max-time 60 "https://repo.maven.apache.org/maven2/$path" -o "$work/download"
    printf '%s  %s\n' "$digest" "$work/download" | sha256sum -c - >/dev/null
    mv "$work/download" "$jar"
  fi
  cp "$jar" "$work/jars/"
  printf '%s  %s\n' "$digest" "$work/jars/${path##*/}" | sha256sum -c - >/dev/null
done < tests/protocol/java.sha256

cd client-java/orbien-client
pkg=io/github/lxien/orbien/client
src=src/main/java/$pkg
javac --release 17 -encoding UTF-8 -cp "$work/jars/*" -d "$work/classes" \
  "$src"/msg/*.java "$src"/netty/MsgFrame{Encoder,Decoder}.java \
  "src/test/java/$pkg/msg/ControlFramesTest.java"
java -cp "$work/classes:$work/jars/*" org.junit.runner.JUnitCore \
  io.github.lxien.orbien.client.msg.ControlFramesTest
