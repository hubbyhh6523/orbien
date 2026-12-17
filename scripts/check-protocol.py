#!/usr/bin/env python3
"""Generate or check the current Rust/Java control-message inventory (Python 3.10+)."""
import argparse
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JAVA = ROOT / 'client-java/orbien-client/src/main/java/io/github/lxien/orbien/client/msg'
RUST = ROOT / 'core/src/msg'
OUT = ROOT / 'review/04-message-matrix.md'


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def tags(text, pattern):
    pairs = re.findall(pattern, text)
    require(pairs and len(dict(pairs)) == len(set(dict(pairs).values())) == len(pairs),
            'Missing or duplicate message constants')
    return dict(pairs)


def inventory():
    types = (RUST / 'types.rs').read_text()
    codec = (RUST / 'codec.rs').read_text()
    rust = tags(types, r"pub const TYPE_(\w+): u8 = b'(.)';")
    java = tags((JAVA / 'MsgType.java').read_text(), r"public static final byte (\w+) = '(.)';")
    variants = dict(re.findall(r'Self::(\w+)\(_\) => TYPE_(\w+)', types))
    decoded = dict(re.findall(r'TYPE_(\w+) => Message::(\w+)\(', codec))
    encoded = set(re.findall(r'Message::(\w+)\(m\) => serde_json::to_vec', codec))
    require(set(rust) == set(decoded) == set(variants.values()) and set(variants) == encoded,
            'Check Rust constants, type_byte, encoder and decoder')
    models = dict(re.findall(r'case MsgType\.(\w+) -> MAPPER.readValue\(body, (\w+)\.class',
                             (JAVA / 'MsgCodec.java').read_text()))
    require(set(java) == set(models) <= set(rust), 'Check Java constants and decoder')
    cases = Counter()
    extra = rejected = distinct = 0
    for case in json.loads((ROOT / 'tests/protocol/control-frames.json').read_text()):
        name = case['message']
        require(java.get(variants.get(name)) == case['type'], f'Incorrect fixture tag: {name}')
        require(isinstance(case.get('expected'), dict), f'Missing expected body: {name}')
        require(set(case) <= {'type', 'message', 'body', 'expected', 'rust_extra', 'rust_reject', 'rust_expected'},
                f'Unknown fixture key: {name}')
        if 'rust_expected' in case:
            rust_body = case['rust_expected']
            require(isinstance(rust_body, dict) and rust_body != case['expected']
                    and not {'rust_extra', 'rust_reject'}.intersection(case), f'Invalid Rust body: {name}')
            for field in ('timestamp', 'pool_count'):
                if field in case['body']:
                    require(case['body'][field] == case['expected'][field] == rust_body[field],
                            f'Numeric value mismatch: {field}')
            distinct += 1
        elif 'rust_reject' in case:
            require(case['rust_reject'] is True and 'rust_extra' not in case, f'Invalid rejection: {name}')
            rejected += 1
        elif 'rust_extra' in case:
            fields_extra = case['rust_extra']
            require(isinstance(fields_extra, dict) and fields_extra and not fields_extra.keys() & case['expected'].keys(),
                    f'Invalid extra fields: {name}')
            extra += 1
        cases[name] += 1
    rows = []
    for name, key in variants.items():
        require(decoded[key] == name, f'Rust decoder mismatch: {name}')
        if key not in java:
            rows.append(f'| {name} | `{rust[key]}` | 未定义 | — | — | — | 0 |')
            continue
        require(java[key] == rust[key] and models[key] == name, f'Java mapping mismatch: {name}')
        body = types.split(f'pub struct {name} {{', 1)[1].split('}', 1)[0]
        source = (JAVA / f'{name}.java').read_text()
        require('SnakeCaseStrategy.class' in source and 'JsonProperty' not in source
                and 'rename_all' not in body, f'Check custom field names: {name}')
        rf = set()
        for attrs, field in re.findall(r'(.*?)pub (\w+):[^,]+,', body, re.S):
            rename = re.search(r'rename\s*=\s*"(\w+)"', attrs)
            rf.add(rename.group(1) if rename else field)
        require(len(rf) == len(re.findall(r'pub \w+:', body)), f'Check Rust fields: {name}')
        jf = {re.sub(r'([A-Z])', r'_\1', field).lower() for field in
              re.findall(r'^    public [\w<>]+ (\w+)\s*[;=]', source, re.M)}
        require((rf and jf) or name in ('ReqDataConn', 'Ping'), f'Check field parsing: {name}')
        def fields(names):
            return '、'.join(f'`{n}`' for n in sorted(names)) or '—'
        rows.append(f'| {name} | `{rust[key]}` | 有 | {len(rf & jf)} | {fields(rf-jf)} | {fields(jf-rf)} | {cases[name]} |')
    return '\n'.join([
        '# Rust / Java 消息矩阵', '',
        '由 `python3 scripts/check-protocol.py --write` 生成；不带参数检查漂移。', '',
        f'Rust {len(rust)} 类，Java 解码 {len(java)} 类，Java 未定义 {len(rust)-len(java)} 类。共享样例 {sum(cases.values())} 组，涉及 {len(cases)} 类。', '',
        f'预期分类：输出相同 {sum(cases.values()) - extra - rejected - distinct} 组，两端字段集合不同 {distinct} 组，Rust 额外字段 {extra} 组，Rust 拒绝而 Java 接受 {rejected} 组。', '',
        'Java 列只表示存在解码分支，字段按当前简单命名规则静态提取；不验证类型、默认值、发送行为或连接流程。样例列为用例数量，并非执行结果。', '',
        '| 消息 | 字节 | Java | 同名字段数 | 仅 Rust 字段 | 仅 Java 字段 | 样例 |',
        '|---|---|---|---:|---|---|---:|', *rows, ''])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = inventory()
    if args.write:
        OUT.write_text(result)
    require(OUT.exists() and OUT.read_text() == result, 'Matrix changed: review and run with --write')
    print(result.splitlines()[4])
