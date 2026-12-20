#!/usr/bin/env python3
"""Score a logveer build against the human root-cause labels.

Each label file case: key, bad (path under --root), good (paths under --root;
missing ones are replaced by an empty baseline), accept (sha1[:16] of the first
300 chars of every acceptable item's masked pattern, or null = no determinable
root cause, skipped). Prints acceptable@k per file and overall.

    python3 -I bench/run_human_eval.py ./target/release/logveer
"""
import argparse, hashlib, json, os, subprocess, tempfile

FILES = ['bench/results/human-labels-large-dev-2026-12-10.json',
         'bench/results/human-labels-large-dev-2-2026-12-10.json']

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary')
    ap.add_argument('--root', default=os.environ.get('LOGVEER_ISSUE_ROOT') or os.path.join(os.environ.get('LOGVEER_DATA_ROOT', ''), 'issue-benchmarks'))
    ap.add_argument('--labels', nargs='*', default=FILES)
    ap.add_argument('--out', help='write per-case first acceptable rank as JSON')
    a = ap.parse_args()
    empty = os.path.join(tempfile.mkdtemp(), 'empty.log'); open(empty, 'w').close()
    res, per = {}, []
    for f in a.labels:
        ranks = []
        for c in json.load(open(f))['cases']:
            if not c.get('accept'):
                continue
            cmd = [a.binary, 'diff', '--json', '--top', '50', '--bad', os.path.join(a.root, c['bad'])]
            for g in c.get('good', []):
                p = os.path.join(a.root, g)
                cmd += ['--good', p if os.path.exists(p) else empty]
            if not c.get('good'):
                cmd += ['--good', empty]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                items = json.loads(r.stdout).get('items', [])
            except Exception:
                items = []
            hs = [hashlib.sha1((it.get('pattern') or '')[:300].encode()).hexdigest()[:16] for it in items]
            rank = next((k for k, h in enumerate(hs, 1) if h in c['accept']), None)
            ranks.append(rank); per.append({'key': c['key'], 'rank': rank})
        res[os.path.basename(f)] = ranks
    res['ALL'] = sum(res.values(), [])
    for name, rs in res.items():
        n = len(rs) or 1
        at = lambda k: 100 * sum(1 for x in rs if x and x <= k) / n
        print(f"{name:45} n={len(rs):4} @1 {at(1):3.0f}% @3 {at(3):3.0f}% @5 {at(5):3.0f}% @10 {at(10):3.0f}%")
    if a.out:
        json.dump(per, open(a.out, 'w'), indent=1)

if __name__ == '__main__':
    main()
