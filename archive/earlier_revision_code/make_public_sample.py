#!/usr/bin/env python3
"""Make a small, uploadable sample of CICDDoS2019 (or CICIDS2017).

Needs only Python 3.7 or later. The original files are read, never changed.

    python make_public_sample.py FOLDER_OR_ZIP [MORE ...] --name cicddos2019

Every CSV is read from start to end, and each class is sampled at random over
the whole file, not only from its beginning. The result is one compressed file
(public_sample_<name>.csv.xz) below the size limit, next to this script.
IP addresses, flow IDs and timestamps are removed. A number stands for each
source/destination address pair.
"""
import argparse, csv, lzma, random, sys, time, zipfile
from collections import Counter
from pathlib import Path

REMOVE = {"Flow ID", "Source IP", "Destination IP", "Src IP", "Dst IP", "Timestamp", "SimillarHTTP"}
PER_CLASS = 15000                      # most rows kept for one attack class in one file


def sources(paths):
    for p in map(Path, paths):
        if not p.exists():
            sys.exit(f"Not found: {p}")
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.suffix.lower() == ".csv":
                    yield f.parent.name + "/" + f.name, lambda f=f: open(f, "rb", 1 << 22)
        elif p.suffix.lower() == ".zip":
            z = zipfile.ZipFile(p)
            for n in sorted(z.namelist()):
                if n.lower().endswith(".csv") and not n.startswith("__MACOSX"):
                    yield p.stem + "/" + n, lambda z=z, n=n: z.open(n)
        elif p.suffix.lower() == ".csv":
            yield p.name, lambda p=p: open(p, "rb", 1 << 22)


def is_benign(label):
    return label.upper() == "BENIGN"


def read(fh, name, a, rng):
    """One pass over a file. Returns {label: [(random key, row number, header, line)]} and the counts."""
    head = [c.strip() for c in fh.readline().decode("utf-8-sig", "replace").split(",")]
    if not head or head[-1] != "Label":
        print(f"  skipped, the last column is not Label: {name}", flush=True)
        return {}, Counter(), 0
    keep, limit, cap, count, names, rnd, i = {}, {}, {}, Counter(), {}, rng.random, -1
    for i, line in enumerate(fh):
        raw = line[line.rfind(b",") + 1:]
        lab = names.get(raw)
        if lab is None:
            lab = names[raw] = raw.decode("latin-1").strip()
        if not lab:
            continue
        count[lab] += 1
        if lab not in keep:
            keep[lab], limit[lab], cap[lab] = [], 1.0, a.benign if is_benign(lab) else min(a.attack, PER_CLASS)
        r = rnd()
        if r < limit[lab]:
            k = keep[lab]
            k.append((r, i, line))
            if len(k) >= 2 * cap[lab]:
                k.sort(); del k[cap[lab]:]; limit[lab] = k[-1][0]
    out = {}
    for lab, k in keep.items():
        k.sort()
        out[lab] = [(r, n, head, l) for r, n, l in k[:cap[lab]]]
    return out, count, i + 1


def write(path, rows, columns, pairs):
    with lzma.open(path, "wt", preset=4, newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(columns + ["addr_group", "file_row", "source_file", "Label"])
        for _, n, head, line, name, lab in rows:
            v = [x.strip() for x in next(csv.reader([line.decode("latin-1")]))]
            if len(v) != len(head):
                continue
            d = dict(zip(head, v))
            ip = (d.get("Source IP", d.get("Src IP")), d.get("Destination IP", d.get("Dst IP")))
            g = -1 if ip == (None, None) else pairs.setdefault(ip, len(pairs))
            w.writerow([d.get(c, "") for c in columns] + [g, n, name, lab])
    return path.stat().st_size / 1e6


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--name", default="cicddos2019")
    ap.add_argument("--benign", type=int, default=40000, help="benign flows to keep in total")
    ap.add_argument("--attack", type=int, default=40000, help="attack flows to keep in total")
    ap.add_argument("--max-mb", type=float, default=18.0)
    a = ap.parse_args()
    files = list(sources(a.paths))
    if not files:
        sys.exit("No CSV files found in: " + ", ".join(a.paths))
    rng, kept, counts, columns, t0 = random.Random(42), {}, {}, [], time.time()
    print(f"{len(files)} CSV files found.", flush=True)
    for i, (name, op) in enumerate(files, 1):
        with op() as fh:
            got, c, n = read(fh, name, a, rng)
        for lab, rows in got.items():
            kept[name, lab] = [(r, k, h, l, name, lab) for r, k, h, l in rows]
            counts[name, lab] = c[lab]
            columns += [x for x in rows[0][2] if x not in columns and x not in REMOVE and x != "Label"]
        print(f"[{i}/{len(files)}] {name}: {n:,} rows, {time.time() - t0:.0f} s so far", flush=True)
    if not kept:
        sys.exit("No labelled rows were found.")
    rows = sorted((r for k, v in kept.items() if is_benign(k[1]) for r in v), key=lambda r: r[0])[:a.benign]
    left, todo = a.attack, sorted((v for k, v in kept.items() if not is_benign(k[1])), key=len)
    for j, v in enumerate(todo):       # equal shares; small classes keep all rows
        q = min(len(v), left // (len(todo) - j)); left -= q; rows += v[:q]
    rng.shuffle(rows)
    here = Path(__file__).resolve().parent
    out, cnt = here / f"public_sample_{a.name}.csv.xz", here / f"public_sample_{a.name}_counts.csv"
    print("Compressing ...", flush=True)
    while True:
        mb = write(out, rows, columns, {})
        if mb <= a.max_mb:
            break
        print(f"  {mb:.1f} MB is above the limit, making it smaller ...", flush=True)
        rows = rows[: int(len(rows) * a.max_mb / mb * 0.95)]
    S = Counter((r[4], r[5]) for r in rows)
    with open(cnt, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["source_file", "Label", "rows_in_dataset", "rows_in_sample"])
        w.writerows([k[0], k[1], v, S[k]] for k, v in counts.items())
    for lab, n in Counter(r[5] for r in rows).most_common():
        print(f"  {lab:20s}{n:8,}")
    print(f"\nDone: {len(rows):,} rows, {mb:.1f} MB, {time.time() - t0:.0f} s\nUpload these two files:\n  {out}\n  {cnt}")


if __name__ == "__main__":
    main()
