import pandas as pd, glob
files = sorted(glob.glob("/d/UNSW-NB15_*_with_header.csv"))
print("Files found:", [f.split("/")[-1] for f in files])
total = 0
all_cats = {}
for f in files:
    n = 0
    cats = {}
    for chunk in pd.read_csv(f, usecols=["attack_cat", "Label"], chunksize=500000, low_memory=False, dtype=str):
        n += len(chunk)
        chunk["attack_cat"] = chunk["attack_cat"].fillna("Normal").str.strip().replace({"": "Normal"})
        for k, v in chunk["attack_cat"].value_counts().items():
            cats[k] = cats.get(k, 0) + int(v)
    name = f.split("/")[-1]
    print(f"\n{name}: {n:,} rows")
    for k, v in sorted(cats.items(), key=lambda x: -x[1]):
        print(f"  {k:20s} {v:>10,}")
    total += n
    for k, v in cats.items():
        all_cats[k] = all_cats.get(k, 0) + v
print(f"\n=== TOTAL UNSW-NB15: {total:,} rows ===")
for k, v in sorted(all_cats.items(), key=lambda x: -x[1]):
    print(f"  {k:20s} {v:>10,}")
