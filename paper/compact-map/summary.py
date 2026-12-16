"""Summarize five process medians. Each median contains 32 rounds of 64 forks."""
import csv
from collections import defaultdict
from statistics import median
from pathlib import Path

samples = defaultdict(list)
for i in range(1,6):
    with Path(__file__).with_name(f"run-{i}.csv").open() as source:
        rows=list(csv.DictReader(source))
    assert len(rows)==256
    for row in rows:
        samples[row["updates"],row["hash"],row["layout"],i].append(
            (float(row["ns_per_fork"])/1000,int(row["live_bytes"])/1024))
for u in ("1","8"):
    for mode in ("true","false"):
        lat,heap=[],[]
        for layout in ("old","new"):
            times=[]
            size=set()
            for i in range(1,6):
                group=samples[u,mode,layout,i]
                assert len(group)==32
                times.append(median(t for t,_ in group))
                size.update(b for _,b in group)
            assert len(size)==1
            heap.append(size.pop())
            lat.append(median(times))
            print(u,mode,layout,[round(t,4) for t in sorted(times)],heap[-1])
        print('time ratio',lat[0]/lat[1],'heap ratio',heap[0]/heap[1])
