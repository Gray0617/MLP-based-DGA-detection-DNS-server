import collections
import re

with open('dga.txt', encoding='latin-1') as f:
    lines = f.readlines()

print(f'Total lines (latin-1): {len(lines)}')

domains = [l.strip().lower() for l in lines if l.strip() and not l.startswith('#')]
print(f'Non-empty non-comment: {len(domains)}')

with_dot    = [d for d in domains if '.' in d]
without_dot = [d for d in domains if '.' not in d]
print(f'With dot:    {len(with_dot)}')
print(f'Without dot: {len(without_dot)}')
print()

print('First 5:', domains[:5])
print('Lines 100-105:', domains[99:104])
print('Lines 1000-1005:', domains[999:1004])
print()

# Length distribution of core part (before first dot, or whole string)
def core(d):
    return d.split('.')[0]

lengths = [len(core(d)) for d in domains]
counter = collections.Counter(lengths)
print('Core-part length distribution (top 20 buckets):')
for length, count in sorted(counter.items())[:20]:
    bar = '#' * (count // 50)
    print(f'  len={length:3d}  count={count:6d}  {bar}')

print()
# Classify by pattern
def classify(s):
    c = core(s)
    if re.fullmatch(r'[0-9a-f]{32,}', c):      return 'MD5/hex-long'
    if re.fullmatch(r'[0-9a-f]{10,31}', c):    return 'hex-short'
    if re.search(r'\d', c) and len(c) > 20:    return 'alpha+num-long'
    if re.fullmatch(r'[a-z]{5,12}', c):        return 'short-alpha(5-12)'
    if re.fullmatch(r'[a-z]{13,20}', c):       return 'mid-alpha(13-20)'
    if re.fullmatch(r'[a-z]{21,}', c):         return 'long-alpha(21+)'
    if re.search(r'\d', c):                    return 'mixed-num'
    return 'other'

families = collections.Counter(classify(d) for d in domains)
print('DGA family distribution:')
for fam, count in families.most_common():
    bar = '#' * (count // 200)
    print(f'  {fam:<22}  {count:6d}  {bar}')

print()
# Sample from each family
print('Samples per family:')
by_family = collections.defaultdict(list)
for d in domains:
    by_family[classify(d)].append(d)

for fam in sorted(by_family):
    samples = by_family[fam][:4]
    print(f'  [{fam}]')
    for s in samples:
        print(f'    {s}')
