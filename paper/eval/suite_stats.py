"""Suite statistics for the AMEP paper (Section 7.1): per-suite counts and, for the core suite,
expected results by invariant, blame and gap need, read from the stated results in
interop/verdict-record/suite/expected.json.  Usage: python3 -I suite_stats.py <amep checkout>"""
import json,collections,sys
root=sys.argv[1]
e=json.load(open(root+'/interop/verdict-record/suite/expected.json',encoding='utf-8'))
by=collections.defaultdict(collections.Counter)
inv=collections.Counter(); blame=collections.Counter(); gaps=collections.Counter()
for v in e['vectors']:
    s=v['suite']; st=v['stated']; by[s][st['outcome']]+=1
    kind='positive' if '--positive--' in v['name'] else ('must-reject' if '--must-reject--' in v['name'] else 'other')
    by[s][kind]+=1
    if s=='core':
        inv[(st['outcome'],st['invariant'])]+=1
        if st['outcome']=='violated': blame[st['blame']]+=1
        for g in st.get('gaps') or []: gaps[g.get('need')]+=1
for s,c in by.items(): print(s,dict(c))
print(sorted(inv.items(),key=lambda x:-x[1])[:12])
print(blame.most_common())
print(gaps.most_common(8))
