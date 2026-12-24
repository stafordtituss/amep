"""Attack classes for Table 4 of the AMEP paper. Usage: python3 -I attack_classes.py <amep checkout>
Group core must-reject vectors by attack class, from the stated (verifier) result in
interop/verdict-record/suite/expected.json: deciding outcome, invariant, blame, gap need/cause, ignored, and name.
Classes are exclusive and assigned in the order listed."""
import json,collections,sys,re
root=sys.argv[1]
e=json.load(open(root+'/interop/verdict-record/suite/expected.json',encoding='utf-8'))
mr=[v for v in e['vectors'] if v['suite']=='core' and '--must-reject--' in v['name']]
SIGCAUSE={'key_status','invalid','unknown_key','role','no_standing','missing'}
ORDER={'ordering','witnessed_time','fresh_checkpoint','checkpoint','consistent_log','consistent_state','witnessed_state','proof_of_existence','revocation_inclusion','revocation_registration'}
def cls(v):
    n=v['name'].split('--must-reject--',1)[1]; s=v['stated']; gs=s.get('gaps') or []
    needs={g.get('need') for g in gs}; causes={g.get('cause') for g in gs}
    if needs & {'well_formed_evidence','well_formed_packet'} or re.search(r'malformed|fuzz-witness|duplicate-member|non-nfc|lone-surrogate|oversized|number-above|empty-',n):
        return 'malformed'
    if any(x and (x.endswith('_signature') or x=='signature') for x in needs) or causes & SIGCAUSE or re.search(r'standing|wrong-role|role|unlisted|unknown-key|revoked-key|signed-by|own-key|self-signed|forged|degenerate|identity-key|other-system|domain',n):
        return 'signer'
    if re.search(r'replay|twice|reuse|re-use|second-use|single-use|double|redeem|used-again|spent',n):
        return 'replay'
    if needs & ORDERS or re.search(r'clock|order|backdat|skew|-seq|fork|rollback|equivocat',n):
        return 'ordering'
    if s['outcome']=='unresolved':
        return 'missing'
    if s['outcome']=='violated' and (s['invariant'] in ('I11','I7') or (s['invariant']=='I2' and s.get('blame') in ('server','transport','host','forwarder'))):
        return 'contradictory'
    return 'authority'
ORDERS=ORDER
c=collections.Counter(); oc=collections.defaultdict(collections.Counter); ex={}
for v in mr:
    k=cls(v); c[k]+=1; oc[k][v['stated']['outcome']]+=1; ex.setdefault(k,[]).append(v['name'].split('--must-reject--')[1])
for k,n in c.most_common(): print(k,n,dict(oc[k]),ex[k][:4])
print(sum(c.values()))
