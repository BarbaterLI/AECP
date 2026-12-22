#!/bin/bash
# AECP unit + integration tests (linux-native)
set -u
LINUX=${1:?linux build dir}
BUILD=${2:?build dir}
AECP="$LINUX/aecp"
MKPE="$BUILD/mkpe"
S="$BUILD/samples"
PASS=0; FAIL=0
t(){ if [ "$1" = "0" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL: $2"; fi; }

mkdir -p "$S"
for v in plain tls upxlike overlay rich; do $MKPE "$S/$v.exe" $v; done

# 1. plain: sections/imports parse
$AECP check "$S/plain.exe" --json "$BUILD/plain.json" >/dev/null 2>&1
python3 - "$BUILD/plain.json" <<'EOF'
import json,sys
d=json.load(open(sys.argv[1]))
p=d["pe"]
assert p["sections"][0]["name"]==".text", p["sections"][0]["name"]
assert p["sections"][1]["name"]==".data"
dlls=[i["dll"] for i in p["imports"]]
assert dlls==["KERNEL32.dll","USER32.dll","ODD.dll"], dlls
assert p["imports"][0]["functions"]==["ExitProcess","WriteFile","CreateFileA","SetFileTime","DeleteFileA"]
assert p["imports"][2]["functions"]==["DoThing"]
assert p["entry_rva"]==4096
assert d["file"]["size"]==2560
assert d["dlls"][0]["hijackable"]==False
assert d["dlls"][0]["resolved"].endswith("KERNEL32.dll")
EOF
t $? "plain: sections/imports/dlls"

# 2. tls callbacks
$AECP check "$S/tls.exe" --json "$BUILD/tls.json" >/dev/null 2>&1
python3 -c "
import json; d=json.load(open('$BUILD/tls.json'))
assert d['pe']['tls_callbacks']>=1, 'tls'
ids=[x['id'] for x in d['indicators']]
assert 'AECP-TLS-001' in ids, ids"
t $? "tls: callbacks+indicator"

# 3. upxlike: packer heuristics + rules
$AECP check "$S/upxlike.exe" --json "$BUILD/upx.json" >/dev/null 2>&1
python3 -c "
import json; d=json.load(open('$BUILD/upx.json'))
p=d['pe']
assert p['packer']['score']>=3, p['packer']
names=p['packer']['names']
assert 'UPX-magic' in names and 'packed-section-name' in names, names
rules=[x['id'] for x in d['rules']]
assert 'PACK-UPX' in rules and 'PACK-UPX-MAGIC' in rules, rules"
t $? "upxlike: packer+rules"

# 4. overlay
$AECP check "$S/overlay.exe" --json "$BUILD/ov.json" >/dev/null 2>&1
python3 -c "
import json; d=json.load(open('$BUILD/ov.json'))
assert d['pe']['overlay_size']==4096, d['pe']['overlay_size']"
t $? "overlay size"

# 5. rich header valid + tamper detection
$AECP check "$S/rich.exe" --json "$BUILD/rich.json" >/dev/null 2>&1
python3 -c "
import json; d=json.load(open('$BUILD/rich.json'))
assert d['pe']['rich_valid']==True, 'rich not valid'
assert len(d['pe']['rich_tools'])==1, d['pe']['rich_tools']"
t $? "rich valid"
python3 -c "
b=bytearray(open('$S/rich.exe','rb').read()); b[0x44]^=0xFF
open('$BUILD/rich_bad.exe','wb').write(bytes(b))"
$AECP check "$BUILD/rich_bad.exe" --json "$BUILD/richbad.json" >/dev/null 2>&1
python3 -c "
import json; d=json.load(open('$BUILD/richbad.json'))
assert d['pe']['rich_valid']==False"
t $? "rich tamper detected"

# 6. hashes known-answer (md5 of empty)
python3 -c "
import subprocess,json
d=json.loads(subprocess.check_output(['$AECP','check','/dev/null']).decode() or '{}') if False else None
import hashlib
assert hashlib.md5(b'').hexdigest()=='d41d8cd98f00b204e9800998ecf8427e'
assert hashlib.sha256(b'').hexdigest()=='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'"
# direct C hash check via tiny program below
cat > "$BUILD/hc.c" <<'EOF'
#include <libaecp/util/util.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
int main(){
    char m[33],s[65];
    md5_hex((const unsigned char*)"",0,m);
    sha256_hex((const unsigned char*)"",0,s);
    int ok=!strcmp(m,"d41d8cd98f00b204e9800998ecf8427e")&&!strcmp(s,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    printf("%s\n",ok?"HASH_OK":"HASH_FAIL");
    return ok?0:1;
}
EOF
gcc -O2 -Isrc "$BUILD/hc.c" "$LINUX/util/hashes.o" -o "$BUILD/hc" -lm
"$BUILD/hc" | grep -q HASH_OK
t $? "md5/sha256 known-answer"

# 7. redaction
cat > "$BUILD/rc.c" <<'EOF'
#include <libaecp/util/util.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(){
    char *m=redact_mask("c:\\Users\\john\\Documents\\x.txt");
    int ok=strstr(m,"***")!=NULL;
    free(m);
    m=redact_mask("https://evil.com/dl?token=SECRET");
    ok&=strstr(m,"token")==NULL||strstr(m,"***")!=NULL;
    free(m);
    m=redact_mask("plain string");
    ok&=!strcmp(m,"plain string");
    printf("%s\n",ok?"REDACT_OK":"REDACT_FAIL");
    return ok?0:1;
}
EOF
gcc -O2 -Isrc "$BUILD/rc.c" "$LINUX/util/redact.o" "$LINUX/util/util.o" -o "$BUILD/rc" -lm
"$BUILD/rc" | grep -q REDACT_OK
t $? "redaction masks"

# 8. backpressure: overflow drops counted
cat > "$BUILD/bp.c" <<'EOF'
#include <libaecp/util/util.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(){
    evq *q=evq_new(64); /* tiny ring */
    char op[8];
    for(int i=0;i<300;i++){
        ev_t e={0};
        e.cat=EC_FILE; sprintf(op,"w%d",i%4);
        e.op=strdup(op); e.path=strdup("C:\\x.txt"); e.detail=NULL;
        evq_push(q,&e);
    }
    ev_t out[16];
    size_t n=evq_pop(q,out,16);
    uint64_t bycat[EC_COUNT];
    evq_dropped_by_cat(q,bycat);
    int ok=(size_t)evq_dropped_total(q)==300-63 && n<=16;
    printf("%s drops=%zu\n",ok?"BP_OK":"BP_FAIL",(size_t)evq_dropped_total(q));
    evq_free(q);
    return ok?0:1;
}
EOF
gcc -O2 -Isrc "$BUILD/bp.c" "$LINUX/util/evq.o" "$LINUX/util/util.o" "$LINUX/util/jsonw.o" -o "$BUILD/bp" -lm
"$BUILD/bp" | grep -q BP_OK
t $? "backpressure drops counted"

# 9. depend hijack heuristic on fixture dir
mkdir -p "$BUILD/fakeapp" "$BUILD/fakeapp/System32"
cp "$S/plain.exe" "$BUILD/fakeapp/app.exe"
touch "$BUILD/fakeapp/odd.dll"
python3 -c "
import json,subprocess
d=json.loads(subprocess.check_output(['$AECP','check','$BUILD/fakeapp/app.exe']).decode())
h=[x for x in d['dlls'] if x['name'].lower()=='odd.dll']
assert h and h[0]['hijackable']==True, h
assert h[0]['resolved'].lower().endswith('odd.dll'), h[0]['resolved']
assert h[0]['confidence']>=0.8, h[0]['confidence']
"
t $? "hijack heuristic marks user-writable hit"

# 10. batch jsonl
$AECP batch "$S/plain.exe" "$S/tls.exe" --jsonl "$BUILD/batch.jsonl" >/dev/null 2>&1
python3 -c "
import json
lines=open('$BUILD/batch.jsonl').read().strip().split('\n')
assert len(lines)==2, lines
json.loads(lines[0]); json.loads(lines[1])"
t $? "batch mode"

# 11. v1.1 features: defense fields, granular hashes, dos stub window, sysmon tag
python3 -c "
import json
d=json.load(open('$BUILD/plain.json'))
pe=d['pe']
assert 'defense' in pe and pe['defense']['aslr']==True, pe.get('defense')
assert 'hashes_granular' in pe, 'granular missing'
assert any(s['name']=='.text' for s in pe['hashes_granular']['sections'])
assert 'timestamps' in pe and pe['timestamps']['coff']==1526600244
"
t $? "v1.1: defense+granular+timestamps in report"
python3 -c "
import json
d=json.load(open('$BUILD/rich.json'))
pe=d['pe']
assert 'rich_tools_decoded' in pe, 'rich decode missing'
assert pe['rich_valid']==True"
t $? "v1.1: rich decode in report"
# 12. sysmon tag mapping via evq binary
cat > "$BUILD/st.c" <<EOC
#include <libaecp/util/util.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(){
    sbuf o; sb_init(&o);
    ev_t e={0}; e.cat=EC_PROC; e.op="create"; e.pid=1; e.tid=1; e.path="";
    ev_to_json(&e,&o);
    int ok=strstr(o.s,"sysmon_tag\":1")!=NULL;
    printf("%s\n",ok?"SYSMON_OK":"SYSMON_FAIL");
    return ok?0:1;
}
EOC
gcc -O2 -Isrc "$BUILD/st.c" "$LINUX/util/evq.o" "$LINUX/util/util.o" "$LINUX/util/jsonw.o" -o "$BUILD/st" -lm
"$BUILD/st" | grep -q SYSMON_OK
t $? "v1.1: sysmon tag mapping"

# 13. v1.2: tlsh + cluster + history
gcc -O2 -Isrc tests/tlsh_test.c "$LINUX/fuzzy/tlsh.o" -o "$BUILD/tlsh_t" -lm
"$BUILD/tlsh_t" | grep -q TLSH_OK
t $? "v1.2: tlsh near/far discrimination"
"$AECP" cluster "$S/plain.exe" "$S/upxlike.exe" 2>/dev/null | grep -q "2 families"
t $? "v1.2: cluster separates packed sample"
"$AECP" check "$S/plain.exe" >/dev/null 2>&1
grep -q '"tlsh"' history.jsonl
t $? "v1.2: history.jsonl has tlsh"

# 14. v1.2: ATT&CK mapping + signatures
python3 -c "
import json
d=json.load(open('$BUILD/upx.json'))
assert 'attck' in d and any(t['id']=='T1027.002' for t in d['attck']), d.get('attck')
assert any(t['name'] and 'Packing' in t['name'] for t in d['attck'])
assert any(s['name']=='UPX' for s in d['signatures']), d.get('signatures')
assert any(n['ns']=='packer' for n in d['namespaces'])
d2=json.load(open('$BUILD/plain.json'))
assert any(t['id']=='T1070.006' and t['name'] for t in d2['attck']), d2.get('attck')
assert any(r['id']=='IMP-SETFILETIME' for r in d2['rules'])"
t $? "v1.2: ATT&CK mapping + ns + byte signatures"

# 15. v1.3: entry disasm
./build/mkpe /tmp/p3.exe plain
"$AECP" check /tmp/p3.exe --json "$BUILD/dis.json" >/dev/null 2>&1
python3 -c "
import json; d=json.load(open('$BUILD/dis.json'))
pe=d['pe']
assert 'entry_disasm' in pe and pe['entry_disasm'][2]['text'].startswith('movabs rbx'), pe.get('entry_disasm')
assert pe.get('disasm_flags',{}).get('stack_string_writes',0)>=1, pe.get('disasm_flags')
ids=[x['id'] for x in d['indicators']]
assert 'AECP-DIS-001' in ids, ids"
t $? "v1.3: capstone entry disasm + stack-string indicator"

echo "=== tests: $PASS pass / $FAIL fail ==="
exit $FAIL
