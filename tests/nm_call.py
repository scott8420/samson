#!/usr/bin/env python3
# nm_call.py -- talk to samson-host as Brave does (native messaging: a
# 4-byte length, then JSON). Prints each reply as one JSON line; the host's
# exit code is ours.  (s020, CP5)
#   nm_call.py HOST ORIGIN '{"cmd":"status"}' ['{"cmd":...}' ...]
import json, struct, subprocess, sys
host, origin, msgs = sys.argv[1], sys.argv[2], sys.argv[3:]
p = subprocess.Popen([host, origin], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
for m in msgs:
    b = m.encode()
    p.stdin.write(struct.pack('<I', len(b)) + b)
    p.stdin.flush()
    head = p.stdout.read(4)
    if len(head) < 4:
        break
    n = struct.unpack('<I', head)[0]
    print(json.dumps(json.loads(p.stdout.read(n)), sort_keys=True))
p.stdin.close()
err = p.stderr.read().decode()
rc = p.wait()
if err:
    print("stderr: " + err.strip())
sys.exit(rc)
