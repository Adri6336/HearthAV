#!/usr/bin/env python3
import base64, hashlib, json, os
def index_dir(root):
    out = []
    for r, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(r, f)
            h = hashlib.sha256(p.encode()).digest()
            out.append({'file': f, 'tag': base64.b64encode(h).decode()})
    return json.dumps(out)
