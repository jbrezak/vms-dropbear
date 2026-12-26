#!/usr/bin/env python3
"""Write the committed MMS description from vms/vms.build.json: descrip.mms plus vms/mms/part*.mms.

Run after changing the build model: python3 vms/tools/gendescrip.py
The description is split because the VMS TCP/IP FTP server damages ASCII uploads above about 64 KB.
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "vms", "tools"))
import mmsgen

model = json.load(open(os.path.join(ROOT, "vms", "vms.build.json")))
rules = mmsgen.generate(model, "all", "DESCRIP.MMS").split("\n\n")
head, rules = rules[0], rules[1:]
# the first rule block is ALL: give it an action, or MMS reports GWKNOACTS
rules[0] = rules[0].rstrip() + '\n\tWRITE SYS$OUTPUT "Dropbear for VMS: build complete"'
parts, cur = [], ""
for rule in rules:
    if cur and len(cur) + len(rule) > 40000:
        parts.append(cur)
        cur = ""
    cur += rule.rstrip() + "\n\n"
parts.append(cur)
os.makedirs(os.path.join(ROOT, "vms", "mms"), exist_ok=True)
names = []
for i, body in enumerate(parts, 1):
    open(os.path.join(ROOT, "vms", "mms", "part%d.mms" % i), "w").write(head + "\n\n" + body)
    names.append("part%d.mms" % i)
open(os.path.join(ROOT, "descrip.mms"), "w").write(
    head + "\n! Build on OpenVMS VAX from the top directory:  $ MMS\n\n" +
    "".join(".INCLUDE [.VMS.MMS]%s\n" % n.upper() for n in names))
print("descrip.mms and %d parts" % len(parts))
