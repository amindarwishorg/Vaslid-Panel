#!/usr/bin/env python3
# uistate.py < uiautomator XML : the app's connection state text (+ "/error"), or SIGN-IN SCREEN. No secrets.
import sys,re
x=sys.stdin.read()
def tag(t):
    m=re.search(r'<node [^>]*resource-id="%s"[^>]*>' % t, x)
    if not m: return ""
    v=re.search(r' text="([^"]*)"', m.group(0))
    return v.group(1) if v else ""
st, err = tag("state"), tag("error")
if not st and re.search(r'resource-id="(code|login|signin|login_code)"', x): st="SIGN-IN SCREEN"
print((st or "?") + ("/" + err if err else ""))
