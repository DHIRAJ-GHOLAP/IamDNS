import sys
import eventlet
print("Loaded modules before monkey patch:")
for m in sorted(sys.modules.keys()):
    if 'threading' in m or 'lock' in m:
        print(f"  {m}")
eventlet.monkey_patch()
