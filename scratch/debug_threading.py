import sys

# Trace imports
def trace_imports(frame, event, arg):
    if event == 'import':
        print(f"Importing: {arg}")
    return trace_imports

# sys.settrace(trace_imports) # Too noisy

import eventlet
print(f"Before patch, threading in sys.modules: {'threading' in sys.modules}")
if 'threading' in sys.modules:
    import threading
    # We can't easily find who imported it after the fact without a custom importer
    pass

eventlet.monkey_patch()
print("Patch done")
