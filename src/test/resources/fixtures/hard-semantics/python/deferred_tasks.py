pending = []

def sink(command):
    pass

def save_only(value):
    pending.append(lambda: sink(value))

def handler(value):
    sink(value)

def deferred(value):
    external_queue.submit(handler, value)

def invoke_now(value):
    action = handler
    action(value)
