import builtins

def target(value):
    return value

def query(session, statement):
    return session.exec(statement)

def evaluate(source):
    exec(source)

def module_evaluate(source):
    builtins.exec(source)

def local(source):
    def exec(value):
        return "fixed"
    return exec(source)
