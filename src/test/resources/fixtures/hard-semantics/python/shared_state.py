class CommandBox:
    pass

def sink(command):
    pass

def alias(value):
    request = CommandBox()
    same = request
    same.command = value
    sink(request.command)

def separate(value):
    request = CommandBox()
    other = CommandBox()
    other.command = value
    request.command = "fixed"
    sink(request.command)

def list_alias(value):
    commands = []
    same = commands
    same.append(value)
    sink(commands[0])

def list_overwrite(value):
    commands = []
    commands.append(value)
    same = commands
    same[0] = "fixed"
    sink(commands[0])
