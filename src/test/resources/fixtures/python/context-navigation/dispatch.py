class Context:
    def __init__(self, command):
        self.command = command

    def invoke(self, callback, value):
        return callback(value)

class Command:
    def __init__(self, callback):
        self.callback = callback

    def invoke(self, ctx, value):
        return ctx.invoke(self.callback, value)

class Alternate:
    def invoke(self, ctx, value):
        return "alternate"

class Group:
    def resolve_command(self, ctx):
        return ctx.command

    def invoke(self, ctx, value):
        cmd = self.resolve_command(ctx)
        sub_ctx = Context(cmd)
        return sub_ctx.command.invoke(sub_ctx, value)

    def direct(self, ctx):
        return self.resolve_command(ctx)

def format_value(value):
    return "[" + value + "]"

def constant():
    return "fixed"
