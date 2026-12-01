import importlib

def execute(command):
    pass

class PassThrough:
    def encode(self, value):
        return value

class FixedEncoder:
    def encode(self, value):
        return "fixed"

def process(value, raw):
    encoder = PassThrough() if raw else FixedEncoder()
    execute(encoder.encode(value))

def fixed(value):
    encoder = FixedEncoder()
    execute(encoder.encode(value))

def configured(module_name, value):
    plugin = importlib.import_module(module_name)
    execute(plugin.encode(value))

def literal(value):
    plugin = importlib.import_module("plugin_pipeline")
    execute(plugin.PassThrough().encode(value))
