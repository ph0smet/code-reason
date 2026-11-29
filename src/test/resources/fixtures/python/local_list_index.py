from flask import request
import subprocess


def vulnerable():
    input_value = request.args.get("command")
    values = []
    values.append("safe")
    values.append(input_value)
    values.append("more safe")
    values.pop(0)
    subprocess.run(values[0])


def safe():
    input_value = request.args.get("command")
    values = []
    values.append(input_value)
    values.append("safe")
    values.pop(0)
    subprocess.run(values[0])
