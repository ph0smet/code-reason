from flask import request
import subprocess


def safe_if():
    value = request.args.get("command")
    num = 86
    if 7 * 42 - num > 200:
        command = "echo safe"
    else:
        command = value
    subprocess.run(command)


def safe_ternary():
    value = request.args.get("command")
    num = 106
    command = "echo safe" if 7 * 18 + num > 200 else value
    subprocess.run(command)


def safe_match():
    value = request.args.get("command")
    possible = "ABC"
    guess = possible[1]
    match guess:
        case 'A':
            command = value
        case 'B':
            command = "echo safe"
        case 'C' | 'D':
            command = value
        case _:
            command = "echo safe"
    subprocess.run(command)


def vulnerable_match():
    value = request.args.get("command")
    possible = "ABC"
    guess = possible[0]
    match guess:
        case 'A':
            command = value
        case 'B':
            command = "echo safe"
        case 'C' | 'D':
            command = value
        case _:
            command = "echo safe"
    subprocess.run(command)
