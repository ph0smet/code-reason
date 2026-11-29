from flask import Flask, request
import subprocess

app = Flask(__name__)


@app.route('/foreach-vulnerable')
def foreach_vulnerable():
    for name in request.form.keys():
        subprocess.run(f'echo {name}', shell=True)
    return 'ok'


@app.route('/foreach-overwritten')
def foreach_overwritten():
    for name in request.form.keys():
        name = 'safe'
        subprocess.run(name, shell=True)
    return 'ok'
