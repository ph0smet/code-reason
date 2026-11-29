from flask import Flask, request
import subprocess

app = Flask(__name__)


@app.route('/list')
def list_case():
    value = request.form.get('input')
    args = []
    args.append('sh')
    args.append('-c')
    args.append(f'echo {value}')
    subprocess.run(args)
    return 'ok'


@app.route('/cleared')
def cleared_case():
    value = request.form.get('input')
    args = []
    args.append(value)
    args.clear()
    subprocess.run(args)
    return 'ok'


@app.route('/reassigned')
def reassigned_case():
    value = request.form.get('input')
    args = []
    args.append(value)
    args=[]
    subprocess.run(args)
    return 'ok'
