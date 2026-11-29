from flask import Flask, request
import subprocess

app = Flask(__name__)


@app.route('/header')
def header_case():
    value = request.headers.get('X-Input')
    subprocess.run(f'echo {value}', shell=True)
    return value


@app.route('/safe-map')
def safe_map_case():
    value = request.form.get('input')
    values = {}
    values['tainted'] = value
    values['safe'] = 'ok'
    subprocess.run(f"echo {values['safe']}", shell=True)
    return 'ok'


@app.route('/safe-config')
def safe_config_case():
    config = {'safe': 'ok'}
    value = config.get('safe')
    subprocess.run(f'echo {value}', shell=True)
    return 'ok'
