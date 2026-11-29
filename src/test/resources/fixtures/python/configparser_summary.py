from flask import Flask, request
import configparser
import sqlite3

app = Flask(__name__)


@app.route('/config-vulnerable')
def config_vulnerable():
    value = request.form.get('input')
    parser = configparser.ConfigParser()
    parser.add_section('section')
    parser.set('section', 'safe-key', 'constant')
    parser.set('section', 'input-key', value)
    query = parser.get('section', 'input-key')
    sqlite3.connect(':memory:').cursor().execute(query)
    return 'ok'


@app.route('/config-safe')
def config_safe():
    value = request.form.get('input')
    parser = configparser.ConfigParser()
    parser.add_section('section')
    parser.set('section', 'input-key', value)
    parser.set('section', 'safe-key', 'constant')
    query = parser.get('section', 'safe-key')
    sqlite3.connect(':memory:').cursor().execute(query)
    return 'ok'
