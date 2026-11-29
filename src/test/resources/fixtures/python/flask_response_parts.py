from flask import Flask, request, make_response

app = Flask(__name__)


@app.route('/body')
def body_case():
    value = request.form.get('input')
    return make_response((value, {'X-Test': 'safe'}))


@app.route('/header')
def header_case():
    value = request.form.get('input')
    return make_response(('safe body', {'X-Test': value}))
